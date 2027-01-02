//! The server side of NTS Key Establishment (RFC 8915 §4).

use std::fmt;
use std::io::ErrorKind::{ConnectionAborted, ConnectionReset};
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ServerConnection;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tokio_rustls::TlsAcceptor;

use super::clients::Clients;
use super::cookies::Association;
use super::{ERROR_PAUSE, TimeServer};
use crate::crypto::{self, Aead};
use crate::error::Error;
use crate::nts::{
    AEAD_ALGORITHM, ALPN, COMPLIANT_128GCM_EXPORT, CRITICAL, END_OF_MESSAGE, ERROR, MAX_COOKIES,
    NEW_COOKIE, NEXT_PROTOCOL, NTPV4, PORT, WARNING, export_keys, push_record, read_record,
};

/// The port clients assume unless told another (RFC 8915 §4.1.8).
const NTP_PORT: u16 = 123;
/// RFC 8915 §4: servers must accept requests of at least 1024 octets.
const MAX_REQUEST: usize = 4096;
/// Key exchanges run at once by a server and its clones, half the usual limit of 1024 file
/// descriptors. More connections wait to be accepted.
const MAX_CONNECTIONS: usize = 512;
/// The time allowed up to the end of the request, and again for the response.
const TIMEOUT: Duration = Duration::from_secs(5);

/// RFC 8915 §4.1.3 error codes.
const UNRECOGNIZED_CRITICAL_RECORD: u16 = 0;
const BAD_REQUEST: u16 = 1;
const INTERNAL_SERVER_ERROR: u16 = 2;

/// An NTS key exchange server (RFC 8915 §4): it gives clients the cookies by which a
/// [`TimeServer`] in the same process recognizes them.
///
/// - TLS 1.3 only, without resumption or early data.
/// - Up to 512 key exchanges at once, 16 of them per IPv4 address or IPv6 /48.
/// - Clones are cheap and share the certificate.
///
/// # Example
///
/// ```no_run
/// use ntp_rs::{KeServer, Reference, TimeServer};
///
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// let server = TimeServer::new(Reference::system(1, *b"GPS\0"));
/// let chain = std::fs::read("fullchain.pem")?;
/// let key = std::fs::read("privkey.pem")?;
/// let ke = KeServer::new(&server, &chain, &key)?;
/// tokio::try_join!(
///     server.listen("0.0.0.0:123".parse()?),
///     ke.listen("0.0.0.0:4460".parse()?),
/// )?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct KeServer {
    time: TimeServer,
    tls: Arc<RwLock<Arc<ServerConfig>>>,
    slots: Arc<Semaphore>,
    clients: Arc<Clients>,
    ntp_port: u16,
}

impl fmt::Debug for KeServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeServer")
            .field("time", &self.time)
            .field("ntp_port", &self.ntp_port)
            .finish_non_exhaustive()
    }
}

impl KeServer {
    /// Creates a key exchange server for `time`, whose NTP port is 123 unless
    /// [`ntp_port`](Self::ntp_port) says otherwise.
    ///
    /// `chain_pem` is the certificate chain, the server's own certificate first, and
    /// `key_pem` its private key. The key must be P-384, P-521 or RSA:
    /// [smaller elliptic curves](crate#nts) are refused.
    ///
    /// # Errors
    ///
    /// [`Error::Certificate`] if either cannot be parsed, they do not belong together, or
    /// the key is of a type that is not supported.
    pub fn new(time: &TimeServer, chain_pem: &[u8], key_pem: &[u8]) -> Result<Self, Error> {
        let tls = server_config(chain_pem, key_pem)?;
        Ok(Self {
            time: time.clone(),
            tls: Arc::new(RwLock::new(Arc::new(tls))),
            slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            clients: Arc::default(),
            ntp_port: NTP_PORT,
        })
    }

    /// Sends clients to the [`TimeServer`] at `port`, on the address they ran the key
    /// exchange with. For an ephemeral port, use the bound socket's local address.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(ke: ntp_rs::KeServer, time: ntp_rs::TimeServer) -> Result<(), Box<dyn std::error::Error>> {
    /// let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    /// let ke = ke.ntp_port(socket.local_addr()?.port().try_into()?);
    /// tokio::spawn(time.serve(socket));
    /// ke.listen("127.0.0.1:4460".parse()?).await?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn ntp_port(self, port: NonZeroU16) -> Self {
        Self {
            ntp_port: port.get(),
            ..self
        }
    }

    /// Replaces the certificate and its key, for all clones, while they are serving: for
    /// renewals.
    ///
    /// # Errors
    ///
    /// As [`KeServer::new`]. The certificate in use is then kept.
    pub fn set_certificate(&self, chain_pem: &[u8], key_pem: &[u8]) -> Result<(), Error> {
        let tls = Arc::new(server_config(chain_pem, key_pem)?);
        *self.tls.write().unwrap_or_else(PoisonError::into_inner) = tls;
        Ok(())
    }

    /// Runs key exchanges on `addr`, usually port 4460, until the future is dropped.
    ///
    /// To listen on several addresses, call this on a clone for each.
    ///
    /// # Errors
    ///
    /// [`Error::Listen`] if `addr` cannot be bound. Once bound, it never returns.
    pub async fn listen(self, addr: SocketAddr) -> Result<(), Error> {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|err| Error::Listen(format!("{addr}/tcp: {err}")))?;
        self.serve(listener).await;
        Ok(())
    }

    /// As [`listen`](Self::listen), on a socket that is already bound.
    pub async fn serve(self, listener: TcpListener) {
        let mut connections = JoinSet::new();
        loop {
            let accepted = listener.accept().await;
            while connections.try_join_next().is_some() {}
            match accepted {
                Ok((tcp, client)) => {
                    let Some(admission) = self.clients.admit(client.ip()) else {
                        continue; // Closes the connection.
                    };
                    let slot = Arc::clone(&self.slots).acquire_owned().await;
                    let server = self.clone();
                    connections.spawn(async move {
                        server.exchange(tcp).await;
                        drop((slot, admission));
                    });
                }
                // Some systems report that a client gave up while it was waiting.
                Err(err) if matches!(err.kind(), ConnectionReset | ConnectionAborted) => {}
                Err(_) => sleep(ERROR_PAUSE).await,
            }
        }
    }

    /// Runs one key exchange. `None` if the connection failed.
    async fn exchange(self, tcp: TcpStream) -> Option<()> {
        let tls = Arc::clone(&self.tls.read().unwrap_or_else(PoisonError::into_inner));
        let handshake = TlsAcceptor::from(tls).accept(tcp);
        let deadline = Instant::now().checked_add(TIMEOUT)?;
        let mut stream = timeout_at(deadline, handshake).await.ok()?.ok()?;
        if stream.get_ref().1.alpn_protocol() != Some(ALPN) {
            return None;
        }

        // A request that does not arrive in time is a bad one (RFC 8915 §4.1.3).
        let request = timeout_at(deadline, read_request(&mut stream))
            .await
            .unwrap_or(Err(BAD_REQUEST));
        let response = request
            .and_then(|request| self.response(&request, stream.get_ref().1))
            .unwrap_or_else(|code| {
                let mut response = Vec::new();
                push_record(&mut response, CRITICAL | ERROR, &code.to_be_bytes());
                push_record(&mut response, CRITICAL | END_OF_MESSAGE, &[]);
                response
            });
        let send = async {
            stream.write_all(&response).await?;
            stream.shutdown().await?;
            // Closing with unread data would reset the connection, and could take the
            // response with it.
            let (mut tcp, _) = stream.into_inner();
            let mut unread = [0; 512];
            while tcp.read(&mut unread).await? > 0 {}
            std::io::Result::Ok(())
        };
        timeout(TIMEOUT, send).await.ok()?.ok()
    }

    /// The records that answer `request`, or an error code.
    fn response(&self, request: &Request, tls: &ServerConnection) -> Result<Vec<u8>, u16> {
        let mut out = Vec::new();
        if request.ntpv4 {
            push_record(&mut out, CRITICAL | NEXT_PROTOCOL, &NTPV4.to_be_bytes());
            let id = request.aead.map(|aead| aead.id().to_be_bytes());
            let id = id.as_ref().map_or(&[][..], |id| id);
            push_record(&mut out, CRITICAL | AEAD_ALGORITHM, id);
        } else {
            push_record(&mut out, CRITICAL | NEXT_PROTOCOL, &[]);
        }
        if let Some(aead) = request.aead {
            if aead == Aead::AesGcmSiv128 && request.compliant_128gcm {
                push_record(&mut out, COMPLIANT_128GCM_EXPORT, &[]);
            }
            if self.ntp_port != NTP_PORT {
                push_record(&mut out, CRITICAL | PORT, &self.ntp_port.to_be_bytes());
            }
            let [c2s, s2c] = export_keys(tls, aead, request.compliant_128gcm)
                .map_err(|_| INTERNAL_SERVER_ERROR)?;
            let association = Association { aead, c2s, s2c };
            let keys = &self.time.inner.cookies;
            let cookies = keys
                .issue(&association, MAX_COOKIES, Instant::now())
                .map_err(|_| INTERNAL_SERVER_ERROR)?;
            for cookie in cookies {
                push_record(&mut out, NEW_COOKIE, &cookie);
            }
        }
        push_record(&mut out, CRITICAL | END_OF_MESSAGE, &[]);
        Ok(out)
    }
}

fn server_config(chain_pem: &[u8], key_pem: &[u8]) -> Result<ServerConfig, Error> {
    let unusable = |err: &dyn fmt::Display| Error::Certificate(err.to_string());
    let provider = Arc::new(crypto::tls_provider());
    let chain = CertificateDer::pem_slice_iter(chain_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| unusable(&err))?;
    if chain.is_empty() {
        return Err(unusable(&"no certificate in the chain"));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|err| unusable(&err))?;
    let certified = CertifiedKey::from_der(chain, key, &provider).map_err(|err| unusable(&err))?;
    if !crypto::is_strong_key(&*certified.key) {
        return Err(unusable(&"the key is not P-384, P-521 or RSA"));
    }
    // RFC 8915 §3: never below TLS 1.3.
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| unusable(&err))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    config.alpn_protocols = vec![ALPN.to_vec()];
    // Each key exchange is a full handshake, so tickets would be of no use.
    config.send_tls13_tickets = 0;
    Ok(config)
}

/// A well-formed request, as far as it concerns this server.
#[derive(Debug, PartialEq, Eq)]
struct Request {
    ntpv4: bool,
    /// The algorithm to use with `NTPv4`; `None` if the client has none of ours.
    aead: Option<Aead>,
    compliant_128gcm: bool,
}

/// Reads a request up to its End of Message record, or returns an error code.
async fn read_request(stream: impl AsyncRead + Unpin) -> Result<Request, u16> {
    let mut reader = BufReader::new(stream);
    let mut remaining = MAX_REQUEST;
    let mut body = Vec::new();
    let mut ntpv4 = None;
    let mut algorithms = None;
    let mut preferred_server = false;
    let mut preferred_port = false;
    let mut compliant_128gcm = false;
    loop {
        let kind = read_record(&mut reader, &mut body, &mut remaining)
            .await
            .map_err(|_| BAD_REQUEST)?;
        let critical = kind & CRITICAL != 0;
        match kind & !CRITICAL {
            END_OF_MESSAGE if critical && body.is_empty() => break,
            NEXT_PROTOCOL if critical && ntpv4.is_none() => {
                ntpv4 = Some(ids(&body)?.contains(&NTPV4.to_be_bytes()));
            }
            AEAD_ALGORITHM if algorithms.is_none() => {
                let offered = ids(&body)?;
                algorithms = Some(
                    crypto::SUPPORTED
                        .iter()
                        .copied()
                        .find(|aead| offered.contains(&aead.id().to_be_bytes())),
                );
            }
            COMPLIANT_128GCM_EXPORT if body.is_empty() => compliant_128gcm = true,
            // Malformed or repeated, or only for servers to send.
            END_OF_MESSAGE | NEXT_PROTOCOL | AEAD_ALGORITHM | ERROR | WARNING | NEW_COOKIE => {
                return Err(BAD_REQUEST);
            }
            // A preferred NTP server, which is ours to choose (RFC 8915 §4.1.7).
            crate::nts::SERVER if !preferred_server && !body.is_empty() && body.is_ascii() => {
                preferred_server = true;
            }
            PORT if !preferred_port && body.len() == 2 => preferred_port = true,
            crate::nts::SERVER | PORT => return Err(BAD_REQUEST),
            _ if critical => return Err(UNRECOGNIZED_CRITICAL_RECORD),
            _ => {}
        }
    }
    let ntpv4 = ntpv4.ok_or(BAD_REQUEST)?;
    let aead = if ntpv4 {
        algorithms.ok_or(BAD_REQUEST)?
    } else {
        None
    };
    Ok(Request {
        ntpv4,
        aead,
        compliant_128gcm,
    })
}

/// A record body that lists at least one 16-bit ID.
const fn ids(body: &[u8]) -> Result<&[[u8; 2]], u16> {
    match body.as_chunks::<2>() {
        ([], _) | (_, [_, ..]) => Err(BAD_REQUEST),
        (ids, []) => Ok(ids),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::{ClientConfig, RootCertStore};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{Instant, timeout};
    use tokio_rustls::{TlsConnector, client::TlsStream};
    use zeroize::Zeroizing;

    use super::{BAD_REQUEST, KeServer, Request, UNRECOGNIZED_CRITICAL_RECORD, read_request};
    use crate::crypto::{Aead, SUPPORTED, tls_provider};
    use crate::error::Error;
    use crate::nts::{
        AEAD_ALGORITHM, COMPLIANT_128GCM_EXPORT, CRITICAL, END_OF_MESSAGE, NEW_COOKIE,
        NEXT_PROTOCOL, push_record, read_record,
    };
    use crate::server::cookies::Association;
    use crate::{Reference, TimeServer};

    const NEXT: u16 = CRITICAL | NEXT_PROTOCOL;
    const END: (u16, &[u8]) = (CRITICAL | END_OF_MESSAGE, &[]);

    type Records<'a> = &'a [(u16, &'a [u8])];

    async fn read(records: Records<'_>) -> Result<Request, u16> {
        let mut request = Vec::new();
        for (kind, body) in records {
            push_record(&mut request, *kind, body);
        }
        read_request(request.as_slice()).await
    }

    #[tokio::test]
    async fn requests_negotiate_or_fail_as_specified() {
        let aead = *SUPPORTED.last().unwrap();
        // An unassigned algorithm first, then ours; an unknown record that is not critical.
        let id = aead.id().to_be_bytes();
        let offered = [&[0xff, 0xff], &id[..]].concat();
        let request = Request {
            ntpv4: true,
            aead: Some(aead),
            compliant_128gcm: true,
        };
        let valid: [(u16, &[u8]); 5] = [
            (NEXT, &[0x80, 0, 0, 0]),
            (AEAD_ALGORITHM, &offered),
            (COMPLIANT_128GCM_EXPORT, &[]),
            (0x4000, &[1]),
            END,
        ];
        assert_eq!(read(&valid).await, Ok(request));

        let nothing = Request {
            ntpv4: true,
            aead: None,
            compliant_128gcm: false,
        };
        let unknown_aead = [(NEXT, &[0, 0][..]), (AEAD_ALGORITHM, &[0xff, 0xff]), END];
        assert_eq!(read(&unknown_aead).await, Ok(nothing));

        let aead = (AEAD_ALGORITHM, &id[..]);
        let next = (NEXT, &[0, 0][..]);
        let cases: [(Records<'_>, u16); 11] = [
            (
                &[next, aead, (0xc000, &[]), END],
                UNRECOGNIZED_CRITICAL_RECORD,
            ),
            (&[next, aead], BAD_REQUEST),
            (&[next, aead, (super::PORT, &[1]), END], BAD_REQUEST),
            (
                &[
                    next,
                    aead,
                    (super::PORT, &[0, 123]),
                    (super::PORT, &[0, 123]),
                    END,
                ],
                BAD_REQUEST,
            ),
            (&[aead, END], BAD_REQUEST),
            (&[next, END], BAD_REQUEST),
            (&[next, next, aead, END], BAD_REQUEST),
            (&[next, aead, aead, END], BAD_REQUEST),
            (&[(NEXT, &[0]), aead, END], BAD_REQUEST),
            (&[next, aead, (NEW_COOKIE, &[0]), END], BAD_REQUEST),
            (
                &[next, aead, (0x4000, &[0; super::MAX_REQUEST]), END],
                BAD_REQUEST,
            ),
        ];
        for (records, code) in cases {
            assert_eq!(read(records).await, Err(code), "{records:x?}");
        }
    }

    /// A server on loopback whose NTP port is 1123, and its address.
    async fn start() -> (KeServer, SocketAddr) {
        let chain = include_bytes!("../../testdata/localhost.pem");
        let key = include_bytes!("../../testdata/localhost.key.pem");
        let time = TimeServer::new(Reference::unsynchronized());
        let server = KeServer::new(&time, chain, key)
            .unwrap()
            .ntp_port(1123u16.try_into().unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(server.clone().serve(listener));
        (server, addr)
    }

    #[tokio::test]
    async fn caps_the_connections_of_one_client() {
        let (_server, addr) = start().await;
        let open = async || TcpStream::connect(addr).await.unwrap();
        let mut idle = Vec::new();
        for _ in 0..16 {
            idle.push(open().await);
        }
        // One too many is closed at once.
        let closed = timeout(Duration::from_secs(2), open().await.read_u8()).await;
        assert!(closed.unwrap().is_err());

        // Another gets its place.
        drop(idle.pop());
        tokio::time::sleep(Duration::from_millis(100)).await;
        let waits = timeout(Duration::from_millis(200), open().await.read_u8()).await;
        assert!(waits.is_err(), "{waits:?}");
    }

    async fn connect(addr: SocketAddr, alpn: &[&[u8]]) -> TlsStream<TcpStream> {
        let mut roots = RootCertStore::empty();
        let ca = include_bytes!("../../testdata/ca.der");
        roots.add(CertificateDer::from(&ca[..])).unwrap();
        let mut config = ClientConfig::builder_with_provider(Arc::new(tls_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|alpn| alpn.to_vec()).collect();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let connector = TlsConnector::from(Arc::new(config));
        connector.connect(name, tcp).await.unwrap()
    }

    /// The records a server answers `records` with. Reading them to the end fails unless it
    /// closes with a `close_notify`.
    async fn ask(
        stream: &mut TlsStream<TcpStream>,
        records: Records<'_>,
    ) -> std::io::Result<Vec<(u16, Vec<u8>)>> {
        let mut request = Vec::new();
        for (kind, body) in records {
            push_record(&mut request, *kind, body);
        }
        stream.write_all(&request).await?;
        stream.shutdown().await?;
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await?;
        let (mut rest, mut remaining) = (bytes.as_slice(), bytes.len());
        let mut response = Vec::new();
        while !rest.is_empty() {
            let mut body = Vec::new();
            let kind = read_record(&mut rest, &mut body, &mut remaining).await?;
            response.push((kind, body));
        }
        Ok(response)
    }

    #[tokio::test]
    async fn hands_out_cookies_for_the_keys_of_the_client() {
        let (server, addr) = start().await;
        for (aead, compliant) in SUPPORTED.iter().flat_map(|&a| [(a, false), (a, true)]) {
            let gcm = aead == Aead::AesGcmSiv128;
            let id = aead.id().to_be_bytes();
            let mut request = vec![(NEXT, &[0, 0][..]), (AEAD_ALGORITHM, &id)];
            if compliant {
                request.push((1024, &[]));
            }
            request.push(END);
            let mut stream = connect(addr, &[b"ntske/1"]).await;
            let mut response = ask(&mut stream, &request).await.unwrap();

            let cookies: Vec<_> = response.extract_if(.., |(kind, _)| *kind == 5).collect();
            assert_eq!(cookies.len(), 8);
            let mut expected = vec![(0x8001, vec![0, 0]), (0x8004, id.to_vec())];
            if gcm && compliant {
                expected.push((1024, vec![]));
            }
            expected.push((0x8007, 1123_u16.to_be_bytes().to_vec()));
            expected.push((0x8000, vec![]));
            assert_eq!(response, expected);

            // Without record 1024, chrony expects the algorithm ID of SIV-CMAC.
            let id = if gcm && !compliant { 15 } else { id[1] };
            let export = |direction| {
                let context = [0, 0, 0, id, direction];
                let label = b"EXPORTER-network-time-security";
                let out = Zeroizing::new(vec![0; aead.key_len()]);
                let tls = stream.get_ref().1;
                tls.export_keying_material(out, label, Some(&context))
                    .unwrap()
            };
            let (c2s, s2c) = (export(0), export(1));
            let association = Some(Association { aead, c2s, s2c });
            for (_, cookie) in cookies {
                let keys = &server.time.inner.cookies;
                assert_eq!(keys.open(&cookie, Instant::now()), association);
            }
        }
    }

    #[tokio::test]
    async fn answers_bad_requests_with_an_error() {
        let (_server, addr) = start().await;
        let aead = (AEAD_ALGORITHM, &[0xff, 0xff][..]);
        let next = (NEXT, &[0, 0][..]);
        let error = |code| vec![(0x8002, vec![0, code]), (0x8000, vec![])];
        let cases: [(Records<'_>, _); 4] = [
            (&[next, aead, (0xc000, &[]), END], error(0)),
            (&[next, aead], error(1)),
            // No algorithm, then no protocol, in common.
            (
                &[next, aead, END],
                vec![(0x8001, vec![0, 0]), (0x8004, vec![]), (0x8000, vec![])],
            ),
            (
                &[(NEXT, &[0x80, 0]), END],
                vec![(0x8001, vec![]), (0x8000, vec![])],
            ),
        ];
        for (request, response) in cases {
            let mut stream = connect(addr, &[b"ntske/1"]).await;
            assert_eq!(ask(&mut stream, request).await.unwrap(), response);
        }
        // Without ALPN, this is not NTS-KE.
        let mut stream = connect(addr, &[]).await;
        let response = ask(&mut stream, &[next, aead, END]).await;
        assert!(response.is_err(), "{response:?}");
    }

    #[test]
    fn refuses_unusable_certificates() {
        let chain = include_bytes!("../../testdata/localhost.pem");
        let key = include_bytes!("../../testdata/localhost.key.pem");
        let small = include_bytes!("../../testdata/p256.pem");
        let time = TimeServer::new(Reference::unsynchronized());
        let server = KeServer::new(&time, chain, key).unwrap();
        for (chain, key) in [(&small[..], &small[..]), (chain, small), (key, key)] {
            let result = server.set_certificate(chain, key);
            assert!(matches!(result, Err(Error::Certificate(_))), "{result:?}");
        }
        assert!(server.set_certificate(chain, key).is_ok());
    }
}
