//! NTS Key Establishment (RFC 8915 §4): a TLS 1.3 exchange that negotiates an AEAD
//! algorithm and hands out keys and cookies.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::sleep;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use super::{MAX_COOKIE_LEN, NtsConfig, Session};
use crate::crypto::{self, Aead, Key};
use crate::error::Error;
use crate::servers::{NTP_PORT, Server, lookup};

const ALPN: &[u8] = b"ntske/1";
const EXPORTER_LABEL: &[u8] = b"EXPORTER-network-time-security";
/// RFC 8915 §4: clients SHOULD accept responses of at least 65536 octets.
const MAX_RESPONSE: usize = 65_536;
const NTPV4: u16 = 0;
const CRITICAL: u16 = 0x8000;

const END_OF_MESSAGE: u16 = 0;
const NEXT_PROTOCOL: u16 = 1;
const ERROR: u16 = 2;
const WARNING: u16 = 3;
const AEAD_ALGORITHM: u16 = 4;
const NEW_COOKIE: u16 = 5;
const SERVER: u16 = 6;
const PORT: u16 = 7;
/// Asks for RFC 8915 keys with AES-128-GCM-SIV: chrony 4.4 and later derive them with
/// SIV-CMAC's algorithm ID unless both sides send this record (IANA, chrony's
/// `nts-compliant-128gcm` specification).
const COMPLIANT_128GCM_EXPORT: u16 = 1024;

/// RFC 8305 §5: the recommended delay between connection attempts.
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Runs NTS-KE with `server`, returning a session for its NTP server.
pub(super) async fn establish(server: &Server, config: &NtsConfig) -> Result<Session, Error> {
    let tls = |err: &dyn std::fmt::Display| Error::Tls(err.to_string());
    let name = ServerName::try_from(server.host.clone()).map_err(|err| tls(&err))?;
    let connector = TlsConnector::from(Arc::new(client_config(config)?));

    let tcp = connect(lookup(&server.host, server.port).await).await?;
    let peer = tcp.peer_addr().map_err(|err| tls(&err))?.ip();
    tcp.set_nodelay(true).map_err(|err| tls(&err))?;

    let mut stream = connector
        .connect(name, tcp)
        .await
        .map_err(|err| tls(&err))?;
    if stream.get_ref().1.alpn_protocol() != Some(ALPN) {
        return Err(Error::Tls("server did not accept ALPN ntske/1".into()));
    }
    stream
        .write_all(&request())
        .await
        .map_err(|err| tls(&err))?;
    stream.flush().await.map_err(|err| tls(&err))?;

    let response = read_response(&mut stream).await?;

    let connection = stream.get_ref().1;
    let exporter_id = if response.aead == Aead::AesGcmSiv128 && !response.compliant_128gcm {
        NONCOMPLIANT_128GCM_EXPORTER_ID
    } else {
        response.aead.id()
    };
    let key = |direction: u8| {
        let [id_hi, id_lo] = exporter_id.to_be_bytes();
        let context = [0, 0, id_hi, id_lo, direction];
        let bytes = connection
            .export_keying_material(
                Zeroizing::new(vec![0; response.aead.key_len()]),
                EXPORTER_LABEL,
                Some(&context),
            )
            .map_err(|err| tls(&err))?;
        Key::new(response.aead, &bytes)
    };
    let (c2s, s2c) = (key(0)?, key(1)?);
    // close_notify (RFC 8915 §4); the response is already complete.
    let _closed = stream.shutdown().await;

    let host = response.server.unwrap_or_else(|| peer.to_string());
    let port = response.port.unwrap_or(NTP_PORT);
    let addr = match host.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, port),
        Err(_) => *lookup(host.trim_end_matches('.'), port)
            .await
            .first()
            .ok_or(Error::Resolve)?,
    };
    Ok(Session::new(
        addr,
        response.aead,
        c2s,
        s2c,
        response.cookies,
    ))
}

/// Connects to the first of `addrs` to answer, starting one more attempt every
/// [`ATTEMPT_DELAY`] (RFC 8305), so an address that never answers does not use up the
/// time allowed for the key exchange.
async fn connect(addrs: Vec<SocketAddr>) -> Result<TcpStream, Error> {
    let mut attempts = JoinSet::new();
    for (index, addr) in (0u32..).zip(addrs) {
        attempts.spawn(async move {
            sleep(ATTEMPT_DELAY.saturating_mul(index)).await;
            TcpStream::connect(addr).await
        });
    }
    let mut error = Error::Resolve;
    while let Some(attempt) = attempts.join_next().await {
        match attempt {
            Ok(Ok(tcp)) => return Ok(tcp),
            Ok(Err(err)) => error = Error::Tls(err.to_string()),
            Err(_) => {}
        }
    }
    Err(error)
}

fn client_config(config: &NtsConfig) -> Result<ClientConfig, Error> {
    let tls = |err: rustls::Error| Error::Tls(err.to_string());
    let provider = Arc::new(crypto::tls_provider());
    let mut roots = RootCertStore::empty();
    match &config.roots {
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        Some(ders) => {
            for der in ders {
                roots.add(CertificateDer::from(der.clone())).map_err(tls)?;
            }
        }
    }
    // RFC 8915 §3: never below TLS 1.3.
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls)?;
    let mut client = match config.verify_time {
        None => builder.with_root_certificates(roots).with_no_client_auth(),
        Some(time) => {
            let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|err| Error::Tls(err.to_string()))?;
            let now =
                UnixTime::since_unix_epoch(time.duration_since(UNIX_EPOCH).unwrap_or_default());
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(VerifyAt { inner, now }))
                .with_no_client_auth()
        }
    };
    client.alpn_protocols = vec![ALPN.to_vec()];
    Ok(client)
}

/// The `WebPKI` verifier, checking certificate validity at a given time instead of the
/// system clock's (RFC 8915 §8.5).
#[derive(Debug)]
struct VerifyAt {
    inner: Arc<WebPkiServerVerifier>,
    now: UnixTime,
}

impl ServerCertVerifier for VerifyAt {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            self.now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// The exporter context's algorithm ID for AES-128-GCM-SIV keys when the server did not
/// confirm [`COMPLIANT_128GCM_EXPORT`]: `AEAD_AES_SIV_CMAC_256`'s.
const NONCOMPLIANT_128GCM_EXPORTER_ID: u16 = 15;

/// `NTPv4`, the supported AEAD algorithms in order of preference, end of message.
pub(super) fn request() -> Vec<u8> {
    let mut out = Vec::new();
    push_record(&mut out, CRITICAL | NEXT_PROTOCOL, &NTPV4.to_be_bytes());
    let ids: Vec<u8> = crypto::SUPPORTED
        .iter()
        .flat_map(|aead| aead.id().to_be_bytes())
        .collect();
    push_record(&mut out, CRITICAL | AEAD_ALGORITHM, &ids);
    if crypto::SUPPORTED.contains(&Aead::AesGcmSiv128) {
        push_record(&mut out, COMPLIANT_128GCM_EXPORT, &[]);
    }
    push_record(&mut out, CRITICAL | END_OF_MESSAGE, &[]);
    out
}

pub(super) fn push_record(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    out.extend(kind.to_be_bytes());
    out.extend(u16::try_from(body.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend(body);
}

/// A validated NTS-KE response.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Response {
    pub(super) aead: Aead,
    pub(super) cookies: Vec<Vec<u8>>,
    pub(super) server: Option<String>,
    pub(super) port: Option<u16>,
    pub(super) compliant_128gcm: bool,
}

/// Reads each record once, even when TLS splits a record across reads.
async fn read_response(stream: impl AsyncRead + Unpin) -> Result<Response, Error> {
    let mut reader = BufReader::new(stream);
    let mut remaining = MAX_RESPONSE;
    let mut buffer = Vec::new();
    let mut protocol = None;
    let mut aead = None;
    let mut cookies = Vec::new();
    let mut server = None;
    let mut port = None;
    let mut compliant_128gcm = false;
    loop {
        let read_error = |err: std::io::Error| match err.kind() {
            std::io::ErrorKind::UnexpectedEof => Error::KeProtocol,
            _ => Error::Tls(err.to_string()),
        };
        remaining = remaining.checked_sub(4).ok_or(Error::KeProtocol)?;
        let kind = reader.read_u16().await.map_err(read_error)?;
        let len = usize::from(reader.read_u16().await.map_err(read_error)?);
        remaining = remaining.checked_sub(len).ok_or(Error::KeProtocol)?;
        buffer.resize(len, 0);
        reader.read_exact(&mut buffer).await.map_err(read_error)?;
        let body = buffer.as_slice();
        if matches!(kind, END_OF_MESSAGE | NEXT_PROTOCOL | ERROR | WARNING) {
            return Err(Error::KeProtocol);
        }
        let once = |slot: bool| if slot { Err(Error::KeProtocol) } else { Ok(()) };
        match kind & !CRITICAL {
            END_OF_MESSAGE if body.is_empty() => break,
            NEXT_PROTOCOL => {
                once(protocol.is_some())?;
                protocol = Some(u16_value(body)?);
            }
            ERROR => return Err(Error::KeServerError(u16_value(body)?)),
            WARNING => return Err(Error::KeServerWarning(u16_value(body)?)),
            AEAD_ALGORITHM => {
                once(aead.is_some())?;
                aead = Some(Aead::from_id(u16_value(body)?).ok_or(Error::KeProtocol)?);
            }
            NEW_COOKIE if !body.is_empty() && body.len() <= MAX_COOKIE_LEN => {
                if cookies.len() < super::MAX_COOKIES {
                    cookies.push(body.to_vec());
                }
            }
            SERVER => {
                once(server.is_some())?;
                let host = std::str::from_utf8(body).map_err(|_e| Error::KeProtocol)?;
                if host.is_empty() || !host.is_ascii() {
                    return Err(Error::KeProtocol);
                }
                server = Some(host.to_owned());
            }
            PORT => {
                once(port.is_some())?;
                port = Some(u16_value(body)?);
            }
            COMPLIANT_128GCM_EXPORT if body.is_empty() => compliant_128gcm = true,
            _ if kind & CRITICAL != 0 => return Err(Error::KeProtocol),
            _ => {}
        }
    }
    // The server must speak exactly NTPv4, as offered, and hand out cookies that fit.
    if protocol != Some(NTPV4) || cookies.is_empty() {
        return Err(Error::KeProtocol);
    }
    Ok(Response {
        aead: aead.ok_or(Error::KeProtocol)?,
        cookies,
        server,
        port,
        compliant_128gcm,
    })
}

fn u16_value(body: &[u8]) -> Result<u16, Error> {
    Ok(u16::from_be_bytes(
        body.try_into().map_err(|_e| Error::KeProtocol)?,
    ))
}

/// When to give up on a server after `failures` failed exchanges: 10 s × 1.5^(n−1),
/// up to five days (RFC 8915 §4.2).
pub(super) fn backoff(failures: u32) -> Duration {
    const MAX: u64 = 432_000;
    let mut secs = 10u64;
    for _ in 1..failures {
        secs = secs.saturating_add(secs.div_euclid(2));
        if secs >= MAX {
            break;
        }
    }
    Duration::from_secs(secs.min(MAX))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::time::Duration;

    use super::{
        AEAD_ALGORITHM, CRITICAL, END_OF_MESSAGE, ERROR, NEW_COOKIE, NEXT_PROTOCOL, PORT, Response,
        SERVER, backoff, connect, push_record, read_response,
    };
    use crate::crypto::SUPPORTED;
    use crate::error::Error;

    #[tokio::test]
    async fn requires_a_complete_response() {
        let cookie: Vec<u8> = (0..rand::random_range(1..200))
            .map(|_| rand::random())
            .collect();
        let aead = SUPPORTED[rand::random_range(0..SUPPORTED.len())];
        let mut data = Vec::new();
        push_record(&mut data, CRITICAL | NEXT_PROTOCOL, &[0, 0]);
        push_record(&mut data, AEAD_ALGORITHM, &aead.id().to_be_bytes());
        push_record(&mut data, NEW_COOKIE, &cookie);
        push_record(&mut data, SERVER, b"ntp.example.");
        push_record(&mut data, PORT, &1234u16.to_be_bytes());
        push_record(&mut data, 0x4000, b"ignored: not critical");
        for (kind, body) in [
            (END_OF_MESSAGE, &[][..]),
            (CRITICAL | END_OF_MESSAGE, &[1][..]),
        ] {
            let mut invalid = data.clone();
            push_record(&mut invalid, kind, body);
            assert_eq!(
                read_response(invalid.as_slice()).await,
                Err(Error::KeProtocol)
            );
        }
        assert_eq!(read_response(data.as_slice()).await, Err(Error::KeProtocol));

        let padding = super::MAX_RESPONSE
            .checked_sub(data.len().saturating_add(8))
            .unwrap();
        push_record(&mut data, 0x4000, &vec![0; padding]);
        let mut oversized = data.clone();
        push_record(&mut oversized, 0x4000, &[]);
        push_record(&mut oversized, CRITICAL | END_OF_MESSAGE, &[]);
        assert_eq!(
            read_response(oversized.as_slice()).await,
            Err(Error::KeProtocol)
        );

        push_record(&mut data, CRITICAL | END_OF_MESSAGE, &[]);
        assert_eq!(
            read_response(data.as_slice()).await,
            Ok(Response {
                aead,
                cookies: vec![cookie],
                server: Some("ntp.example.".into()),
                port: Some(1234),
                compliant_128gcm: false,
            })
        );
    }

    #[tokio::test]
    async fn rejects_errors_and_unknown_critical_records() {
        let response = async |kind: u16, body: &[u8]| {
            let mut data = Vec::new();
            push_record(&mut data, kind, body);
            push_record(&mut data, CRITICAL | END_OF_MESSAGE, &[]);
            read_response(data.as_slice()).await
        };
        let code = rand::random();
        assert_eq!(
            response(CRITICAL | ERROR, &u16::to_be_bytes(code)).await,
            Err(Error::KeServerError(code))
        );
        assert_eq!(
            response(CRITICAL | 0x1234, &[]).await,
            Err(Error::KeProtocol)
        );
        // No protocol, algorithm or cookie.
        assert_eq!(response(0x1234, &[]).await, Err(Error::KeProtocol));
    }

    #[tokio::test]
    async fn connects_past_an_unresponsive_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        // RFC 5737 TEST-NET-1: nothing answers there.
        let silent = std::net::SocketAddr::from(([192, 0, 2, 1], 4460));
        let connecting = connect(vec![silent, local]);
        let tcp = tokio::time::timeout(Duration::from_secs(2), connecting).await;
        assert_eq!(tcp.unwrap().unwrap().peer_addr().unwrap(), local);
    }

    #[test]
    fn backs_off_exponentially_up_to_five_days() {
        assert_eq!(backoff(1), Duration::from_secs(10));
        assert_eq!(backoff(3), Duration::from_secs(22));
        assert_eq!(backoff(100), Duration::from_hours(120));
    }
}
