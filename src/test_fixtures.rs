//! Fake servers on loopback, for tests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::time::{Duration, SystemTime};

use tokio::net::UdpSocket;

use crate::client::servers::Server;
use crate::packet::{Header, MODE_SERVER};
use crate::time::{timestamp, unix_nanos};

/// A stratum 1 answer to `request` from a clock `skew_nanos` ahead of the local one.
pub(crate) fn answer(request: &Header, skew_nanos: i128) -> Header {
    let now = timestamp(unix_nanos(SystemTime::now()) + skew_nanos);
    Header {
        version: request.version,
        mode: MODE_SERVER,
        stratum: 1,
        precision: -24,
        reference_id: *b"GPS\0",
        reference: now.wrapping_sub(1 << 32),
        origin: request.transmit,
        receive: now,
        transmit: now,
        ..Header::default()
    }
}

/// A plain NTP server on loopback, `skew_nanos` ahead.
pub(crate) async fn serve_ntp(skew_nanos: i128) -> Server {
    serve_ntp_with(skew_nanos, Duration::ZERO, usize::MAX).await
}

/// A plain NTP server on loopback, `skew_nanos` ahead, claiming `root_dispersion`, that
/// falls silent after `answers` responses.
pub(crate) async fn serve_ntp_with(
    skew_nanos: i128,
    root_dispersion: Duration,
    answers: usize,
) -> Server {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let root_dispersion = u32::try_from(root_dispersion.as_micros() * 65_536 / 1_000_000).unwrap();
    tokio::spawn(async move {
        let mut buf = [0; 2048];
        let mut left = answers;
        while let Ok((len, from)) = socket.recv_from(&mut buf).await {
            if let Some((request, _)) = Header::decode(&buf[..len])
                && left > 0
            {
                left -= 1;
                let response = Header {
                    root_dispersion,
                    ..answer(&request, skew_nanos)
                };
                socket.send_to(&response.encode(), from).await.unwrap();
            }
        }
    });
    Server {
        port: addr.port(),
        ..Server::ntp("127.0.0.1")
    }
}

#[cfg(feature = "nts")]
pub(crate) use nts::{FakeNts, nts_ca, serve_nts, session_pair};

#[cfg(feature = "nts")]
mod nts {
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use rustls::ServerConfig;
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, UdpSocket};
    use tokio_rustls::TlsAcceptor;

    use super::answer;
    use crate::client::nts::Session;
    use crate::client::servers::Server;
    use crate::crypto::{Aead, Key, SUPPORTED, tls_provider};
    use crate::packet::{HEADER_LEN, Header, extensions, push_extension};

    const CA: &[u8] = include_bytes!("../testdata/ca.der");
    const CERT: &[u8] = include_bytes!("../testdata/localhost.pem");
    const KEY: &[u8] = include_bytes!("../testdata/localhost.key.pem");

    type Keys = (Vec<u8>, Vec<u8>);

    /// The NTP half of an NTS server: it maps cookies to keys.
    #[derive(Debug)]
    pub(crate) struct FakeNts {
        aead: Aead,
        keys: Mutex<HashMap<Vec<u8>, Keys>>,
        pub(crate) skew_nanos: i128,
    }

    impl FakeNts {
        fn new(aead: Aead, skew_nanos: i128) -> Self {
            Self {
                aead,
                keys: Mutex::default(),
                skew_nanos,
            }
        }

        fn issue(&self, keys: &Keys) -> Vec<u8> {
            let cookie: Vec<u8> = (0..100).map(|_| rand::random()).collect();
            self.keys
                .lock()
                .unwrap()
                .insert(cookie.clone(), keys.clone());
            cookie
        }

        /// An authenticated response, or `None` if the request does not verify.
        pub(crate) fn respond(&self, request: &[u8]) -> Option<Vec<u8>> {
            let (header, rest) = Header::decode(request)?;
            let fields = extensions(rest)?;
            let uid = fields.iter().find(|f| f.kind == 0x0104)?.value;
            let cookie = fields.iter().find(|f| f.kind == 0x0204)?.value;
            let placeholders = fields.iter().filter(|f| f.kind == 0x0304).count();
            let auth = fields.iter().find(|f| f.kind == 0x0404)?;
            let keys = self.keys.lock().unwrap().get(cookie)?.clone();

            let body = auth.value;
            let nonce_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
            let tag_len = usize::from(u16::from_be_bytes([body[2], body[3]]));
            let nonce = &body[4..4 + nonce_len];
            let tag_start = 4 + nonce_len.next_multiple_of(4);
            let c2s = Key::new(self.aead, &keys.0).ok()?;
            c2s.open(
                nonce,
                &request[..HEADER_LEN + auth.start],
                &body[tag_start..tag_start + tag_len],
            )?;

            let mut response = answer(&header, self.skew_nanos).encode().to_vec();
            push_extension(&mut response, 0x0104, uid)?;
            let mut plaintext = Vec::new();
            for _ in 0..=placeholders {
                push_extension(&mut plaintext, 0x0204, &self.issue(&keys))?;
            }
            let nonce: [u8; 16] = rand::random();
            let nonce = &nonce[..self.aead.nonce_len()];
            let s2c = Key::new(self.aead, &keys.1).ok()?;
            let ciphertext = s2c.seal(nonce, &response, &plaintext)?;
            let mut auth = Vec::new();
            auth.extend(u16::try_from(nonce.len()).ok()?.to_be_bytes());
            auth.extend(u16::try_from(ciphertext.len()).ok()?.to_be_bytes());
            auth.extend(nonce);
            auth.resize(auth.len().next_multiple_of(4), 0);
            auth.extend(&ciphertext);
            push_extension(&mut response, 0x0404, &auth)?;
            Some(response)
        }

        /// Invalidates every cookie issued so far.
        pub(crate) fn forget(&self) {
            self.keys.lock().unwrap().clear();
        }

        /// An `NTSN` Kiss-o'-Death for `request`.
        pub(crate) fn nak(request: &[u8]) -> Vec<u8> {
            let (header, rest) = Header::decode(request).unwrap();
            let uid = extensions(rest).unwrap()[0].value;
            let mut response = Header {
                stratum: 0,
                reference_id: *b"NTSN",
                ..answer(&header, 0)
            }
            .encode()
            .to_vec();
            push_extension(&mut response, 0x0104, uid).unwrap();
            response
        }
    }

    pub(crate) fn nts_ca() -> Vec<u8> {
        CA.to_vec()
    }

    /// A client session and the server that issued its cookies.
    pub(crate) fn session_pair() -> (Session, FakeNts) {
        let aead = SUPPORTED[rand::random_range(0..SUPPORTED.len())];
        let random_key = || {
            (0..aead.key_len())
                .map(|_| rand::random())
                .collect::<Vec<u8>>()
        };
        let keys = (random_key(), random_key());
        let server = FakeNts::new(aead, 0);
        let cookies = (0..8).map(|_| server.issue(&keys)).collect();
        let session = Session::new(
            SocketAddr::from(([127, 0, 0, 1], 123)),
            aead,
            Key::new(aead, &keys.0).unwrap(),
            Key::new(aead, &keys.1).unwrap(),
            cookies,
        );
        (session, server)
    }

    /// An NTS-KE and NTS server on loopback, `skew_nanos` ahead. The certificate is for
    /// `localhost`, issued by [`nts_ca`]. A forged NAK outruns every response.
    pub(crate) async fn serve_nts(skew_nanos: i128) -> (Server, Arc<FakeNts>) {
        let fake = Arc::new(FakeNts::new(SUPPORTED[0], skew_nanos));

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ntp_port = udp.local_addr().unwrap().port();
        let ntp = Arc::clone(&fake);
        tokio::spawn(async move {
            let mut buf = [0; 2048];
            while let Ok((len, from)) = udp.recv_from(&mut buf).await {
                udp.send_to(&FakeNts::nak(&buf[..len]), from).await.unwrap();
                if let Some(response) = ntp.respond(&buf[..len]) {
                    udp.send_to(&response, from).await.unwrap();
                }
            }
        });

        let mut tls = ServerConfig::builder_with_provider(Arc::new(tls_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(CERT).unwrap()],
                PrivateKeyDer::from_pem_slice(KEY).unwrap(),
            )
            .unwrap();
        tls.alpn_protocols = vec![b"ntske/1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ke_port = listener.local_addr().unwrap().port();
        let ke = Arc::clone(&fake);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                // Clients that reject the certificate abort the handshake.
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    continue;
                };
                // The client's request ends with an End of Message record.
                let mut request = Vec::new();
                while !request.ends_with(&[0x80, 0, 0, 0]) {
                    let mut chunk = [0; 512];
                    let len = stream.read(&mut chunk).await.unwrap();
                    request.extend(&chunk[..len]);
                }
                let connection = stream.get_ref().1;
                let id = ke.aead.id().to_be_bytes();
                let export = |direction| {
                    connection
                        .export_keying_material(
                            vec![0; ke.aead.key_len()],
                            b"EXPORTER-network-time-security",
                            Some(&[0, 0, id[0], id[1], direction]),
                        )
                        .unwrap()
                };
                let keys = (export(0), export(1));

                let mut response = Vec::new();
                let mut record = |kind: u16, body: &[u8]| {
                    response.extend(kind.to_be_bytes());
                    response.extend(u16::try_from(body.len()).unwrap().to_be_bytes());
                    response.extend(body);
                };
                record(0x8001, &[0, 0]);
                record(0x8004, &id);
                // Confirms the RFC 8915 exporter context for AES-128-GCM-SIV.
                if ke.aead == Aead::AesGcmSiv128 && request.windows(4).any(|r| r == [4, 0, 0, 0]) {
                    record(0x0400, &[]);
                }
                record(0x0006, b"127.0.0.1");
                record(0x0007, &ntp_port.to_be_bytes());
                for _ in 0..8 {
                    record(0x0005, &ke.issue(&keys));
                }
                record(0x8000, &[]);
                stream.write_all(&response).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });
        (
            Server {
                port: ke_port,
                ..Server::nts("localhost")
            },
            fake,
        )
    }
}
