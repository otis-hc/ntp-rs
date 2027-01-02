#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::time::{Duration, SystemTime};

use tokio::net::UdpSocket;

use super::{Reference, TimeServer};
use crate::packet::{HEADER_LEN, Header, MODE_CLIENT, MODE_SERVER};
use crate::time::{Leap, timestamp, unix_nanos};

fn respond(server: &TimeServer, request: &[u8]) -> Option<Vec<u8>> {
    let mut response = Vec::new();
    server.respond(request, Duration::ZERO, &mut response)?;
    Some(response)
}

fn request() -> Header {
    Header {
        version: rand::random_range(1..=4),
        mode: MODE_CLIENT,
        poll: rand::random(),
        transmit: rand::random(),
        ..Header::default()
    }
}

#[test]
fn answers_clients_from_the_reference() {
    let mut reference = Reference::system(rand::random_range(1..16), rand::random());
    reference.leap = Leap::Insert;
    reference.root_delay = Duration::from_millis(1_500);
    reference.root_dispersion = Duration::from_nanos(1);
    let server = TimeServer::new(reference);

    let request = request();
    let age = Duration::from_millis(rand::random_range(0..1_000));
    let before = timestamp(unix_nanos(SystemTime::now() - age));
    let mut bytes = Vec::new();
    server.respond(&request.encode(), age, &mut bytes).unwrap();
    let after = timestamp(unix_nanos(SystemTime::now()));
    let (response, rest) = Header::decode(&bytes).unwrap();
    assert_eq!(rest, []);
    assert!(before <= response.receive && response.transmit <= after);
    let held = (u128::from(response.transmit - response.receive) * 1_000_000_000) >> 32;
    assert!(held + 1 >= age.as_nanos(), "{held} ns, not {age:?}");
    let expected = Header {
        leap: 1,
        version: request.version,
        mode: MODE_SERVER,
        stratum: reference.stratum,
        poll: request.poll,
        precision: -23,
        root_delay: 0x0001_8000,
        root_dispersion: 1,
        reference_id: reference.id,
        reference: response.receive,
        origin: request.transmit,
        receive: response.receive,
        transmit: response.transmit,
    };
    assert_eq!(response, expected);
}

#[test]
fn ignores_what_is_not_a_client_request() {
    let server = TimeServer::new(Reference::system(1, *b"PPS\0"));
    for mode in (0..8).filter(|&mode| mode != MODE_CLIENT) {
        let packet = Header { mode, ..request() };
        assert_eq!(respond(&server, &packet.encode()), None, "mode {mode}");
    }
    for version in [0, 5, 6, 7] {
        let request = Header {
            version,
            ..request()
        };
        assert_eq!(respond(&server, &request.encode()), None, "{version}");
    }
    assert_eq!(
        respond(&server, &request().encode()[..HEADER_LEN - 1]),
        None
    );
}

#[test]
fn admits_to_being_unsynchronized() {
    let server = TimeServer::new(Reference::unsynchronized());
    let state = |server: &TimeServer| {
        let response = respond(server, &request().encode()).unwrap();
        let (header, _) = Header::decode(&response).unwrap();
        (header.leap, header.stratum, header.reference_id)
    };
    assert_eq!(state(&server), (3, 0, *b"INIT"));
    server.set_reference(Reference::system(1, *b"PPS\0"));
    assert_eq!(state(&server), (0, 1, *b"PPS\0"));
}

#[tokio::test]
async fn goes_on_after_junk() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let server = TimeServer::new(Reference::system(1, *b"PPS\0"));
    tokio::spawn(server.serve(socket));

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(addr).await.unwrap();
    let mut oversized = vec![0; 60_000];
    oversized[..HEADER_LEN].copy_from_slice(&request().encode());
    let request = request();
    for junk in [&[][..], &rand::random::<[u8; 47]>(), &oversized] {
        client.send(junk).await.unwrap();
    }
    client.send(&request.encode()).await.unwrap();
    // Only the last one is answered.
    let mut response = [0; 2048];
    let reply = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut response));
    assert_eq!(reply.await.unwrap().unwrap(), HEADER_LEN);
    let (header, _) = Header::decode(&response).unwrap();
    assert_eq!(header.origin, request.transmit);
}

#[cfg(feature = "client")]
mod with_client {
    use std::time::Duration;

    use tokio::net::UdpSocket;

    use crate::test_fixtures::serve_ntp;
    use crate::{Client, Config, Reference, Server, TimeServer};

    fn config() -> Config {
        Config {
            timeout: Duration::from_millis(500),
            samples: 2,
            interval: Duration::from_millis(5),
            min_servers: 1,
            ..Config::default()
        }
    }

    async fn start(server: TimeServer) -> u16 {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(server.serve(socket));
        port
    }

    #[tokio::test]
    async fn passes_on_a_measured_time() {
        let skew = rand::random_range(-3_600_000_000_000..3_600_000_000_000_i64);
        let client = Client::new(config());
        let upstream = serve_ntp(skew.into()).await;
        let time = client.measure(&[upstream]).await.unwrap();

        let server = TimeServer::new(Reference::measured(&time));
        let server = Server {
            port: start(server).await,
            ..Server::ntp("127.0.0.1")
        };
        let sample = client.query(&server).await.unwrap();
        let error = sample.offset.as_nanos() - skew;
        assert!(error.abs() < 1_000_000, "off by {error} ns");
        assert_eq!((sample.stratum, sample.reference_id), (2, [127, 0, 0, 1]));
        let claimed = sample.root_delay / 2 + sample.root_dispersion;
        assert!(claimed >= time.root_distance, "{claimed:?}");
    }

    #[cfg(feature = "nts")]
    #[tokio::test]
    async fn nts_end_to_end() {
        use tokio::net::TcpListener;

        use crate::test_fixtures::nts_ca;
        use crate::{Error, KeServer, NtsConfig};

        let chain = include_bytes!("../../testdata/localhost.pem");
        let key = include_bytes!("../../testdata/localhost.key.pem");
        let time = TimeServer::new(Reference::system(1, *b"PPS\0"));
        let ke = KeServer::new(&time, chain, key).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = Server {
            port: listener.local_addr().unwrap().port(),
            ..Server::nts("localhost")
        };
        let ntp_port = start(time).await;
        tokio::spawn(ke.ntp_port(ntp_port.try_into().unwrap()).serve(listener));

        // More exchanges than one key exchange has cookies for.
        let client = Client::new(Config {
            samples: 10,
            nts: NtsConfig {
                roots: Some(vec![nts_ca()]),
                ..NtsConfig::default()
            },
            ..config()
        });
        let sample = client.query(&server).await.unwrap();
        assert_eq!(sample.addr.port(), ntp_port);
        assert!(sample.offset.as_nanos().abs() < 1_000_000);

        // The certificate is not from a public CA.
        let result = Client::new(config()).query(&server).await;
        assert!(matches!(result, Err(Error::Tls(_))), "{result:?}");
    }
}

#[cfg(feature = "nts")]
mod nts {
    use tokio::time::Instant;
    use zeroize::Zeroizing;

    use super::{request, respond};
    use crate::crypto::{Key, SUPPORTED};
    use crate::nts::{
        AUTHENTICATOR, COOKIE, COOKIE_PLACEHOLDER, UNIQUE_IDENTIFIER, open_authenticator,
        push_authenticator,
    };
    use crate::packet::{HEADER_LEN, Header, extensions, push_extension};
    use crate::server::cookies::Association;
    use crate::{Reference, TimeServer};

    fn server() -> TimeServer {
        TimeServer::new(Reference::system(1, *b"PPS\0"))
    }

    fn association() -> Association {
        let aead = SUPPORTED[rand::random_range(0..SUPPORTED.len())];
        let key = || Zeroizing::new((0..aead.key_len()).map(|_| rand::random()).collect());
        Association {
            aead,
            c2s: key(),
            s2c: key(),
        }
    }

    /// An authentic request with `cookie` and placeholders of these lengths.
    fn protected(association: &Association, cookie: &[u8], placeholders: &[usize]) -> Vec<u8> {
        let uid: [u8; 32] = rand::random();
        let header = Header {
            version: 4,
            ..request()
        };
        let mut packet = header.encode().to_vec();
        push_extension(&mut packet, UNIQUE_IDENTIFIER, &uid).unwrap();
        push_extension(&mut packet, COOKIE, cookie).unwrap();
        for &len in placeholders {
            push_extension(&mut packet, COOKIE_PLACEHOLDER, &vec![0; len]).unwrap();
        }
        let c2s = Key::new(association.aead, &association.c2s).unwrap();
        push_authenticator(&mut packet, &c2s, &[]).unwrap();
        packet
    }

    fn cookie(server: &TimeServer, association: &Association) -> Vec<u8> {
        let keys = &server.inner.cookies;
        keys.issue(association, 1, Instant::now())
            .unwrap()
            .remove(0)
    }

    #[test]
    fn returns_a_cookie_per_valid_placeholder() {
        returns_cookies(rand::random_range(0..8));
        // No more than eight.
        returns_cookies(8);
    }

    fn returns_cookies(valid: usize) {
        let (server, association) = (server(), association());
        let cookie = cookie(&server, &association);
        // One of the wrong length does not count, nor one that is not authenticated.
        let mut placeholders = vec![cookie.len(); valid];
        placeholders.push(cookie.len() + 4);
        let mut request = protected(&association, &cookie, &placeholders);
        push_extension(&mut request, COOKIE_PLACEHOLDER, &cookie).unwrap();
        request.extend([0; 3]); // Garbage at the end does no harm.
        let response = respond(&server, &request).unwrap();

        let fields = extensions(&response[HEADER_LEN..]).unwrap();
        let kinds: Vec<u16> = fields.iter().map(|field| field.kind).collect();
        assert_eq!(kinds, [UNIQUE_IDENTIFIER, AUTHENTICATOR]);
        assert_eq!(response[HEADER_LEN..][..36], request[HEADER_LEN..][..36]);
        let s2c = Key::new(association.aead, &association.s2c).unwrap();
        let plaintext = open_authenticator(&response, &fields[1], &s2c).unwrap();
        let cookies = extensions(&plaintext).unwrap();
        assert_eq!(cookies.len(), (valid + 1).min(8));
        for field in cookies {
            assert_eq!(field.kind, COOKIE);
            let opened = server.inner.cookies.open(field.value, Instant::now());
            assert_eq!(opened.as_ref(), Some(&association));
        }
    }

    #[test]
    fn refuses_what_it_cannot_authenticate() {
        let (server, association) = (server(), association());
        let cookie = cookie(&server, &association);
        let nak = |request: &[u8]| {
            let response = respond(&server, request).unwrap();
            let (header, rest) = Header::decode(&response).unwrap();
            assert_eq!((header.stratum, header.reference_id), (0, *b"NTSN"));
            assert_eq!(
                rest,
                &request[HEADER_LEN..][..36],
                "the unique identifier alone"
            );
        };
        // Another server's cookie, and the keys of another client.
        nak(&protected(
            &association,
            &self::cookie(&self::server(), &association),
            &[],
        ));
        let other = Association {
            c2s: Zeroizing::new(association.c2s.iter().map(|b| !b).collect()),
            s2c: association.s2c.clone(),
            ..association
        };
        nak(&protected(&other, &cookie, &[]));
        let mut tampered = protected(&association, &cookie, &[]);
        tampered[rand::random_range(1..HEADER_LEN)] ^= 1;
        nak(&tampered);
    }

    #[test]
    fn ignores_incomplete_or_ambiguous_requests() {
        let (server, association) = (server(), association());
        let cookie = cookie(&server, &association);
        let mut packet = request().encode().to_vec();
        let uid = rand::random::<[u8; 32]>();
        push_extension(&mut packet, UNIQUE_IDENTIFIER, &uid[..28]).unwrap();
        assert_eq!(respond(&server, &packet), None);

        packet.truncate(HEADER_LEN);
        push_extension(&mut packet, UNIQUE_IDENTIFIER, &uid).unwrap();
        push_extension(&mut packet, COOKIE, &cookie).unwrap();
        assert_eq!(respond(&server, &packet), None);

        let key = Key::new(association.aead, &association.c2s).unwrap();
        for (kind, value) in [(COOKIE, &cookie[..]), (UNIQUE_IDENTIFIER, &uid[..])] {
            let mut duplicate = packet.clone();
            push_extension(&mut duplicate, kind, value).unwrap();
            push_authenticator(&mut duplicate, &key, &[]).unwrap();
            assert_eq!(respond(&server, &duplicate), None);
        }
        push_authenticator(&mut packet, &key, &[0; 4]).unwrap();
        assert_eq!(respond(&server, &packet), None);
    }

    #[test]
    fn never_amplifies() {
        let (server, association) = (server(), association());
        // Echoing this 8-byte field would pad it to 16.
        let mut short = request().encode().to_vec();
        short.extend([0x01, 0x04, 0, 8, 1, 2, 3, 4]);
        assert_eq!(respond(&server, &short), None);

        let cookie = cookie(&server, &association);
        for _ in 0..20_000 {
            let placeholders = vec![cookie.len(); rand::random_range(0..9)];
            let mut request = protected(&association, &cookie, &placeholders);
            for _ in 0..rand::random_range(0..4) {
                // Mostly in the fields' types and lengths.
                let word = rand::random_range(0..request.len() / 4) * 4;
                let at = word + rand::random_range(0..4);
                request[at] = rand::random();
            }
            request.truncate(rand::random_range(0..=request.len() * 2));
            if let Some(response) = respond(&server, &request) {
                assert!(response.len() <= request.len(), "{request:02x?}");
            }
        }
    }

    /// RFC 8915 §5.6: without padding, a short nonce would make the response longer.
    #[test]
    fn ignores_an_unpadded_short_nonce() {
        let (server, association) = (server(), association());
        let cookie = cookie(&server, &association);
        let request = protected(&association, &cookie, &[]);
        let start = request.len() - 4 - 4 - association.aead.nonce_len() - 16;
        let mut short = request[..start].to_vec();
        let mut value = vec![0, 4, 0, 16];
        value.extend([0; 4 + 16]);
        push_extension(&mut short, AUTHENTICATOR, &value).unwrap();
        assert_eq!(respond(&server, &short), None);
    }

    #[test]
    fn echoes_a_unique_identifier_without_nts() {
        let mut packet = Header {
            version: 4,
            ..request()
        }
        .encode()
        .to_vec();
        push_extension(&mut packet, UNIQUE_IDENTIFIER, &rand::random::<[u8; 32]>()).unwrap();
        let response = respond(&server(), &packet).unwrap();
        assert_eq!(response[HEADER_LEN..], packet[HEADER_LEN..]);
        // The same before the MAC of a symmetric key, here with key ID 1.
        packet.extend([0, 0, 0, 1]);
        packet.extend(rand::random::<[u8; 16]>());
        let response = respond(&server(), &packet).unwrap();
        assert_eq!(response[HEADER_LEN..], packet[HEADER_LEN..][..36]);
    }
}
