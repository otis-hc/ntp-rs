#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::time::Duration;

use super::{Client, Config, sources};
use crate::client::servers::Server;
use crate::error::Error;
use crate::test_fixtures::serve_ntp;

fn config() -> Config {
    Config {
        timeout: Duration::from_millis(200),
        samples: 3,
        interval: Duration::from_millis(5),
        ..Config::default()
    }
}

fn random_skew() -> i128 {
    rand::random_range(-3_600_000_000_000..3_600_000_000_000)
}

/// Loopback is fast and symmetric: the measured offset is the true one to well within
/// a millisecond.
fn assert_near(measured_nanos: i64, skew: i128) {
    let error = i128::from(measured_nanos) - skew;
    assert!(error.abs() < 1_000_000, "off by {error} ns");
}

#[tokio::test]
async fn measure_outvotes_a_falseticker() {
    let skew = random_skew();
    let mut servers = vec![
        serve_ntp(skew).await,
        serve_ntp(skew).await,
        serve_ntp(skew).await,
    ];
    let liar = serve_ntp(skew + 3_600_000_000_000).await;
    servers.insert(rand::random_range(0..=3), liar.clone());

    let time = Client::new(config()).measure(&servers).await.unwrap();
    assert_near(time.offset.as_nanos(), skew);
    assert_eq!(time.sources.len(), 3);
    assert!(time.sources.iter().all(|s| s.server != liar.to_string()));

    let now = time.now();
    let expected = time.offset.apply(std::time::SystemTime::now()).unwrap();
    assert!(
        now.duration_since(expected)
            .unwrap_or_else(|e| e.duration())
            < Duration::from_millis(5)
    );
}

#[tokio::test]
async fn applies_per_server_limits() {
    let server = serve_ntp(random_skew()).await;
    let client = Client::new(config());
    let strict = Server {
        max_delay: Some(Duration::ZERO),
        ..server.clone()
    };
    assert_eq!(client.query(&strict).await, Err(Error::DelayExceeded));
    let demoted = Server {
        min_stratum: rand::random_range(2..16),
        ..server
    };
    let sample = client.query(&demoted).await.unwrap();
    assert_eq!(sample.stratum, demoted.min_stratum);
}

#[tokio::test]
async fn pools_expand_and_addresses_count_once() {
    let port = rand::random_range(1024..u16::MAX);
    let pool = Server {
        port,
        ..Server::pool("localhost")
    };
    let plain = Server {
        port,
        ..Server::ntp("127.0.0.1")
    };
    let nts = Server::nts("localhost");
    let mapped = Server {
        port,
        ..Server::ntp("::ffff:127.0.0.1")
    };
    let found = sources(&[
        plain.clone(),
        pool.clone(),
        mapped,
        nts.clone(),
        plain.clone(),
    ])
    .await;

    let loopback = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    assert_eq!(found[0], (plain, Some(loopback)));
    assert_eq!(found.last(), Some(&(nts, None)));
    // The pool keeps only what the plain server did not already claim, e.g. `::1`.
    assert!(
        found[1..found.len() - 1]
            .iter()
            .all(|(server, addr)| { *server == pool && addr.is_some_and(|addr| addr != loopback) })
    );
}

#[cfg(feature = "nts")]
#[tokio::test]
async fn nts_end_to_end() {
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::client::nts::NtsConfig;
    use crate::test_fixtures::serve_nts;

    let skew = random_skew();
    let (server, fake) = serve_nts(skew).await;
    let nts = |verify_time| NtsConfig {
        roots: Some(vec![crate::test_fixtures::nts_ca()]),
        verify_time,
        ..NtsConfig::default()
    };
    let client = Client::new(Config {
        nts: nts(None),
        ..config()
    });

    let sample = client.query(&server).await.unwrap();
    assert_near(sample.offset.as_nanos(), skew);
    // Reuses the session: its cookies were replenished.
    assert_near(client.query(&server).await.unwrap().offset.as_nanos(), skew);

    // The server forgets every cookie: NAK, then a fresh key exchange recovers.
    fake.forget();
    assert_eq!(client.query(&server).await, Err(Error::NtsNak));
    assert_near(client.query(&server).await.unwrap().offset.as_nanos(), skew);

    // The test certificate expires in 2126.
    // 2200-01-01.
    let late = UNIX_EPOCH + Duration::from_hours(2_016_144);
    let client = Client::new(Config {
        nts: nts(Some(late)),
        ..config()
    });
    assert!(matches!(client.query(&server).await, Err(Error::Tls(_))));
    let client = Client::new(Config {
        nts: nts(Some(SystemTime::now())),
        ..config()
    });
    assert!(client.query(&server).await.is_ok());
}
