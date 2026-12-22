//! Server addresses and the built-in public servers.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::lookup_host;
use tokio::time::timeout;

/// The NTP UDP port (RFC 5905 §7.2).
pub const NTP_PORT: u16 = 123;
/// The NTS-KE TCP port (RFC 8915 §4).
pub const NTS_KE_PORT: u16 = 4460;
/// The most addresses taken from one pool name: the NTP Pool asks clients to use no
/// more than four of its servers.
pub const POOL_SOURCES: usize = 4;

/// The longest wait for a DNS lookup, so a stalled resolver cannot stall a measurement.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Count an IPv4 address and its IPv6-mapped form as one endpoint.
pub(crate) fn canonical(addr: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = addr
        && let Some(ip) = v6.ip().to_ipv4_mapped()
    {
        return SocketAddr::from((ip, v6.port()));
    }
    addr
}

/// The addresses `host` resolves to; none if the lookup fails or times out.
pub(crate) async fn lookup(host: &str, port: u16) -> Vec<SocketAddr> {
    match timeout(LOOKUP_TIMEOUT, lookup_host((host, port))).await {
        Ok(Ok(addrs)) => addrs.map(canonical).collect(),
        _ => Vec::new(),
    }
}

/// A time server, and the options that steer how its answers are used.
///
/// # Example
///
/// ```
/// use std::time::Duration;
/// use ntp_rs::Server;
///
/// let lab = Server {
///     prefer: true,
///     max_delay: Some(Duration::from_millis(5)),
///     ..Server::ntp("ntp.lab.example")
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Server {
    /// Hostname or IP literal. NTS needs a hostname its certificate covers.
    pub host: String,
    /// The NTP port, or for NTS the NTS-KE port.
    pub port: u16,
    /// How `host` is reached.
    pub kind: ServerKind,
    /// Only preferred servers are averaged when any survives selection; the others still
    /// vote in it (chrony's `prefer`).
    pub prefer: bool,
    /// Queried, but kept out of selection: for monitoring (chrony's `noselect`). Its
    /// answer lands in [`Measurement::unused`](crate::Measurement::unused).
    pub noselect: bool,
    /// Assumed true: when any trusted server answers, the intersection runs over the
    /// trusted alone, and the others survive only if they agree with it (chrony's
    /// `trust`). A trusted server is a falseticker only if most trusted ones disagree.
    pub trust: bool,
    /// The lowest stratum this server is taken to have, so it ranks behind closer
    /// strata when the reference is chosen (chrony's `minstratum`).
    pub min_stratum: u8,
    /// Exchanges with a longer round trip are discarded (chrony's `maxdelay`).
    pub max_delay: Option<Duration>,
}

/// How a [`Server`] is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServerKind {
    /// Plain NTP, at the first address `host` resolves to.
    Ntp,
    /// Plain NTP, at each address `host` resolves to, such as a [`pool_zone`]'s: up to
    /// [`POOL_SOURCES`] in [`Client::measure`], all of them in [`Sources`].
    ///
    /// [`Client::measure`]: crate::Client::measure
    /// [`Sources`]: crate::Sources
    Pool,
    /// NTS (RFC 8915): `host` runs the key exchange, which names the NTP server.
    Nts,
}

impl Server {
    /// A plain NTP server on port 123.
    #[must_use]
    pub fn ntp(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port: NTP_PORT,
            kind: ServerKind::Ntp,
            prefer: false,
            noselect: false,
            trust: false,
            min_stratum: 0,
            max_delay: None,
        }
    }

    /// A pool of plain NTP servers on port 123, such as a [`pool_zone`]: every address
    /// the name resolves to, up to [`POOL_SOURCES`], is a separate source.
    #[must_use]
    pub fn pool(host: impl Into<String>) -> Self {
        Self {
            kind: ServerKind::Pool,
            ..Self::ntp(host)
        }
    }

    /// An NTS server, its key exchange on port 4460.
    #[must_use]
    pub fn nts(host: impl Into<String>) -> Self {
        Self {
            port: NTS_KE_PORT,
            kind: ServerKind::Nts,
            ..Self::ntp(host)
        }
    }
}

impl fmt::Display for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// Public NTS servers of five independent operators, so a majority cannot share a
/// failure: Cloudflare (anycast), Netnod (Sweden), PTB (Germany), SIDN Labs (the
/// Netherlands) and System76 (United States).
#[must_use]
pub fn nts() -> Vec<Server> {
    [
        "time.cloudflare.com",
        "nts.netnod.se",
        "ptbtime1.ptb.de",
        "nts.time.nl",
        "virginia.time.system76.com",
    ]
    .into_iter()
    .map(Server::nts)
    .collect()
}

/// Public plain NTP servers of five independent operators, none of them smearing leap
/// seconds: Cloudflare, Netnod, PTB, SIDN Labs and NIST.
#[must_use]
pub fn ntp() -> Vec<Server> {
    [
        "time.cloudflare.com",
        "ntp.se",
        "ptbtime1.ptb.de",
        "ntp.time.nl",
        "time.nist.gov",
    ]
    .into_iter()
    .map(Server::ntp)
    .collect()
}

/// A zone of the [NTP Pool](https://www.ntppool.org/en/use.html), as a [`Server::pool`].
///
/// `zone` is `""` for the whole pool, a continent (`"europe"`, `"north-america"`,
/// `"asia"`, `"oceania"`, `"south-america"`, `"africa"`) or a country code (`"de"`). Its
/// servers are unauthenticated volunteers near the zone, IPv4 only; a country zone may
/// have only one or two.
///
/// Zones combine: [`Client::measure`] queries the addresses of every zone it is given,
/// each once.
///
/// # Example
///
/// ```no_run
/// use ntp_rs::{Client, Config, servers};
///
/// # async fn run() -> Result<(), ntp_rs::Error> {
/// let zones = ["de", "europe"].map(servers::pool_zone);
/// let time = Client::new(Config::default()).measure(&zones).await?;
/// println!("offset {} from {} servers", time.offset, time.sources.len());
/// # Ok(())
/// # }
/// ```
///
/// [`Client::measure`]: crate::Client::measure
#[must_use]
pub fn pool_zone(zone: &str) -> Server {
    let zone = zone.trim_matches('.');
    if zone.is_empty() {
        Server::pool("pool.ntp.org")
    } else {
        Server::pool(format!("{zone}.pool.ntp.org"))
    }
}
