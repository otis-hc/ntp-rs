//! Querying servers and combining their answers.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};

#[cfg(feature = "nts")]
use crate::client::nts::{NtsConfig, Session, Sessions, Verdict};
use crate::client::sample::{Sample, Selection, filter};
use crate::client::select::{Measurement, combine};
use crate::client::servers::{POOL_SOURCES, Server, ServerKind, lookup};
use crate::clock::Clocks;
use crate::error::Error;
#[cfg(target_os = "linux")]
use crate::kernel;
use crate::packet::Header;
use crate::random;
use transport::exchange;

#[cfg(feature = "nts")]
pub(crate) mod nts;
pub(crate) mod sample;
pub(crate) mod select;
pub mod servers;
pub(crate) mod sources;
mod transport;

/// Configuration for [`Client`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// How long each request waits for its response.
    pub timeout: Duration,
    /// Exchanges per server and query, fewer if the server is slow to answer. The one with
    /// the lowest delay is kept, as it suffered the least queuing (RFC 5905 §10), unless the
    /// clock may have drifted further since. More samples, better accuracy.
    pub samples: u8,
    /// The spacing of a server's exchanges. RFC 5905 §13 bursts at two seconds; many
    /// servers rate-limit anything faster.
    pub interval: Duration,
    /// How many servers must survive selection for [`Client::measure`] to succeed.
    /// Three can outvote one liar.
    pub min_servers: usize,
    /// The largest root distance a server may have to take part in selection
    /// (RFC 5905 `MAXDIST`, 1 s): a wider error bound agrees with anything.
    pub max_distance: Duration,
    /// Added to a server's root distance per stratum above the lowest when choosing the
    /// reference the others are averaged around (chrony's `stratumweight`, 1 ms).
    pub stratum_weight: Duration,
    /// NTS settings.
    #[cfg(feature = "nts")]
    #[cfg_attr(docsrs, doc(cfg(feature = "nts")))]
    pub nts: NtsConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(1),
            samples: 4,
            interval: Duration::from_secs(2),
            min_servers: 3,
            max_distance: Duration::from_secs(1),
            stratum_weight: Duration::from_millis(1),
            #[cfg(feature = "nts")]
            nts: NtsConfig::default(),
        }
    }
}

/// An NTP and NTS client.
///
/// Cheap to clone: clones share NTS sessions, so repeated queries skip the key exchange.
#[derive(Debug, Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    config: Config,
    /// Holds kernel timestamping on (Linux).
    #[cfg(target_os = "linux")]
    _timestamping: Option<std::net::UdpSocket>,
    #[cfg(feature = "nts")]
    sessions: Sessions,
}

/// When a burst may start, and the latest its further exchanges may: a server that is slow
/// to get ready has fewer of them, instead of holding up the others.
#[derive(Clone, Copy)]
struct Window {
    opens: Instant,
    closes: Option<Instant>,
}

/// How one server is reached.
enum Link {
    Plain(SocketAddr),
    #[cfg(feature = "nts")]
    Nts(Box<Session>),
}

impl Client {
    /// Creates a client.
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self {
            inner: Arc::new(Inner {
                config,
                #[cfg(target_os = "linux")]
                _timestamping: kernel::keep_enabled(),
                #[cfg(feature = "nts")]
                sessions: Sessions::default(),
            }),
        }
    }

    /// Measures the time with the built-in servers: [`servers::nts`] with the `nts`
    /// feature, otherwise [`servers::ntp`].
    ///
    /// # Errors
    ///
    /// As [`Client::measure`].
    pub async fn measure_well_known(&self) -> Result<Measurement, Error> {
        #[cfg(feature = "nts")]
        let servers = servers::nts();
        #[cfg(not(feature = "nts"))]
        let servers = servers::ntp();
        self.measure(&servers).await
    }

    /// Queries `servers` concurrently and combines their answers.
    ///
    /// Falsetickers are discarded by the intersection algorithm (RFC 5905 §11.2.1); the
    /// survivors within three times the closest one's root distance are averaged by
    /// inverse root distance. A [pool](Server::pool) stands for
    /// each address it resolves to, so pools and zones combine. Each address counts
    /// once, however many names lead to it. Each server's burst starts at a different
    /// point within [`Config::interval`], so responses do not contend for the receiving
    /// thread.
    ///
    /// A server that is slow to answer, or to finish its key exchange, gets fewer exchanges
    /// instead of holding up the others. With the defaults, a measurement takes about 8 s,
    /// and at most 15: 5 for DNS, then 10.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use ntp_rs::{Client, Config};
    ///
    /// # async fn run() -> Result<(), ntp_rs::Error> {
    /// let time = Client::new(Config::default()).measure_well_known().await?;
    /// println!("offset {} ± {:?}", time.offset, time.root_distance);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// - [`Error::TooFewServers`] if fewer than [`Config::min_servers`] answered or
    ///   survived selection.
    /// - [`Error::NoMajority`] if no majority of the servers agree.
    pub async fn measure(&self, servers: &[Server]) -> Result<Measurement, Error> {
        let bursts = self.gather(sources(servers).await).await;
        let samples = bursts.iter().flatten().filter_map(|burst| filter(burst));
        combine(samples.collect(), self.config())
    }

    pub(crate) fn config(&self) -> &Config {
        &self.inner.config
    }

    /// Queries each source concurrently with a burst: plain ones at their address, NTS
    /// ones by name. The bursts are in the order of `sources`.
    pub(crate) async fn gather(
        &self,
        sources: Vec<(Server, Option<SocketAddr>)>,
    ) -> Vec<Result<Vec<Sample>, Error>> {
        let len = sources.len();
        let count = u32::try_from(len).unwrap_or(u32::MAX).max(1);
        let config = &self.inner.config;

        let mut tasks = JoinSet::new();
        for (index, (server, addr)) in (0u32..).zip(sources) {
            let stagger = if config.samples > 1 {
                config
                    .interval
                    .saturating_mul(index)
                    .checked_div(count)
                    .unwrap_or_default()
            } else {
                Duration::ZERO
            };
            let window = self.window(stagger);
            let client = self.clone();
            tasks.spawn(async move {
                let result = match addr {
                    Some(addr) => client.burst(&server, &mut Link::Plain(addr), window).await,
                    None => client.query_burst(&server, window).await,
                };
                (index, result)
            });
        }
        let mut results = vec![Err(Error::NoResponse); len];
        while let Some(joined) = tasks.join_next().await {
            if let Ok((index, result)) = joined
                && let Some(slot) = usize::try_from(index).ok().and_then(|i| results.get_mut(i))
            {
                *slot = result;
            }
        }
        // A step during one server's burst may have come after another's.
        results
            .into_iter()
            .map(|burst| burst.and_then(unstepped))
            .collect()
    }

    /// The window of a burst that starts `stagger` from now.
    fn window(&self, stagger: Duration) -> Window {
        let config = &self.inner.config;
        let now = Instant::now();
        let length = config
            .interval
            .saturating_mul(config.samples.max(1).into())
            .saturating_add(config.timeout);
        Window {
            opens: now.checked_add(stagger).unwrap_or(now),
            closes: now.checked_add(length),
        }
    }

    /// Queries one server with a burst of [`Config::samples`] exchanges, returning the
    /// lowest-delay one. A pool is queried at its first address.
    ///
    /// # Errors
    ///
    /// - [`Error::Denied`] if the server sent a `DENY` or `RSTR` Kiss-o'-Death: do not
    ///   query it again.
    /// - [`Error::RateLimited`] if it sent `RATE` before any exchange succeeded.
    /// - [`Error::NoResponse`], [`Error::Unsynchronized`], [`Error::DelayExceeded`] or
    ///   [`Error::NtsNak`] if no exchange succeeded.
    /// - NTS key exchange errors: [`Error::Tls`], [`Error::KeProtocol`],
    ///   [`Error::KeServerError`], [`Error::KeServerWarning`], [`Error::KeBackoff`].
    pub async fn query(&self, server: &Server) -> Result<Sample, Error> {
        let burst = self
            .query_burst(server, self.window(Duration::ZERO))
            .await?;
        filter(&unstepped(burst)?).ok_or(Error::NoResponse)
    }

    /// Every exchange of a burst that succeeded; at least one.
    async fn query_burst(&self, server: &Server, window: Window) -> Result<Vec<Sample>, Error> {
        if server.kind != ServerKind::Nts {
            let addr = *resolve(server).await.first().ok_or(Error::Resolve)?;
            return self.burst(server, &mut Link::Plain(addr), window).await;
        }
        #[cfg(feature = "nts")]
        {
            let sessions = &self.inner.sessions;
            let session = sessions.take(server, &self.inner.config.nts).await?;
            let mut link = Link::Nts(Box::new(session));
            let result = self.burst(server, &mut link, window).await;
            if let Link::Nts(session) = link {
                sessions.put(server, *session);
            }
            result
        }
        #[cfg(not(feature = "nts"))]
        Err(Error::NtsUnavailable)
    }

    async fn burst(
        &self,
        server: &Server,
        link: &mut Link,
        window: Window,
    ) -> Result<Vec<Sample>, Error> {
        let config = &self.inner.config;
        sleep_until(window.opens).await;
        let start = Instant::now();
        let mut samples = Vec::new();
        let mut error = Error::NoResponse;
        for index in 0..u32::from(config.samples.max(1)) {
            let now = Instant::now();
            let due = start.checked_add(config.interval.saturating_mul(index));
            let due = due.unwrap_or(now).max(now);
            if index > 0 && window.closes.is_some_and(|closes| due > closes) {
                break;
            }
            sleep_until(due).await;
            match self.exchange(server, link).await {
                Ok(sample) => samples.push(sample),
                Err(Error::Denied) => return Err(Error::Denied),
                Err(Error::RateLimited) => {
                    error = Error::RateLimited;
                    break;
                }
                // RFC 8915 §5.7: the server lost the cookie key, so the cookies left are
                // as dead; the next query runs a fresh key exchange.
                #[cfg(feature = "nts")]
                Err(Error::NtsNak) => {
                    if let Link::Nts(session) = link {
                        session.discard_cookies();
                    }
                    error = Error::NtsNak;
                    break;
                }
                Err(err) => error = err,
            }
        }
        if samples.is_empty() {
            return Err(error);
        }
        Ok(samples)
    }

    async fn exchange(&self, server: &Server, link: &mut Link) -> Result<Sample, Error> {
        let wait = self.inner.config.timeout;
        let transmit = u64::from_ne_bytes(random()?);
        let header = Header::client(transmit);
        let (addr, exchange) = match link {
            Link::Plain(addr) => {
                let decode = |packet: &[u8]| Header::decode(packet).map(|(header, _)| header);
                let exchange = exchange(*addr, &header.encode(), transmit, wait, decode).await?;
                (*addr, exchange)
            }
            #[cfg(feature = "nts")]
            Link::Nts(session) => {
                let (request, uid) = session.request(&header)?.ok_or(Error::NoResponse)?;
                let addr = session.addr;
                // A NAK is unauthenticated, so it counts only if no valid response follows
                // (RFC 8915 §5.7): a forged one could otherwise end the session.
                let mut nak = false;
                let verify = |packet: &[u8]| match session.verify(packet, &uid) {
                    Verdict::Valid(header) => Some(header),
                    Verdict::Nak => {
                        nak = true;
                        None
                    }
                    Verdict::Invalid => None,
                };
                let result = exchange(addr, &request, transmit, wait, verify).await;
                (
                    addr,
                    result.map_err(|err| if nak { Error::NtsNak } else { err })?,
                )
            }
        };
        let sample = Sample::new(
            server.to_string(),
            addr,
            &exchange.header,
            exchange.t1,
            exchange.t4,
            exchange.received,
        )?;
        if server.max_delay.is_some_and(|max| sample.delay > max) {
            return Err(Error::DelayExceeded);
        }
        Ok(Sample {
            stratum: sample.stratum.max(server.min_stratum),
            selection: Selection {
                prefer: server.prefer,
                noselect: server.noselect,
                trust: server.trust,
            },
            ..sample
        })
    }
}

/// The exchanges of `burst` that no step of the system clock, or suspend of the machine, has
/// followed: an offset from before a step is wrong after it.
fn unstepped(mut burst: Vec<Sample>) -> Result<Vec<Sample>, Error> {
    let now = Clocks::read();
    burst.retain(|sample| !now.stepped_since(&sample.received, Duration::ZERO));
    if burst.is_empty() {
        return Err(Error::NoResponse);
    }
    Ok(burst)
}

/// The sources behind `servers`, selectable and trusted first: a pool's addresses up to [`POOL_SOURCES`],
/// another plain server's first address, and NTS servers by name, as their NTP address
/// comes from the key exchange. Repeated servers and addresses, and names that do not
/// resolve, are dropped.
async fn sources(servers: &[Server]) -> Vec<(Server, Option<SocketAddr>)> {
    let mut unique = HashSet::new();
    let mut lookups = JoinSet::new();
    for (index, server) in (0usize..).zip(servers) {
        if !unique.insert(server) {
            continue;
        }
        let server = server.clone();
        lookups.spawn(async move {
            let addrs = if server.kind == ServerKind::Nts {
                vec![None]
            } else {
                resolve(&server).await.into_iter().map(Some).collect()
            };
            (index, server, addrs)
        });
    }
    let mut resolved = lookups.join_all().await;
    resolved.sort_unstable_by_key(|(index, server, _)| (server.noselect, !server.trust, *index));

    let mut seen = HashSet::new();
    resolved
        .into_iter()
        .flat_map(|(_, server, addrs)| {
            addrs
                .into_iter()
                .filter(|addr| addr.is_none_or(|addr| seen.insert(addr)))
                .map(move |addr| (server.clone(), addr))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// A plain server's first address, or a pool's first [`POOL_SOURCES`].
async fn resolve(server: &Server) -> Vec<SocketAddr> {
    let wanted = if server.kind == ServerKind::Pool {
        POOL_SOURCES
    } else {
        1
    };
    let mut addrs = lookup(&server.host, server.port).await;
    addrs.truncate(wanted);
    addrs
}

#[cfg(test)]
mod tests;
