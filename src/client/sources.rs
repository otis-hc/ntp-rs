//! A managed set of sources: out of many servers and pools, the best few are kept in
//! use, and those that fail or lie are replaced by spares or fresh pool members.

use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::client::Client;
use crate::client::sample::{Sample, filter};
use crate::client::select::{Measurement, combine_reporting};
use crate::client::servers::{Server, ServerKind, lookup};
use crate::clock::Clocks;
use crate::error::Error;
use crate::time::Offset;

/// A server and the addresses it resolved to, after its place in the list.
type Resolved = (usize, Server, Vec<Option<SocketAddr>>);

/// Settings for [`Sources`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcesConfig {
    /// How many sources are queried at each measurement. The first measurement probes
    /// every server and pool member, then keeps this many of the best.
    pub max_sources: usize,
    /// Consecutive bad measurements after which a source is banned: no valid answer,
    /// rejected as a falseticker, or a root distance over
    /// [`Config::max_distance`](crate::Config::max_distance).
    pub max_strikes: u8,
    /// How long a banned source stays out, so pool lookups do not hand it straight back.
    pub ban: Duration,
    /// Exchanges kept per source, across measurements, for the clock filter (RFC 5905
    /// `NSTAGE`, 8). Each measurement adds a burst of [`Config::samples`].
    ///
    /// [`Config::samples`]: crate::Config::samples
    pub history: usize,
}

impl Default for SourcesConfig {
    fn default() -> Self {
        Self {
            max_sources: 8,
            max_strikes: 3,
            ban: Duration::from_hours(1),
            history: 8,
        }
    }
}

/// Where a [`Source`] stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceState {
    /// Queried at each measurement.
    Active,
    /// Held in reserve, to replace an active source.
    Spare,
    /// Left out until the given time.
    Banned(Instant),
}

/// One source of a [`Sources`] set.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Source {
    /// The server, or pool, it came from.
    pub server: Server,
    /// The address queried; `None` for NTS, whose NTP address the key exchange names.
    pub addr: Option<SocketAddr>,
    /// Whether it is in use.
    pub state: SourceState,
    /// Consecutive bad measurements.
    pub strikes: u8,
    /// The root distance of its last good answer, by which spares are ranked.
    pub root_distance: Option<Duration>,
    history: VecDeque<Sample>,
}

impl Source {
    /// The exchanges kept for the clock filter, oldest first.
    pub fn history(&self) -> impl ExactSizeIterator<Item = &Sample> {
        self.history.iter()
    }
}

/// A long-lived set of sources that keeps itself at strength.
///
/// Give it many servers and pools, then call [`Sources::measure`] periodically. The first
/// measurement probes them all and keeps the [`SourcesConfig::max_sources`] closest
/// (lowest root distance), ranking monitoring-only sources last. The rest become spares.
/// A source that answers badly [`SourcesConfig::max_strikes`] times in a row is banned
/// for [`SourcesConfig::ban`]. A `DENY` or `RSTR` Kiss-o'-Death triggers an immediate ban.
/// Before each measurement, the best spares fill vacancies. Once the spares run out,
/// a fresh lookup supplies new pool members. It runs alongside the measurement, for the
/// next one, unless fewer than [`Config::min_servers`](crate::Config::min_servers) are left.
///
/// A measurement that no source answers is blamed on the local network: nobody is
/// struck.
///
/// Each source keeps its last [`SourcesConfig::history`] exchanges, and the RFC 5905
/// clock filter picks the one with the smallest possible error: half its delay, plus 15 µs
/// per second of age for the drift of the local clock since.
/// A source that misses a measurement still takes part with its history. Those offsets
/// are relative to the system clock, so after correcting the clock, report it with
/// [`Sources::clock_adjusted`]. A step that goes unreported is noticed against the
/// monotonic clock, and the history is dropped.
///
/// # Example
///
/// ```no_run
/// use std::time::Duration;
///
/// use ntp_rs::{Client, Config, Sources, SourcesConfig, servers};
///
/// # async fn run() {
/// let mut servers = ["de", "nl", "europe"].map(servers::pool_zone).to_vec();
/// servers.extend(servers::nts());
/// let client = Client::new(Config::default());
/// let mut sources = Sources::new(client, servers, SourcesConfig::default());
/// loop {
///     match sources.measure().await {
///         Ok(time) => {
///             println!("offset {} from {} servers", time.offset, time.sources.len());
///             // Step or slew the clock by `time.offset` here, then:
///             sources.clock_adjusted(time.offset);
///         }
///         Err(err) => eprintln!("{err}"),
///     }
///     tokio::time::sleep(Duration::from_secs(64)).await;
/// }
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Sources {
    client: Client,
    servers: Vec<Server>,
    config: SourcesConfig,
    known: Vec<Source>,
    /// The clocks at the last measurement, to notice steps.
    clock: Option<Clocks>,
    /// The corrections reported since.
    adjusted: Duration,
}

enum Grade {
    Good(Duration),
    Bad,
    Denied,
}

impl Sources {
    /// A set drawing on `servers`; nothing is resolved or queried until the first
    /// [`Sources::measure`].
    #[must_use]
    pub fn new(client: Client, mut servers: Vec<Server>, config: SourcesConfig) -> Self {
        let mut seen = HashSet::new();
        servers.retain(|server| seen.insert(server.clone()));
        Self {
            client,
            servers,
            config,
            known: Vec::new(),
            clock: None,
            adjusted: Duration::ZERO,
        }
    }

    /// Reports that the system clock was moved forward by `by` (back, if negative), in a
    /// step or a slew, so the history keeps up: after applying a
    /// [`Measurement::offset`], pass that offset.
    pub fn clock_adjusted(&mut self, by: Offset) {
        for sample in self.known.iter_mut().flat_map(|source| &mut source.history) {
            sample.offset =
                Offset::from_nanos(sample.offset.as_nanos().saturating_sub(by.as_nanos()));
        }
        self.adjusted = self.adjusted.saturating_add(by.magnitude());
    }

    /// Every source known: active, spare and banned.
    #[must_use]
    pub fn sources(&self) -> &[Source] {
        &self.known
    }

    /// Brings the active sources to strength, measures with them, and grades each.
    ///
    /// # Errors
    ///
    /// As [`Client::measure`].
    pub async fn measure(&mut self) -> Result<Measurement, Error> {
        self.check_clock();
        let now = Instant::now();
        self.known
            .retain(|source| !matches!(source.state, SourceState::Banned(until) if until <= now));
        let lookups = self.refill().await;

        let active: Vec<usize> = (0..self.known.len())
            .filter(|&index| self.state(index) == Some(SourceState::Active))
            .collect();
        let queries = active
            .iter()
            .filter_map(|&index| self.known.get(index))
            .map(|source| (source.server.clone(), source.addr))
            .collect();
        let bursts = self.client.gather(queries).await;
        self.add(lookups.join_all().await);
        // The clock may have been stepped meanwhile.
        self.check_clock();
        let answered = bursts.iter().any(Result::is_ok);
        let keep = self.config.history.max(1);
        let filtered: Vec<Option<Sample>> = active
            .iter()
            .zip(&bursts)
            .map(|(&index, burst)| {
                let source = self.known.get_mut(index)?;
                if matches!(burst, Err(Error::Denied)) {
                    return None;
                }
                if let Ok(burst) = burst {
                    source.history.extend(burst.iter().cloned());
                    let excess = source.history.len().saturating_sub(keep);
                    source.history.drain(..excess);
                }
                filter(source.history.make_contiguous())
            })
            .collect();
        let mut falsetickers = HashSet::new();
        let measurement = combine_reporting(
            filtered.iter().flatten().cloned().collect(),
            self.client.config(),
            |sample| {
                falsetickers.insert(sample.addr);
            },
        );
        let now = Instant::now();
        let max_distance = self.client.config().max_distance;
        let ban_until = now.checked_add(self.config.ban).unwrap_or(now);
        for ((index, burst), sample) in active.into_iter().zip(bursts).zip(filtered) {
            let grade = match (burst, sample) {
                (Err(Error::Denied), _) => Grade::Denied,
                _ if !answered => continue,
                (Ok(_), Some(sample))
                    if sample.root_distance_at(now) <= max_distance
                        && !falsetickers.contains(&sample.addr) =>
                {
                    Grade::Good(sample.root_distance_at(now))
                }
                _ => Grade::Bad,
            };
            let Some(source) = self.known.get_mut(index) else {
                continue;
            };
            match grade {
                Grade::Good(distance) => {
                    source.strikes = 0;
                    source.root_distance = Some(distance);
                }
                Grade::Bad => source.strikes = source.strikes.saturating_add(1),
                Grade::Denied => {
                    source.strikes = source.strikes.max(self.config.max_strikes).max(1);
                }
            }
            if source.strikes > 0 && source.strikes >= self.config.max_strikes {
                source.state = SourceState::Banned(ban_until);
                source.history.clear();
            }
        }
        if answered {
            self.trim();
        }
        measurement
    }

    /// Drops every history if the wall clock moved against the monotonic one by more
    /// than the corrections reported allow: a step nobody reported.
    fn check_clock(&mut self) {
        let now = Clocks::read();
        if let Some(last) = self.clock
            && now.stepped_since(&last, self.adjusted)
        {
            self.known
                .iter_mut()
                .for_each(|source| source.history.clear());
        }
        self.clock = Some(now);
        self.adjusted = Duration::ZERO;
    }

    fn state(&self, index: usize) -> Option<SourceState> {
        self.known.get(index).map(|source| source.state)
    }

    fn count(&self, state: SourceState) -> usize {
        self.known.iter().filter(|s| s.state == state).count()
    }

    /// Promotes spares, then looks for new sources once they run out. With no source
    /// active, as at first, every spare is promoted, to be probed. Returns the lookups that
    /// a measurement need not wait for.
    async fn refill(&mut self) -> JoinSet<Resolved> {
        self.promote();
        let active = self.count(SourceState::Active);
        if active >= self.config.max_sources {
            return JoinSet::new();
        }
        let lookups = self.discover();
        if active >= self.client.config().min_servers.max(1) {
            return lookups;
        }
        self.add(lookups.join_all().await);
        self.promote();
        JoinSet::new()
    }

    fn promote(&mut self) {
        let active = self.count(SourceState::Active);
        let wanted = if active == 0 {
            usize::MAX
        } else {
            self.config.max_sources.saturating_sub(active)
        };
        for index in self.ranked(SourceState::Spare).into_iter().take(wanted) {
            if let Some(source) = self.known.get_mut(index) {
                source.state = SourceState::Active;
            }
        }
    }

    /// Demotes the worst active sources beyond [`SourcesConfig::max_sources`].
    fn trim(&mut self) {
        let excess = self.ranked(SourceState::Active);
        for index in excess.into_iter().skip(self.config.max_sources) {
            if let Some(source) = self.known.get_mut(index) {
                source.state = SourceState::Spare;
                source.history.clear();
            }
        }
    }

    /// Voting sources first, then monitoring sources. Within each group, fewest
    /// strikes, then lowest root distance, then untried in discovery order.
    fn ranked(&self, state: SourceState) -> Vec<usize> {
        let mut indices: Vec<usize> = (0..self.known.len())
            .filter(|&index| self.state(index) == Some(state))
            .collect();
        indices.sort_by_key(|&index| {
            self.known.get(index).map(|source| {
                (
                    source.server.noselect,
                    source.strikes,
                    source.root_distance.is_none(),
                    source.root_distance,
                )
            })
        });
        indices
    }

    /// Starts to look up the pools, and any other server with no usable source.
    fn discover(&self) -> JoinSet<Resolved> {
        let usable = |server: &Server| {
            self.known.iter().any(|source| {
                source.server == *server && !matches!(source.state, SourceState::Banned(_))
            })
        };
        let mut lookups = JoinSet::new();
        for (index, server) in (0usize..).zip(&self.servers) {
            if server.kind != ServerKind::Pool && usable(server) {
                continue;
            }
            let server = server.clone();
            lookups.spawn(async move {
                let addrs: Vec<Option<SocketAddr>> = if server.kind == ServerKind::Nts {
                    vec![None]
                } else {
                    let addrs = lookup(&server.host, server.port).await;
                    addrs.into_iter().map(Some).collect()
                };
                (index, server, addrs)
            });
        }
        lookups
    }

    /// Adds the sources that are not known yet as spares: every address of a pool, and for
    /// any other server its first new address, or for NTS its name.
    fn add(&mut self, mut resolved: Vec<Resolved>) {
        resolved
            .sort_unstable_by_key(|(index, server, _)| (server.noselect, !server.trust, *index));

        for (_, server, addrs) in resolved {
            for addr in addrs {
                if self.is_known(&server, addr) {
                    continue;
                }
                self.known.push(Source {
                    server: server.clone(),
                    addr,
                    state: SourceState::Spare,
                    strikes: 0,
                    root_distance: None,
                    history: VecDeque::new(),
                });
                if server.kind != ServerKind::Pool {
                    break;
                }
            }
        }
    }

    /// Whether `addr` is known in any state: an address under any name, or an NTS
    /// server by its own.
    fn is_known(&self, server: &Server, addr: Option<SocketAddr>) -> bool {
        self.known.iter().any(|source| match addr {
            Some(_) => source.addr == addr,
            None => source.addr.is_none() && source.server == *server,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use std::time::Duration;

    use super::{SourceState, Sources, SourcesConfig};
    use crate::client::servers::Server;
    use crate::client::{Client, Config};
    use crate::test_fixtures::{serve_ntp, serve_ntp_with};
    use crate::time::Offset;

    #[tokio::test]
    async fn bans_bad_sources_and_replaces_them() {
        let skew = rand::random_range(-3_600_000_000_000..3_600_000_000_000);
        let (good, other) = (serve_ntp(skew).await, serve_ntp(skew).await);
        // Answers the first burst only.
        let fading = serve_ntp_with(skew, Duration::ZERO, 3).await;
        let liar = serve_ntp(skew + 3_600_000_000_000).await;
        let silent = serve_ntp_with(skew, Duration::ZERO, 0).await;
        // A truechimer, but the farthest: the spare.
        let spare = serve_ntp_with(skew, Duration::from_millis(50), usize::MAX).await;

        let client = Client::new(Config {
            timeout: Duration::from_millis(200),
            samples: 3,
            interval: Duration::from_millis(5),
            min_servers: 2,
            ..Config::default()
        });
        let servers = vec![
            liar.clone(),
            good.clone(),
            silent.clone(),
            spare.clone(),
            other.clone(),
            fading.clone(),
        ];
        let config = SourcesConfig {
            max_sources: 3,
            max_strikes: 1,
            ..SourcesConfig::default()
        };
        let mut sources = Sources::new(client, servers, config);
        let in_state = |sources: &Sources, wanted: fn(SourceState) -> bool| {
            let mut servers: Vec<Server> = sources
                .sources()
                .iter()
                .filter(|source| wanted(source.state))
                .map(|source| source.server.clone())
                .collect();
            servers.sort_by_key(|server| server.port);
            servers
        };
        let sorted = |mut servers: Vec<Server>| {
            servers.sort_by_key(|server| server.port);
            servers
        };

        // Probes all six, bans the liar and the silent one, keeps the three closest.
        // Then the fading one falls silent and is banned, and the spare replaces it.
        for _ in 0..3 {
            let time = sources.measure().await.unwrap();
            let error = i128::from(time.offset.as_nanos()) - skew;
            assert!(error.abs() < 1_000_000, "off by {error} ns");
        }
        assert_eq!(
            in_state(&sources, |state| state == SourceState::Active),
            sorted(vec![good, other, spare])
        );
        assert_eq!(
            in_state(&sources, |state| matches!(state, SourceState::Banned(_))),
            sorted(vec![liar, silent, fading])
        );
    }

    #[tokio::test]
    async fn grades_falsetickers_even_when_too_few_survive() {
        let skew = rand::random_range(-1_000_000_000..1_000_000_000);
        let liar = serve_ntp(skew + 3_600_000_000_000).await;
        let servers = vec![serve_ntp(skew).await, serve_ntp(skew).await, liar.clone()];
        let client = Client::new(Config {
            samples: 1,
            min_servers: 3,
            ..Config::default()
        });
        let mut sources = Sources::new(client, servers, SourcesConfig::default());
        assert_eq!(
            sources.measure().await,
            Err(crate::Error::TooFewServers {
                answered: 2,
                required: 3
            })
        );
        for source in sources.sources() {
            assert_eq!(source.strikes, u8::from(source.server == liar));
        }
    }

    #[tokio::test]
    async fn monitoring_cannot_displace_the_only_voter() {
        let monitor = Server {
            noselect: true,
            ..serve_ntp(0).await
        };
        let voter = serve_ntp_with(0, Duration::from_millis(20), usize::MAX).await;
        let client = Client::new(Config {
            samples: 1,
            min_servers: 1,
            ..Config::default()
        });
        let config = SourcesConfig {
            max_sources: 1,
            ..SourcesConfig::default()
        };
        let mut sources = Sources::new(client, vec![monitor, voter], config);
        sources.measure().await.unwrap();
        let next = sources.measure().await.unwrap();
        assert_eq!(next.sources.len(), 1);
        assert_eq!(next.unused, []);
    }

    #[tokio::test]
    async fn denial_retires_history_even_when_no_other_server_answers() {
        use crate::packet::Header;

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = Server {
            port: socket.local_addr().unwrap().port(),
            ..Server::ntp("127.0.0.1")
        };
        let client = Client::new(Config {
            samples: 1,
            min_servers: 1,
            ..Config::default()
        });
        let mut sources = Sources::new(client, vec![server], SourcesConfig::default());
        let peer = tokio::spawn(async move {
            let mut buf = [0; 48];
            for stratum in [1, 0] {
                let (_, addr) = socket.recv_from(&mut buf).await.unwrap();
                let (request, _) = Header::decode(&buf).unwrap();
                let mut response = crate::test_fixtures::answer(&request, 0);
                if stratum == 0 {
                    response.stratum = 0;
                    response.reference_id = *b"DENY";
                }
                socket.send_to(&response.encode(), addr).await.unwrap();
            }
        });
        sources.measure().await.unwrap();
        assert!(sources.measure().await.is_err());
        peer.await.unwrap();
        let source = sources.known.first().unwrap();
        assert!(matches!(source.state, SourceState::Banned(_)));
        assert!(source.history.is_empty());
    }

    #[tokio::test]
    async fn history_follows_clock_adjustments() {
        let skew = rand::random_range(-3_600_000_000_000..3_600_000_000_000);
        let mut servers = Vec::new();
        for _ in 0..3 {
            servers.push(serve_ntp(skew).await);
        }
        let client = Client::new(Config {
            timeout: Duration::from_millis(200),
            samples: 2,
            interval: Duration::from_millis(5),
            ..Config::default()
        });
        let config = SourcesConfig {
            history: 3,
            ..SourcesConfig::default()
        };
        let mut sources = Sources::new(client, servers, config);
        let offsets = |sources: &Sources| -> Vec<Vec<i64>> {
            let history =
                |source: &super::Source| source.history().map(|s| s.offset.as_nanos()).collect();
            sources.sources().iter().map(history).collect()
        };

        for _ in 0..2 {
            sources.measure().await.unwrap();
        }
        let before = offsets(&sources);
        assert!(before.iter().all(|history| history.len() == 3));

        let by = rand::random_range(-1_000_000_000..1_000_000_000);
        sources.clock_adjusted(Offset::from_nanos(by));
        let shifted: Vec<Vec<i64>> = before
            .iter()
            .map(|history| history.iter().map(|offset| offset - by).collect())
            .collect();
        assert_eq!(offsets(&sources), shifted);

        // Simulate the reported step without changing the host clock.
        let mut clock = sources.clock.unwrap();
        clock.wall = Offset::from_nanos(-by).apply(clock.wall).unwrap();
        sources.clock = Some(clock);
        sources.check_clock();
        assert_eq!(offsets(&sources), shifted);

        // The same step again, which nobody reports.
        clock.wall = Offset::from_nanos(-by - by.signum() * 10_000_000)
            .apply(clock.wall)
            .unwrap();
        sources.clock = Some(clock);
        sources.check_clock();
        assert!(offsets(&sources).iter().all(Vec::is_empty));
    }
}
