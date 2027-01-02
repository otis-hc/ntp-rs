//! One server's time: packet sanity (RFC 5905 §8), the on-wire calculation (§8) and the
//! clock filter (§10).

use std::net::SocketAddr;
use std::time::Duration;

use tokio::time::Instant;

use crate::clock::Clocks;
use crate::error::Error;
use crate::packet::{Header, LEAP_UNSYNCHRONIZED, MAX_STRATUM};
use crate::time::{Leap, Offset, diff, log2_seconds, phi, short, to_nanos};

/// RFC 5905 §7.2 `MINDISP`: the floor of a root distance's delay term.
const MIN_DISPERSION: Duration = Duration::from_millis(5);
/// RFC 5905 §7.2 `MAXDISP`.
const MAX_DISPERSION: Duration = Duration::from_secs(16);
/// The local timestamp resolution, 2^-20 s: what userspace timestamping can resolve.
pub(crate) const LOCAL_PRECISION: Duration = Duration::from_nanos(954);

/// One server's time, filtered over a burst of exchanges.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Sample {
    /// The server, as `host:port`: for NTS the key exchange server, for a pool its name.
    pub server: String,
    /// The address the exchange ran with: for NTS the NTP server the key exchange named,
    /// for a pool the member that answered.
    pub addr: SocketAddr,
    /// The server's time minus the local clock.
    pub offset: Offset,
    /// The round-trip network delay.
    pub delay: Duration,
    /// The error added by both clocks' precision and frequency tolerance.
    pub dispersion: Duration,
    /// The RMS spread of the burst's offsets around this one; the local precision
    /// if the burst had one exchange.
    pub jitter: Duration,
    /// The server's round-trip delay to its reference clock.
    pub root_delay: Duration,
    /// The server's dispersion relative to its reference clock.
    pub root_dispersion: Duration,
    /// The server's distance from a reference clock, 1 for a primary server.
    pub stratum: u8,
    /// The server's leap second warning.
    pub leap: Leap,
    /// The server's reference ID: a reference clock code at stratum 1, otherwise an
    /// upstream server's IPv4 address or hash.
    pub reference_id: [u8; 4],
    /// The local clocks when the response arrived.
    pub(crate) received: Clocks,
    /// The server's selection options.
    pub(crate) selection: Selection,
}

/// The options of a [`Server`](crate::Server) that steer selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Selection {
    pub(crate) prefer: bool,
    pub(crate) noselect: bool,
    pub(crate) trust: bool,
}

impl Sample {
    /// RFC 5905 §11.2.1 root distance, as of the response: an upper bound on this
    /// sample's error from UTC, if the server is honest.
    #[must_use]
    pub fn root_distance(&self) -> Duration {
        self.root_distance_at(self.received.at)
    }

    /// The root distance aged to `now` by the frequency tolerance.
    pub(crate) fn root_distance_at(&self, now: Instant) -> Duration {
        let delay = self
            .root_delay
            .saturating_add(self.delay)
            .max(MIN_DISPERSION);
        delay
            .checked_div(2)
            .unwrap_or_default()
            .saturating_add(self.root_dispersion)
            .saturating_add(self.dispersion)
            .saturating_add(phi(now.saturating_duration_since(self.received.at)))
            .saturating_add(self.jitter)
    }

    /// The sample of one exchange: request sent at `t1`, response read at `t4`.
    pub(crate) fn new(
        server: String,
        addr: SocketAddr,
        header: &Header,
        t1: u64,
        t4: u64,
        received: Clocks,
    ) -> Result<Self, Error> {
        check(header)?;
        let (t2, t3) = (header.receive, header.transmit);
        let processing = diff(t3, t2);
        let round_trip = diff(t4, t1);
        // A server claiming to have held the request longer than the round trip would
        // shrink its delay and win the burst filter.
        if processing < 0 || processing > round_trip {
            return Err(Error::Unsynchronized);
        }
        let delay = round_trip.saturating_sub(processing);
        let (forward, backward) = (diff(t2, t1), diff(t3, t4));
        // Opposite era choices near the half-era boundary would cancel in the mean.
        if forward.saturating_sub(backward) != delay {
            return Err(Error::Unsynchronized);
        }
        let offset = to_nanos(forward.saturating_add(backward)).div_euclid(2);
        let delay = to_nanos(delay);

        Ok(Self {
            server,
            addr,
            offset: Offset::from_nanos(i64::try_from(offset).map_err(|_e| Error::NoResponse)?),
            delay: nanos(delay),
            dispersion: log2_seconds(header.precision)
                .saturating_add(LOCAL_PRECISION)
                .saturating_add(phi(nanos(to_nanos(round_trip)))),
            jitter: LOCAL_PRECISION,
            root_delay: short(header.root_delay),
            root_dispersion: short(header.root_dispersion),
            stratum: header.stratum,
            leap: match header.leap {
                1 => Leap::Insert,
                2 => Leap::Delete,
                _ => Leap::None,
            },
            reference_id: header.reference_id,
            received,
            selection: Selection::default(),
        })
    }
}

/// RFC 5905 §8 and appendix A.5.1.1: rejects headers that cannot carry a usable time.
fn check(header: &Header) -> Result<(), Error> {
    match header.kiss_code().as_ref() {
        Some(b"DENY" | b"RSTR") => return Err(Error::Denied),
        Some(b"RATE") => return Err(Error::RateLimited),
        Some(b"NTSN") => return Err(Error::NtsNak),
        Some(_) => return Err(Error::Unsynchronized),
        None => {}
    }
    let root_distance = short(header.root_delay)
        .checked_div(2)
        .unwrap_or_default()
        .saturating_add(short(header.root_dispersion));
    if header.leap == LEAP_UNSYNCHRONIZED
        || header.stratum >= MAX_STRATUM
        || header.receive == 0
        || header.transmit == 0
        || header.reference == 0
        || diff(header.transmit, header.reference) < 0
        || root_distance >= MAX_DISPERSION
    {
        return Err(Error::Unsynchronized);
    }
    Ok(())
}

/// RFC 5905 §10 clock filter: keeps the sample with the lowest [`bound`], so the one least
/// disturbed by queuing, unless the clock may have drifted further since. Its dispersion
/// becomes the stages' dispersions, aged to its time and weighted by 2^-(i+1) in that
/// order, normalized over the stages present; its jitter, the RMS spread of the others'
/// offsets around it.
pub(crate) fn filter(samples: &[Sample]) -> Option<Sample> {
    let newest = samples.iter().map(|sample| sample.received.at).max()?;
    let mut sorted: Vec<&Sample> = samples.iter().collect();
    sorted.sort_by_key(|sample| bound(sample, newest));
    let (best, rest) = sorted.split_first()?;
    let (mut weighted, mut weights) = (0u128, 0u128);
    for (rank, sample) in (0u32..).zip(&sorted) {
        let weight = 1u128.wrapping_shl(32u32.saturating_sub(rank));
        let aged = sample.dispersion.saturating_add(phi(best
            .received
            .at
            .saturating_duration_since(sample.received.at)));
        weighted = weighted.saturating_add(aged.as_nanos().saturating_mul(weight));
        weights = weights.saturating_add(weight);
    }
    let dispersion = weighted.checked_div(weights).unwrap_or_default();
    let squares = rest.iter().fold(0u128, |sum, sample| {
        let gap = u128::from(sample.offset.as_nanos().abs_diff(best.offset.as_nanos()));
        sum.saturating_add(gap.saturating_mul(gap))
    });
    let rms = squares
        .checked_div(u128::try_from(rest.len()).ok()?)
        .unwrap_or_default()
        .isqrt();
    Some(Sample {
        dispersion: nanos(i128::try_from(dispersion).ok()?),
        jitter: nanos(i128::try_from(rms).ok()?).max(LOCAL_PRECISION),
        ..(*best).clone()
    })
}

/// How far the path and the drift of the local clock until `now` may have put off the
/// offset of `sample`.
fn bound(sample: &Sample, now: Instant) -> Duration {
    let age = now.saturating_duration_since(sample.received.at);
    sample
        .delay
        .checked_div(2)
        .unwrap_or_default()
        .saturating_add(phi(age))
}

/// A nonnegative nanosecond count as a duration; negative counts become zero.
fn nanos(count: i128) -> Duration {
    Duration::from_nanos(u64::try_from(count).unwrap_or(if count < 0 { 0 } else { u64::MAX }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use std::net::SocketAddr;
    use std::time::Duration;

    use super::{Sample, Selection, filter};
    use crate::clock::Clocks;
    use crate::error::Error;
    use crate::packet::Header;
    use crate::time::{Leap, Offset, timestamp};

    const ADDR: SocketAddr =
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 123);

    fn server_header(t2: u64, t3: u64) -> Header {
        Header {
            version: 4,
            mode: 4,
            stratum: 1,
            precision: -20,
            reference_id: *b"GPS\0",
            reference: t2 - (1 << 32),
            receive: t2,
            transmit: t3,
            ..Header::default()
        }
    }

    #[test]
    fn computes_offset_and_delay() {
        // The server is `skew` ahead; each leg takes `leg`, processing takes `hold`.
        let start = rand::random_range(0..4_000_000_000_i128) * 1_000_000_000;
        let skew = rand::random_range(-1_000_000_000_000_i128..1_000_000_000_000);
        let leg = rand::random_range(0..100_000_000_i128);
        let hold = rand::random_range(0..1_000_000_i128);
        let t1 = timestamp(start);
        let t2 = timestamp(start + leg + skew);
        let t3 = timestamp(start + leg + hold + skew);
        let t4 = timestamp(start + 2 * leg + hold);

        let sample = Sample::new(
            String::new(),
            ADDR,
            &server_header(t2, t3),
            t1,
            t4,
            Clocks::read(),
        )
        .unwrap();
        assert!((i128::from(sample.offset.as_nanos()) - skew).abs() <= 1);
        let delay = i128::try_from(sample.delay.as_nanos()).unwrap();
        assert!((delay - 2 * leg).abs() <= 1, "{delay} vs {}", 2 * leg);
        assert_eq!(sample.leap, Leap::None);
    }

    #[test]
    fn rejects_ambiguous_half_era_offset() {
        let local = rand::random_range(1..1_u64 << 62);
        let remote = local + (1 << 63);
        let header = server_header(remote, remote);
        assert_eq!(
            Sample::new(
                String::new(),
                ADDR,
                &header,
                local,
                local + 2,
                Clocks::read()
            ),
            Err(Error::Unsynchronized)
        );
    }

    #[test]
    fn rejects_kiss_codes_and_unsynchronized_servers() {
        let t = timestamp(rand::random_range(0..4_000_000_000_i128) * 1_000_000_000);
        let reject = |edit: fn(&mut Header)| {
            let mut header = server_header(t, t);
            edit(&mut header);
            Sample::new(String::new(), ADDR, &header, t, t, Clocks::read()).unwrap_err()
        };
        let kiss = |code: &[u8; 4]| {
            let mut header = server_header(t, t);
            header.stratum = 0;
            header.reference_id = *code;
            Sample::new(String::new(), ADDR, &header, t, t, Clocks::read()).unwrap_err()
        };
        assert_eq!(kiss(b"RATE"), Error::RateLimited);
        assert_eq!(kiss(b"DENY"), Error::Denied);
        assert_eq!(kiss(b"NTSN"), Error::NtsNak);
        assert_eq!(reject(|h| h.leap = 3), Error::Unsynchronized);
        assert_eq!(reject(|h| h.stratum = 16), Error::Unsynchronized);
        assert_eq!(
            reject(|h| h.transmit = h.receive - 1),
            Error::Unsynchronized
        );
        // Held for longer than the round trip took.
        assert_eq!(
            reject(|h| h.transmit = h.receive + 1),
            Error::Unsynchronized
        );
        assert_eq!(
            reject(|h| h.root_dispersion = 16 << 16),
            Error::Unsynchronized
        );
    }

    #[test]
    fn filter_keeps_the_fastest_exchange() {
        let base = rand::random_range(-1_000_000_i64..1_000_000);
        let received = Clocks::read();
        let burst: Vec<Sample> = (0..4_i64)
            .map(|i| Sample {
                server: String::new(),
                addr: ADDR,
                offset: Offset::from_nanos(base + i * 3_000),
                delay: Duration::from_micros(500 + 100 * i.unsigned_abs()),
                dispersion: Duration::from_micros(15 * (1 + i.unsigned_abs())),
                jitter: Duration::ZERO,
                root_delay: Duration::ZERO,
                root_dispersion: Duration::ZERO,
                stratum: 1,
                leap: Leap::None,
                reference_id: [0; 4],
                received,
                selection: Selection::default(),
            })
            .rev()
            .collect();
        let best = filter(&burst).unwrap();
        assert_eq!(best.offset, Offset::from_nanos(base));
        // sqrt((3² + 6² + 9²) / 3) µs
        assert_eq!(best.jitter, Duration::from_nanos(6_480));
        // (8 × 15 + 4 × 30 + 2 × 45 + 60) / 15 µs
        assert_eq!(best.dispersion, Duration::from_micros(26));

        // 64 s later, 15 µs/s of possible drift outweigh a delay 300 µs lower.
        let fresh = Sample {
            received: received.after(Duration::from_secs(64)),
            ..burst.first().unwrap().clone()
        };
        let aged: Vec<Sample> = burst.into_iter().chain([fresh.clone()]).collect();
        assert_eq!(filter(&aged).unwrap().offset, fresh.offset);
    }
}
