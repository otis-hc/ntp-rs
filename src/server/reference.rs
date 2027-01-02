//! What a server's time rests on: its clock, and the quality it claims for it.

use std::time::{Duration, SystemTime};

use tokio::time::Instant;

#[cfg(feature = "client")]
use crate::client::select::Measurement;
use crate::packet::{Header, LEAP_UNSYNCHRONIZED, MAX_STRATUM, MODE_SERVER};
use crate::time::{Leap, phi, short_from, timestamp, unix_nanos};

/// 2^-23 s, about 119 ns: what reading the clock and a kernel arrival stamp resolve.
const PRECISION: i8 = -23;

/// Where a [`TimeServer`](crate::TimeServer)'s time comes from, and how good it is.
///
/// - [`Reference::system`]: the system clock, which something else keeps right.
/// - `Reference::measured`, with the `client` feature: a `Measurement`, without touching
///   the system clock.
/// - [`Reference::unsynchronized`]: none yet.
///
/// # Example
///
/// ```
/// use std::time::Duration;
/// use ntp_rs::Reference;
///
/// // A GPS receiver disciplines the system clock to within 2 µs.
/// let mut gps = Reference::system(1, *b"GPS\0");
/// gps.root_dispersion = Duration::from_micros(2);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reference {
    /// The leap second to announce.
    pub leap: Leap,
    /// The distance from a reference clock: 1 if the server has one itself, otherwise one
    /// more than its upstream server. At 0, or from 16, the server tells its clients that
    /// it is not synchronized.
    pub stratum: u8,
    /// The reference ID (RFC 5905 §7.3): at stratum 1 a code for the clock, padded with
    /// zeros, such as `GPS`, `PPS` or `DCF`. Above, the upstream server's IPv4 address, or
    /// the first four bytes of the MD5 of its IPv6 address, by which two servers notice
    /// that they follow each other.
    pub id: [u8; 4],
    /// The round-trip delay to the reference clock.
    pub root_delay: Duration,
    /// The largest error relative to the reference clock, not counting the delay.
    pub root_dispersion: Duration,
    clock: Clock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Clock {
    System,
    /// The time was `time` at `at`, and has advanced with the monotonic clock since.
    #[cfg_attr(not(any(feature = "client", test)), expect(dead_code))]
    Measured {
        time: SystemTime,
        at: Instant,
    },
}

impl Reference {
    /// The system clock, kept right by something else: a receiver, or another NTP daemon.
    ///
    /// The server takes it as correct at every moment, and never ages
    /// [`root_dispersion`](Self::root_dispersion). If the clock's source is lost, pass on
    /// its state with [`TimeServer::set_reference`](crate::TimeServer::set_reference).
    #[must_use]
    pub const fn system(stratum: u8, id: [u8; 4]) -> Self {
        Self {
            leap: Leap::None,
            stratum,
            id,
            root_delay: Duration::ZERO,
            root_dispersion: Duration::ZERO,
            clock: Clock::System,
        }
    }

    /// No time to serve yet: clients are told so, and use other servers.
    #[must_use]
    pub const fn unsynchronized() -> Self {
        Self::system(MAX_STRATUM, *b"INIT")
    }

    /// The time of `measurement`, one stratum below its closest source.
    ///
    /// It advances with the monotonic clock: the system clock may be wrong, or be stepped.
    /// Until replaced by a newer measurement, its root dispersion grows by 15 µs per
    /// second, the drift RFC 5905 assumes.
    ///
    /// Two events make it wrong until then, so measure again right after them:
    ///
    /// - A leap second, which it does not follow.
    /// - A suspend of the machine, or a pause of the virtual one: on Linux, the monotonic
    ///   clock stands still meanwhile.
    #[cfg(feature = "client")]
    #[cfg_attr(docsrs, doc(cfg(feature = "client")))]
    #[must_use]
    pub fn measured(measurement: &Measurement) -> Self {
        let Some(closest) = measurement.sources.first() else {
            return Self::unsynchronized();
        };
        let root_delay = closest.root_delay.saturating_add(closest.delay);
        let half_delay = root_delay.checked_div(2).unwrap_or_default();
        Self {
            leap: measurement.leap,
            stratum: closest.stratum.saturating_add(1),
            id: super::refid::of(closest.addr.ip()),
            root_delay,
            // So that clients, who add half the delay back, arrive at the root distance.
            root_dispersion: measurement.root_distance.saturating_sub(half_delay),
            clock: Clock::Measured {
                time: measurement.time,
                at: measurement.at,
            },
        }
    }

    /// The current time, in Unix nanoseconds.
    pub(super) fn now(&self) -> i128 {
        match self.clock {
            Clock::System => unix_nanos(SystemTime::now()),
            Clock::Measured { time, at } => unix_nanos(time).saturating_add(nanos(at.elapsed())),
        }
    }

    /// The response to `request`, which arrived at `received`; it leaves now.
    pub(super) fn respond(&self, request: &Header, received: i128) -> Header {
        let response = Header {
            version: request.version,
            mode: MODE_SERVER,
            poll: request.poll,
            precision: PRECISION,
            origin: request.transmit,
            receive: timestamp(received),
            // Not before the arrival, even if the system clock was stepped back since.
            transmit: timestamp(self.now().max(received)),
            ..Header::default()
        };
        if !(1..MAX_STRATUM).contains(&self.stratum) {
            // RFC 5905 §7.3 and §7.4: stratum 16 is sent as 0, with a kiss code.
            return Header {
                leap: LEAP_UNSYNCHRONIZED,
                reference_id: *b"INIT",
                ..response
            };
        }
        let (reference, age) = match self.clock {
            Clock::System => (received, Duration::ZERO),
            Clock::Measured { time, at } => (unix_nanos(time).min(received), at.elapsed()),
        };
        Header {
            leap: match self.leap {
                Leap::None => 0,
                Leap::Insert => 1,
                Leap::Delete => 2,
            },
            stratum: self.stratum,
            root_delay: short_from(self.root_delay),
            root_dispersion: short_from(self.root_dispersion.saturating_add(phi(age))),
            reference_id: self.id,
            reference: timestamp(reference),
            ..response
        }
    }
}

pub(super) fn nanos(duration: Duration) -> i128 {
    i128::try_from(duration.as_nanos()).unwrap_or(i128::MAX)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::time::{Duration, SystemTime};

    use tokio::time::Instant;

    use super::{Clock, Reference, nanos};
    use crate::packet::Header;
    use crate::time::{timestamp, unix_nanos};

    #[test]
    fn a_measured_time_advances_and_loses_precision() {
        let age = Duration::from_secs(rand::random_range(1_000..100_000));
        let time = SystemTime::UNIX_EPOCH;
        let Some(at) = Instant::now().checked_sub(age) else {
            return; // The machine has not been up for that long.
        };
        let reference = Reference {
            clock: Clock::Measured { time, at },
            ..Reference::system(2, rand::random())
        };
        let response = reference.respond(&Header::default(), reference.now());
        assert!(reference.now() >= nanos(age));
        assert_eq!(response.reference, timestamp(0));
        // 15 µs per second, in units of 2^-16 s.
        let drift = age.as_micros().saturating_mul(15 << 16) / 1_000_000_000_000;
        let extra = u128::from(response.root_dispersion).checked_sub(drift);
        assert!(extra.is_some_and(|extra| extra <= 2), "{age:?}");
    }

    #[test]
    fn never_transmits_before_it_received() {
        // As if the clock was stepped back by a minute in between.
        let received = unix_nanos(SystemTime::now()).saturating_add(60_000_000_000);
        let response = Reference::system(1, *b"PPS\0").respond(&Header::default(), received);
        assert_eq!(response.receive, timestamp(received));
        assert_eq!(response.transmit, response.receive);
    }
}
