//! NTP time formats (RFC 5905 §6) and signed clock offsets.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Seconds from the NTP prime epoch (1900-01-01) to the Unix epoch.
const UNIX_TO_NTP_SECS: i128 = 2_208_988_800;
const NANOS_PER_SEC: i128 = 1_000_000_000;
/// RFC 5905 §7.2 `PHI`: the assumed worst-case frequency error, 15 ppm.
const PHI_PER_MILLION: u32 = 15;
/// One second in the 64-bit timestamp format.
const NTP_SEC: i128 = 1 << 32;

/// A leap second announced for the end of the current UTC day (RFC 5905 §7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Leap {
    /// No leap second.
    #[default]
    None,
    /// The last minute of the day has 61 seconds.
    Insert,
    /// The last minute of the day has 59 seconds.
    Delete,
}

/// A signed clock offset: how far ahead of the local clock the measured time is.
///
/// Nanosecond resolution, ±292 years of range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Offset(i64);

impl Offset {
    /// The offset of `nanos` nanoseconds.
    #[must_use]
    pub const fn from_nanos(nanos: i64) -> Self {
        Self(nanos)
    }

    /// The offset in nanoseconds; positive when the local clock is behind.
    #[must_use]
    pub const fn as_nanos(self) -> i64 {
        self.0
    }

    /// The size of the offset, without its sign.
    #[must_use]
    pub const fn magnitude(self) -> Duration {
        Duration::from_nanos(self.0.unsigned_abs())
    }

    /// `time` moved by this offset, or `None` if that leaves `SystemTime`'s range.
    ///
    /// # Example
    ///
    /// ```
    /// use std::time::{Duration, SystemTime};
    /// use ntp_rs::Offset;
    ///
    /// let now = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
    /// let ahead = Offset::from_nanos(-1_500_000_000).apply(now);
    /// assert_eq!(ahead, Some(SystemTime::UNIX_EPOCH + Duration::from_millis(8_500)));
    /// ```
    #[must_use]
    pub fn apply(self, time: SystemTime) -> Option<SystemTime> {
        if self.0 < 0 {
            time.checked_sub(self.magnitude())
        } else {
            time.checked_add(self.magnitude())
        }
    }
}

impl fmt::Display for Offset {
    /// Seconds with nanosecond digits and an explicit sign, e.g. `-0.000412345s`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.0 < 0 { '-' } else { '+' };
        let magnitude = self.magnitude();
        write!(
            f,
            "{sign}{}.{:09}s",
            magnitude.as_secs(),
            magnitude.subsec_nanos()
        )
    }
}

/// Nanoseconds since the Unix epoch, negative before it.
pub(crate) fn unix_nanos(time: SystemTime) -> i128 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(after) => i128::try_from(after.as_nanos()).unwrap_or(i128::MAX),
        Err(before) => {
            i128::try_from(before.duration().as_nanos()).map_or(i128::MIN, i128::saturating_neg)
        }
    }
}

/// The 64-bit NTP timestamp of `unix_nanos`, rounded to the nearest 2^-32 s and
/// reduced modulo the 136-year era.
pub(crate) fn timestamp(unix_nanos: i128) -> u64 {
    let ntp_nanos = unix_nanos.saturating_add(UNIX_TO_NTP_SECS.saturating_mul(NANOS_PER_SEC));
    let secs = ntp_nanos.div_euclid(NANOS_PER_SEC);
    let fraction = ntp_nanos
        .rem_euclid(NANOS_PER_SEC)
        .saturating_mul(NTP_SEC)
        .saturating_add(NANOS_PER_SEC.div_euclid(2))
        .div_euclid(NANOS_PER_SEC);
    // A fraction rounded up to a whole second carries into the seconds.
    u64::try_from(secs.rem_euclid(NTP_SEC))
        .unwrap_or_default()
        .wrapping_shl(32)
        .wrapping_add(u64::try_from(fraction).unwrap_or_default())
}

/// `a - b` in 2^-32 s units, correct across era boundaries while the true difference is
/// under 68 years (RFC 5905 §6).
#[cfg(feature = "client")]
pub(crate) fn diff(a: u64, b: u64) -> i128 {
    i128::from(a.wrapping_sub(b).cast_signed())
}

/// 2^-32 s units to nanoseconds, rounded to nearest.
#[cfg(feature = "client")]
pub(crate) const fn to_nanos(units: i128) -> i128 {
    units
        .saturating_mul(NANOS_PER_SEC)
        .saturating_add(NTP_SEC.div_euclid(2))
        .div_euclid(NTP_SEC)
}

/// A 32-bit NTP short value (16.16 seconds) as a duration, rounded up: these are error
/// bounds, so they never shrink.
#[cfg(feature = "client")]
pub(crate) fn short(value: u32) -> Duration {
    let nanos = u64::from(value)
        .saturating_mul(1_000_000_000)
        .div_ceil(1 << 16);
    Duration::from_nanos(nanos)
}

/// The frequency tolerance's contribution over `elapsed`.
pub(crate) fn phi(elapsed: Duration) -> Duration {
    elapsed
        .saturating_mul(PHI_PER_MILLION)
        .checked_div(1_000_000)
        .unwrap_or_default()
}

/// A duration as a 32-bit NTP short value (16.16 seconds), rounded up like [`short`] and
/// at most the longest one, 18 hours.
#[cfg(feature = "server")]
pub(crate) fn short_from(duration: Duration) -> u32 {
    let units = duration
        .as_nanos()
        .saturating_mul(1 << 16)
        .div_ceil(1_000_000_000);
    u32::try_from(units).unwrap_or(u32::MAX)
}

/// `2^log2` seconds, for the precision field; clamped to `[2^-32 s, 2^6 s]`.
#[cfg(feature = "client")]
pub(crate) fn log2_seconds(log2: i8) -> Duration {
    if let Ok(exponent) = u32::try_from(log2) {
        return Duration::from_secs(1u64.wrapping_shl(exponent.min(6)));
    }
    let exponent = u32::from(log2.unsigned_abs().min(32));
    Duration::from_nanos(1_000_000_000u64.div_ceil(1u64.wrapping_shl(exponent)))
}

#[cfg(all(test, feature = "client"))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::{Offset, diff, log2_seconds, short, timestamp, to_nanos, unix_nanos};

    #[test]
    fn timestamps_round_trip_across_eras() {
        // RFC 5905 §6: era 1 begins 2036-02-07T06:28:16Z, Unix 2_085_978_496.
        let era_one = 2_085_978_496_i128 * 1_000_000_000;
        assert_eq!(timestamp(era_one), 0);
        assert_eq!(timestamp(0), 2_208_988_800 << 32);

        let a = rand::random_range(0..4_000_000_000_i128) * 1_000_000_000
            + rand::random_range(0..1_000_000_000);
        let gap = rand::random_range(-2_000_000_000_i128..2_000_000_000) * 1_000_000_000
            + rand::random_range(0..1_000_000_000);
        let measured = to_nanos(diff(timestamp(a + gap), timestamp(a)));
        assert!((measured - gap).abs() <= 1, "{measured} vs {gap}");
    }

    #[test]
    fn converts_wall_clock_and_formats() {
        let nanos = rand::random_range(0..u32::MAX.into());
        let time = UNIX_EPOCH + Duration::from_nanos(nanos);
        assert_eq!(unix_nanos(time), i128::from(nanos));
        assert_eq!(
            unix_nanos(UNIX_EPOCH - Duration::from_nanos(nanos)),
            -i128::from(nanos)
        );

        let offset = Offset::from_nanos(-1_000_000_007);
        assert_eq!(offset.to_string(), "-1.000000007s");
        assert_eq!(
            offset.apply(SystemTime::UNIX_EPOCH + Duration::from_secs(2)),
            Some(UNIX_EPOCH + Duration::from_nanos(999_999_993))
        );
    }

    #[test]
    fn decodes_short_and_precision_fields_upward() {
        assert_eq!(short(0x0001_8000), Duration::from_millis(1_500));
        assert_eq!(short(1), Duration::from_nanos(15_259));
        assert_eq!(log2_seconds(-20), Duration::from_nanos(954));
        assert_eq!(log2_seconds(2), Duration::from_secs(4));
        assert_eq!(log2_seconds(i8::MAX), Duration::from_secs(64));
    }
}
