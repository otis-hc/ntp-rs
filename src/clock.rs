//! The wall clock and the monotonic clock, read together to notice steps.

use std::time::{Duration, SystemTime};

use tokio::time::Instant;

use crate::time::unix_nanos;

/// The slewing rate limit of Linux's `adjtime`: how fast the wall clock may drift from a
/// monotonic clock that is not slewed with it, as on macOS.
const MAX_SLEW_PER_SEC: Duration = Duration::from_micros(500);
/// Leeway for the clocks being read a moment apart.
const LEEWAY: Duration = Duration::from_millis(1);

/// Both clocks at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Clocks {
    pub(crate) wall: SystemTime,
    pub(crate) at: Instant,
}

impl Clocks {
    /// Reads both clocks. The thread may be suspended between two reads, so this takes the
    /// closest of three pairs.
    pub(crate) fn read() -> Self {
        let pair = || {
            let at = Instant::now();
            let wall = SystemTime::now();
            (at.elapsed(), Self { wall, at })
        };
        let closest = |a: (Duration, Self), b: (Duration, Self)| if b.0 < a.0 { b } else { a };
        closest(closest(pair(), pair()), pair()).1
    }

    /// Both clocks `elapsed` later, if nothing steps them.
    pub(crate) fn after(self, elapsed: Duration) -> Self {
        Self {
            wall: self.wall.checked_add(elapsed).unwrap_or(self.wall),
            at: self.at.checked_add(elapsed).unwrap_or(self.at),
        }
    }

    /// Whether the wall clock moved against the monotonic one since `earlier` by more than
    /// slewing and the corrections `reported` explain: a step, or a suspend of the machine.
    pub(crate) fn stepped_since(&self, earlier: &Self, reported: Duration) -> bool {
        let elapsed = self.at.saturating_duration_since(earlier.at);
        let jump = unix_nanos(self.wall)
            .saturating_sub(unix_nanos(earlier.wall))
            .saturating_sub(i128::try_from(elapsed.as_nanos()).unwrap_or(i128::MAX))
            .unsigned_abs();
        let slew =
            MAX_SLEW_PER_SEC.saturating_mul(u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX));
        let allowed = reported.saturating_add(slew).saturating_add(LEEWAY);
        jump > allowed.as_nanos()
    }
}
