//! Combining servers: the intersection algorithm (RFC 5905 §11.2.1) discards falsetickers,
//! and the survivors near the closest one are averaged by inverse root distance (§11.2.3).

use std::collections::HashSet;
use std::time::{Duration, SystemTime};

use tokio::time::Instant;

use crate::client::Config;
use crate::client::sample::Sample;
use crate::clock::Clocks;
use crate::error::Error;
use crate::time::{Leap, Offset};

/// Weights are `WEIGHT_SCALE / root distance in ns`. Root distances are at least 2.5 ms,
/// so weights stay under 2^39 and `weight * offset` under 2^102.
const WEIGHT_SCALE: i128 = 1_000_000_000_000_000_000;
/// chrony's `combinelimit`: only survivors whose root distance is under this multiple of
/// the closest one's are averaged. Long paths are the likely asymmetric ones, and even a
/// small weight lets their bias through.
const COMBINE_LIMIT: i128 = 3;

/// The time agreed by several servers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Measurement {
    /// The agreed time minus the local clock, as of the measurement.
    pub offset: Offset,
    /// An upper bound on the offset's error from UTC, if the averaged servers are honest:
    /// the harmonic mean of their root distances, which bounds any average weighted by
    /// their inverses. It grows by 15 µs per second of age.
    pub root_distance: Duration,
    /// The weighted RMS spread of the averaged servers' offsets around [`Self::offset`].
    pub jitter: Duration,
    /// The leap second warning held by a majority of the surviving servers, so no single
    /// server can announce one.
    pub leap: Leap,
    /// The servers averaged into [`Self::offset`], closest (lowest root distance) first:
    /// the survivors of selection, only the preferred ones if any, whose root distance is
    /// under three times the reference's. The reference is the closest of them once
    /// [`Config::stratum_weight`] is added per stratum.
    pub sources: Vec<Sample>,
    /// The servers the intersection algorithm rejected: their time disagrees with the
    /// majority's.
    pub falsetickers: Vec<Sample>,
    /// The servers that answered but were not averaged: marked `noselect`, beyond
    /// [`Config::max_distance`], an address already voting under another name,
    /// survivors passed over for preferred ones, or beyond three times the reference's
    /// root distance.
    pub unused: Vec<Sample>,
    /// The corrected time at `at`.
    pub(crate) time: SystemTime,
    pub(crate) at: Instant,
}

impl Measurement {
    /// The current time: the measured time advanced by the local monotonic clock, so
    /// steps of the system clock since the measurement do not affect it.
    #[must_use]
    pub fn now(&self) -> SystemTime {
        self.time
            .checked_add(self.at.elapsed())
            .unwrap_or(self.time)
    }
}

/// Selects the truechimers among `samples` and combines them, as `config` directs.
pub(crate) fn combine(samples: Vec<Sample>, config: &Config) -> Result<Measurement, Error> {
    combine_reporting(samples, config, |_| {})
}

/// Report rejected samples even when too few survivors remain for a measurement.
pub(crate) fn combine_reporting(
    samples: Vec<Sample>,
    config: &Config,
    mut rejected: impl FnMut(&Sample),
) -> Result<Measurement, Error> {
    if samples.len() < config.min_servers {
        return Err(Error::TooFewServers {
            answered: samples.len(),
            required: config.min_servers,
        });
    }
    let Clocks { wall, at } = Clocks::read();
    // RFC 5905 §11.2.1 `MAXDIST`: a wide interval agrees with anything, so it could
    // lend a majority to falsetickers.
    let max_distance = nanos(config.max_distance);
    let (mut candidates, mut unused): (Vec<_>, Vec<_>) = samples
        .into_iter()
        .map(|sample| {
            let distance = nanos(sample.root_distance_at(at)).max(1);
            (sample, distance)
        })
        .partition(|(sample, distance)| !sample.selection.noselect && *distance <= max_distance);
    // A server reached under several names, or answering for several pools, votes once.
    candidates.sort_unstable_by_key(|&(_, distance)| distance);
    let trusted_addrs: HashSet<_> = candidates
        .iter()
        .filter(|(sample, _)| sample.selection.trust)
        .map(|(sample, _)| sample.addr)
        .collect();
    let mut seen = HashSet::new();
    let aliases;
    (candidates, aliases) = candidates.into_iter().partition(|(sample, _)| {
        (sample.selection.trust || !trusted_addrs.contains(&sample.addr))
            && seen.insert(sample.addr)
    });
    unused.extend(aliases);

    // When any server is trusted, the trusted alone make the majority.
    let trusted = !trusted_addrs.is_empty();
    let intervals: Vec<(i128, i128)> = candidates
        .iter()
        .filter(|(sample, _)| !trusted || sample.selection.trust)
        .map(|(sample, distance)| (i128::from(sample.offset.as_nanos()), *distance))
        .collect();
    let (low, high) = intersection(&intervals).ok_or(Error::NoMajority)?;
    let (mut survivors, falsetickers): (Vec<_>, Vec<_>) =
        candidates.into_iter().partition(|(sample, distance)| {
            let offset = i128::from(sample.offset.as_nanos());
            offset.saturating_sub(*distance) <= high && offset.saturating_add(*distance) >= low
        });
    for (sample, _) in &falsetickers {
        rejected(sample);
    }
    if survivors.len() < config.min_servers {
        return Err(Error::TooFewServers {
            answered: survivors.len(),
            required: config.min_servers,
        });
    }
    let leap = majority_leap(&survivors.iter().map(|(s, _)| s.leap).collect::<Vec<_>>());

    if survivors.iter().any(|(sample, _)| sample.selection.prefer) {
        let others;
        (survivors, others) = survivors
            .into_iter()
            .partition(|(sample, _)| sample.selection.prefer);
        unused.extend(others);
    }
    // The reference is the closest survivor, each stratum above the lowest counting as
    // `stratum_weight` farther.
    let lowest = survivors
        .iter()
        .map(|(s, _)| s.stratum)
        .min()
        .unwrap_or_default();
    let per_stratum = nanos(config.stratum_weight);
    let reference = survivors
        .iter()
        .map(|(sample, distance)| {
            let strata = i128::from(sample.stratum.saturating_sub(lowest));
            (
                distance.saturating_add(per_stratum.saturating_mul(strata)),
                *distance,
            )
        })
        .min()
        .map_or(0, |(_, distance)| distance);
    let limit = reference.saturating_mul(COMBINE_LIMIT);
    let (averaged, beyond): (Vec<_>, Vec<_>) = survivors
        .into_iter()
        .partition(|&(_, distance)| distance < limit);
    unused.extend(beyond);

    let (offset, root_distance, jitter) = average(&averaged).ok_or(Error::NoMajority)?;
    let samples = |list: Vec<(Sample, i128)>| list.into_iter().map(|(sample, _)| sample).collect();
    Ok(Measurement {
        offset,
        root_distance,
        jitter,
        leap,
        time: offset.apply(wall).unwrap_or(wall),
        at,
        sources: samples(averaged),
        falsetickers: samples(falsetickers),
        unused: samples(unused),
    })
}

/// The offset of `sources` weighted by inverse root distance, the harmonic mean of their
/// root distances, and the weighted RMS spread of their offsets.
fn average(sources: &[(Sample, i128)]) -> Option<(Offset, Duration, Duration)> {
    let (mut weights, mut weighted) = (0i128, 0i128);
    for (sample, distance) in sources {
        let weight = WEIGHT_SCALE.checked_div(*distance)?;
        weights = weights.checked_add(weight)?;
        weighted = weight
            .checked_mul(sample.offset.as_nanos().into())
            .and_then(|term| weighted.checked_add(term))?;
    }
    let offset = i64::try_from(rounded_div(weighted, weights)?).ok()?;
    let count = i128::try_from(sources.len()).ok()?;
    let root_distance = rounded_div(WEIGHT_SCALE.checked_mul(count)?, weights)?;
    let mut squares = 0u128;
    for (sample, distance) in sources {
        let gap = u128::from(sample.offset.as_nanos().abs_diff(offset));
        let weight = WEIGHT_SCALE.checked_div(*distance)?.unsigned_abs();
        squares = squares.saturating_add(gap.saturating_mul(gap).saturating_mul(weight));
    }
    let jitter = squares.checked_div(weights.unsigned_abs())?.isqrt();
    Some((
        Offset::from_nanos(offset),
        Duration::from_nanos(u64::try_from(root_distance).unwrap_or(u64::MAX)),
        Duration::from_nanos(u64::try_from(jitter).unwrap_or(u64::MAX)),
    ))
}

fn nanos(duration: Duration) -> i128 {
    i128::try_from(duration.as_nanos()).unwrap_or(i128::MAX)
}

/// RFC 5905 §11.2.1 and appendix A.5.5.1: the smallest interval containing the correctness
/// intervals `offset ± distance` of a majority, with at most as many midpoints outside it
/// as servers presumed false.
fn intersection(intervals: &[(i128, i128)]) -> Option<(i128, i128)> {
    // (edge, -1 lowpoint | 0 midpoint | +1 highpoint); ties sort lowpoints first, so
    // touching intervals overlap.
    let mut edges: Vec<(i128, i8)> = intervals
        .iter()
        .flat_map(|&(offset, distance)| {
            [
                (offset.saturating_sub(distance), -1),
                (offset, 0),
                (offset.saturating_add(distance), 1),
            ]
        })
        .collect();
    edges.sort_unstable();
    let total = intervals.len();

    let mut falsetickers = 0usize;
    while falsetickers.checked_mul(2)? < total {
        let needed = total.checked_sub(falsetickers)?;
        let mut outside = 0usize;
        let low = scan(edges.iter().copied(), -1, needed, &mut outside);
        let high = scan(edges.iter().rev().copied(), 1, needed, &mut outside);
        if let (Some(low), Some(high)) = (low, high)
            && outside <= falsetickers
            && low <= high
        {
            return Some((low, high));
        }
        falsetickers = falsetickers.checked_add(1)?;
    }
    None
}

/// Walks `edges` until `needed` intervals are open, counting the midpoints passed.
/// `opening` is the edge type that opens an interval in this direction.
fn scan(
    edges: impl Iterator<Item = (i128, i8)>,
    opening: i8,
    needed: usize,
    outside: &mut usize,
) -> Option<i128> {
    let mut open = 0usize;
    for (edge, kind) in edges {
        if kind == opening {
            open = open.saturating_add(1);
        } else if kind == 0 {
            *outside = outside.saturating_add(1);
        } else {
            open = open.saturating_sub(1);
        }
        if open >= needed {
            return Some(edge);
        }
    }
    None
}

fn majority_leap(votes: &[Leap]) -> Leap {
    [Leap::Insert, Leap::Delete]
        .into_iter()
        .find(|&leap| {
            let count = votes.iter().filter(|&&vote| vote == leap).count();
            count.saturating_mul(2) > votes.len()
        })
        .unwrap_or_default()
}

fn rounded_div(numerator: i128, denominator: i128) -> Option<i128> {
    let half = denominator.checked_div(2)?;
    let adjusted = if numerator < 0 {
        numerator.checked_sub(half)?
    } else {
        numerator.checked_add(half)?
    };
    adjusted.checked_div(denominator)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use std::net::SocketAddr;
    use std::time::Duration;

    use super::{combine, intersection};
    use crate::client::Config;
    use crate::client::sample::{Sample, Selection};
    use crate::clock::Clocks;
    use crate::error::Error;
    use crate::time::{Leap, Offset};

    fn config(min_servers: usize) -> Config {
        Config {
            min_servers,
            ..Config::default()
        }
    }

    fn sample(offset_nanos: i64, root_dispersion: Duration) -> Sample {
        Sample {
            server: String::new(),
            addr: SocketAddr::from((rand::random::<[u8; 4]>(), 123)),
            offset: Offset::from_nanos(offset_nanos),
            delay: Duration::ZERO,
            dispersion: Duration::ZERO,
            jitter: Duration::ZERO,
            root_delay: Duration::ZERO,
            root_dispersion,
            stratum: 1,
            leap: Leap::None,
            reference_id: [0; 4],
            received: Clocks::read(),
            selection: Selection::default(),
        }
    }

    #[test]
    fn intersection_outvotes_a_falseticker() {
        let truth = rand::random_range(-1_000_000_000_i128..1_000_000_000);
        let honest = [(truth - 2, 10), (truth + 3, 10), (truth, 5)];
        let liar = (truth + 3_600_000_000_000, 10);
        let mut all = honest.to_vec();
        all.insert(rand::random_range(0..=3), liar);
        assert_eq!(intersection(&all), Some((truth - 5, truth + 5)));
        // Two against two has no majority.
        assert_eq!(
            intersection(&[honest[0], honest[1], liar, (liar.0 + 1, 10)]),
            None
        );
    }

    #[test]
    fn combine_weights_by_inverse_distance() {
        let base = rand::random_range(-1_000_000_000_i64..1_000_000_000);
        // Root distances 2.5 + 12.5 ms and 2.5 + 27.5 ms: weights 2:1, up to microseconds
        // of aging. 2.5 + 57.5 ms is a truechimer, but beyond three times the closest: not
        // averaged. Beyond the maximum distance, a server takes no part at all.
        let near = Sample {
            leap: Leap::Insert,
            ..sample(base, Duration::from_micros(12_500))
        };
        let far = sample(base + 4_500_000, Duration::from_micros(27_500));
        let wide = sample(base - 5_000_000, Duration::from_micros(57_500));
        let lie = sample(base + 3_600_000_000_000, Duration::from_millis(10));
        let vague = sample(base, Duration::from_secs(2));

        let all = vec![far.clone(), lie.clone(), vague, wide, near.clone()];
        let time = combine(all, &config(2)).unwrap();
        let shift = time.offset.as_nanos() - base;
        assert!((shift - 1_500_000).abs() < 1_000, "{shift}");
        let offsets: Vec<Offset> = time.sources.iter().map(|s| s.offset).collect();
        assert_eq!(offsets, [near.offset, far.offset]);
        assert_eq!(time.falsetickers, [lie]);
        let bound = time.root_distance.as_nanos();
        assert!(bound.abs_diff(20_000_000) < 10_000, "{bound}");
        // One server of the three survivors announcing a leap second is no majority.
        assert_eq!(time.leap, Leap::None);

        // The same address under two names counts once.
        assert_eq!(
            combine(vec![near.clone(), far, near], &config(3)),
            Err(Error::TooFewServers {
                answered: 2,
                required: 3
            })
        );
    }

    #[test]
    fn trusted_sample_wins_over_a_closer_alias() {
        let mut trusted = sample(rand::random(), Duration::from_millis(10));
        trusted.selection.trust = true;
        let alias = Sample {
            addr: trusted.addr,
            ..sample(rand::random(), Duration::ZERO)
        };
        let time = combine(vec![alias.clone(), trusted.clone()], &config(1)).unwrap();
        assert_eq!(time.sources, [trusted]);
        assert_eq!(time.unused, [alias]);
    }

    #[test]
    fn options_steer_selection() {
        let base = rand::random_range(-1_000_000_000_i64..1_000_000_000);
        let ms = Duration::from_millis;
        let with = |sample: Sample, selection| Sample {
            selection,
            ..sample
        };
        let trust = Selection {
            trust: true,
            ..Selection::default()
        };
        // Three liars agree, but two trusted servers make the majority alone.
        let mut all: Vec<Sample> = (0..3)
            .map(|_| sample(base + 3_600_000_000_000, ms(5)))
            .collect();
        all.extend([
            with(sample(base, ms(5)), trust),
            with(sample(base, ms(5)), trust),
        ]);
        // A truechimer, preferred: the only one averaged.
        let prefer = Selection {
            prefer: true,
            ..Selection::default()
        };
        let preferred = with(sample(base + 2_000, ms(10)), prefer);
        all.push(preferred.clone());
        let noselect = Selection {
            noselect: true,
            ..Selection::default()
        };
        all.push(with(sample(base, ms(1)), noselect));

        let time = combine(all, &config(3)).unwrap();
        assert_eq!(time.falsetickers.len(), 3);
        assert_eq!(time.sources, [preferred]);
        assert_eq!(time.offset, Offset::from_nanos(base + 2_000));
        assert_eq!(time.unused.len(), 3);

        // Root distances 6 and 20 ms: the closer one, at stratum 9, is the reference
        // unless strata weigh 10 ms each, and then the farther one is averaged too.
        let near = Sample {
            stratum: 9,
            ..sample(base, Duration::from_micros(3_500))
        };
        let far = sample(base, Duration::from_micros(17_500));
        let averaged = |stratum_weight| {
            let config = Config {
                stratum_weight,
                ..config(2)
            };
            combine(vec![near.clone(), far.clone()], &config)
                .unwrap()
                .sources
                .len()
        };
        assert_eq!(averaged(Duration::ZERO), 1);
        assert_eq!(averaged(ms(10)), 2);
    }
}
