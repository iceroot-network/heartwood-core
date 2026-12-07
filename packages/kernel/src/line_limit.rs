//! A limit on log lines per source: at most one line a second for each source, which names how
//! many went without one since the last.
//!
//! A source that can make the node write a line (a peer or a client whose transactions fail) must
//! not be able to write to the log as fast as it sends. The limit keeps one entry per source and
//! at most `capacity` sources: when the table is full, entries a second old are swept, and a
//! source that still finds no place goes without a line.

use std::collections::BTreeMap;

/// The length of the window of one line, in milliseconds.
const WINDOW_MS: i64 = 1_000;

/// The limit on the lines of the sources `K`.
#[derive(Debug)]
pub struct LineLimit<K> {
    capacity: usize,
    /// For each source: when its last line was written, and how many went without one since.
    sources: BTreeMap<K, (i64, u64)>,
    /// Before this time a sweep of a full table would remove nothing: the oldest entry of the last
    /// sweep that left the table full has no line to forget until then (entries only get newer).
    next_sweep_ms: i64,
}

impl<K: Ord + Clone> LineLimit<K> {
    /// A limit that keeps at most `capacity` sources.
    pub fn new(capacity: usize) -> LineLimit<K> {
        LineLimit {
            capacity,
            sources: BTreeMap::new(),
            next_sweep_ms: i64::MIN,
        }
    }

    /// Whether `source` may write a line at `now_ms`: how many of its lines went without one
    /// since its last line, or `None` when this one goes without.
    pub fn admit(&mut self, source: &K, now_ms: i64) -> Option<u64> {
        if let Some((since, held)) = self.sources.get_mut(source) {
            if now_ms.saturating_sub(*since) < WINDOW_MS {
                *held = held.saturating_add(1);
                return None;
            }
            *since = now_ms;
            return Some(std::mem::take(held));
        }
        if self.sources.len() >= self.capacity && now_ms >= self.next_sweep_ms {
            self.sources
                .retain(|_, (since, _)| now_ms.saturating_sub(*since) < WINDOW_MS);
            if self.sources.len() >= self.capacity {
                let oldest = self.sources.values().map(|(since, _)| *since).min();
                self.next_sweep_ms =
                    oldest.map_or(i64::MIN, |since| since.saturating_add(WINDOW_MS));
            } else {
                // A table that is no longer full holds no bound: the clock may step back, and the
                // entries inserted then can be older than the last sweep's oldest.
                self.next_sweep_ms = i64::MIN;
            }
        }
        if self.sources.len() >= self.capacity {
            return None;
        }
        self.sources.insert(source.clone(), (now_ms, 0));
        Some(0)
    }

    /// How many sources the limit keeps.
    pub fn len(&self) -> usize {
        self.sources.len()
    }

    /// Whether it keeps none.
    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_writes_one_line_a_second_and_the_next_names_the_rest() {
        let mut limit = LineLimit::new(8);
        assert_eq!(limit.admit(&"a", 0), Some(0));
        assert_eq!(limit.admit(&"a", 10), None);
        assert_eq!(limit.admit(&"a", 999), None);
        assert_eq!(
            limit.admit(&"b", 999),
            Some(0),
            "another source has its own"
        );
        assert_eq!(limit.admit(&"a", 1_000), Some(2));
        assert_eq!(limit.admit(&"a", 1_500), None);
        assert_eq!(limit.admit(&"a", 2_000), Some(1));
    }

    #[test]
    fn a_full_table_sweeps_the_old_and_refuses_a_new_source_when_none_is_old() {
        let mut limit = LineLimit::new(2);
        assert_eq!(limit.admit(&1, 0), Some(0));
        assert_eq!(limit.admit(&2, 100), Some(0));
        assert_eq!(limit.admit(&3, 500), None, "no place, so no line");
        assert_eq!(limit.len(), 2);
        assert_eq!(limit.admit(&3, 1_050), Some(0), "the first entry was swept");
        assert_eq!(limit.len(), 2);
    }

    #[test]
    fn a_clock_that_steps_back_after_a_sweep_that_freed_the_table_still_sweeps() {
        let mut limit = LineLimit::new(2);
        assert_eq!(limit.admit(&"a", 4_000), Some(0));
        assert_eq!(limit.admit(&"b", 4_000), Some(0));
        assert_eq!(limit.admit(&"c", 4_500), None, "full, nothing a second old");
        assert_eq!(limit.admit(&"c", 5_000), Some(0), "a and b swept");
        assert_eq!(limit.admit(&"d", 1_000), Some(0), "the clock stepped back");
        assert_eq!(
            limit.admit(&"e", 2_500),
            Some(0),
            "d is a second old at 2500, so the plain rule sweeps it"
        );
    }

    #[test]
    fn skipping_sweeps_that_would_remove_nothing_changes_no_answer() {
        // The table as the plain rule keeps it: a sweep at every arrival of a new source.
        let mut plain: BTreeMap<u32, (i64, u64)> = BTreeMap::new();
        let mut limit = LineLimit::new(5);
        let (mut now, mut seed) = (0_i64, 7_u64);
        for _ in 0..4_000 {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            now += i64::try_from(seed >> 60).unwrap_or(0) * 90;
            let source = u32::try_from((seed >> 33) % 12).unwrap_or(0);
            let expected = if let Some((since, held)) = plain.get_mut(&source) {
                if now - *since < WINDOW_MS {
                    *held += 1;
                    None
                } else {
                    *since = now;
                    Some(std::mem::take(held))
                }
            } else {
                if plain.len() >= 5 {
                    plain.retain(|_, (since, _)| now - *since < WINDOW_MS);
                }
                if plain.len() >= 5 {
                    None
                } else {
                    plain.insert(source, (now, 0));
                    Some(0)
                }
            };
            assert_eq!(
                limit.admit(&source, now),
                expected,
                "source {source} at {now}"
            );
            assert_eq!(limit.len(), plain.len());
        }
    }
}
