//! A small deterministic generator for scenarios: SHA-256 of the seed text and a counter. Not for
//! keys (those come from [`crate::n1::ids`]); only to draw the shape of a scenario so that a seed
//! gives the same scenario on every machine.

use sha2::{Digest, Sha256};

/// A stream of numbers from a seed text.
#[derive(Debug, Clone)]
pub struct Rng {
    seed: Vec<u8>,
    counter: u64,
    buffer: Vec<u8>,
}

impl Rng {
    /// The stream of `seed`.
    pub fn new(seed: &str) -> Rng {
        Rng {
            seed: seed.as_bytes().to_vec(),
            counter: 0,
            buffer: Vec::new(),
        }
    }

    fn byte(&mut self) -> u8 {
        if self.buffer.is_empty() {
            let mut hasher = Sha256::new();
            hasher.update(b"heartwood n1 scenario/");
            hasher.update(&self.seed);
            hasher.update(self.counter.to_le_bytes());
            self.counter += 1;
            let mut block = hasher.finalize().to_vec();
            block.reverse();
            self.buffer = block;
        }
        self.buffer.pop().unwrap_or(0)
    }

    /// The next 64 bits.
    pub fn next_u64(&mut self) -> u64 {
        (0..8).fold(0u64, |acc, _| (acc << 8) | u64::from(self.byte()))
    }

    /// A number in `0..bound` (`bound` above 0), without modulo bias that matters here.
    pub fn below(&mut self, bound: u64) -> u64 {
        assert!(bound > 0, "an empty range");
        // rejection sampling on the top of the range
        let zone = u64::MAX - u64::MAX % bound;
        loop {
            let draw = self.next_u64();
            if draw < zone {
                return draw % bound;
            }
        }
    }

    /// A number in `low..=high`.
    pub fn between(&mut self, low: u64, high: u64) -> u64 {
        low + self.below(high - low + 1)
    }

    /// `count` distinct numbers of `0..bound`, in increasing order.
    pub fn distinct(&mut self, bound: u64, count: usize) -> Vec<u64> {
        assert!(count as u64 <= bound, "more numbers than the range holds");
        let mut chosen = std::collections::BTreeSet::new();
        while chosen.len() < count {
            chosen.insert(self.below(bound));
        }
        chosen.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seed_gives_one_stream_and_another_seed_another() {
        let mut a = Rng::new("one");
        let mut b = Rng::new("one");
        let mut c = Rng::new("two");
        let first: Vec<u64> = (0..5).map(|_| a.next_u64()).collect();
        assert_eq!(first, (0..5).map(|_| b.next_u64()).collect::<Vec<_>>());
        assert_ne!(first, (0..5).map(|_| c.next_u64()).collect::<Vec<_>>());
    }

    #[test]
    fn ranges_stay_inside_their_bounds_and_distinct_draws_are_distinct() {
        let mut rng = Rng::new("bounds");
        for _ in 0..200 {
            assert!((3..=9).contains(&rng.between(3, 9)));
        }
        let picked = rng.distinct(53, 20);
        assert_eq!(picked.len(), 20);
        assert!(picked.windows(2).all(|w| w[0] < w[1]));
        assert!(picked.iter().all(|&n| n < 53));
    }
}
