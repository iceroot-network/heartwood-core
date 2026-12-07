//! The generator's choices: a small seeded generator, so that two runs of the same seed make the
//! same transactions.

use heartwood_primitives::hash::sha256;

/// SplitMix64 over a seed made from a text and a label.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    /// The generator of `label` under the seed text `seed`.
    pub fn new(seed: &str, label: &str) -> Rng {
        let mut preimage = b"heartwood txgen rng\n".to_vec();
        preimage.extend_from_slice(seed.as_bytes());
        preimage.push(0);
        preimage.extend_from_slice(label.as_bytes());
        let digest = sha256(&preimage);
        let mut first = [0_u8; 8];
        first.copy_from_slice(&digest[..8]);
        Rng(u64::from_be_bytes(first))
    }

    /// The next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number below `bound` (which must be above 0; 0 gives 0). The tiny bias of the modulo
    /// is of no matter here.
    pub fn below(&mut self, bound: u64) -> u64 {
        match bound {
            0 => 0,
            bound => self.next_u64() % bound,
        }
    }

    /// A number in `low..=high`.
    pub fn between(&mut self, low: u64, high: u64) -> u64 {
        low + self.below(high.saturating_sub(low).saturating_add(1))
    }

    /// `length` lower-case letters.
    pub fn letters(&mut self, length: usize) -> String {
        (0..length)
            .map(|_| char::from(b'a' + u8::try_from(self.below(26)).unwrap_or(0)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_seed_and_label_give_the_same_numbers() {
        let mut a = Rng::new("seed", "label");
        let mut b = Rng::new("seed", "label");
        let first: Vec<u64> = (0..5).map(|_| a.next_u64()).collect();
        let again: Vec<u64> = (0..5).map(|_| b.next_u64()).collect();
        assert_eq!(first, again);
        assert_ne!(first[0], Rng::new("seed", "other").next_u64());
        assert_ne!(first[0], Rng::new("another", "label").next_u64());
    }

    #[test]
    fn numbers_stay_in_their_bounds_and_letters_are_lower_case() {
        let mut rng = Rng::new("seed", "bounds");
        for _ in 0..200 {
            assert!(rng.below(7) < 7);
            assert!((3..=5).contains(&rng.between(3, 5)));
        }
        assert_eq!(rng.below(0), 0);
        let word = rng.letters(12);
        assert_eq!(word.len(), 12);
        assert!(word.bytes().all(|b| b.is_ascii_lowercase()));
    }
}
