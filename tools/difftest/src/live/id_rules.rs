//! The chain arithmetic the live checks of an ID devnet read: rounds, slots, the forging order and the
//! reward tiers (`docs/spec/blocks.md`, `economics.md`). Pure functions; the node computes the same
//! values, and a live run judges what it observes against these.

use sha2::{Digest, Sha256};

/// The block time of the devnet in seconds (`blocks.md`: `blockTime` is 8).
pub const BLOCK_TIME: u64 = 8;

/// The seats of a round on the devnets of the live runs.
pub const SEATS: u32 = 53;

/// The seats of each reward tier, in rank order (`economics.md`: 10 + 11 + 11 + 11 + 10).
pub const TIER_SEATS: [u32; 5] = [10, 11, 11, 11, 10];

/// The round of `height`: `⌊(h − 1) / seats⌋ + 1`.
pub fn round_of(height: u32, seats: u32) -> u32 {
    height.saturating_sub(1) / seats.max(1) + 1
}

/// The first height of `round`.
pub fn first_height(round: u32, seats: u32) -> u32 {
    round
        .saturating_sub(1)
        .saturating_mul(seats)
        .saturating_add(1)
}

/// The last height of `round`: the block of height `round × seats`.
pub fn last_height(round: u32, seats: u32) -> u32 {
    round.saturating_mul(seats)
}

/// The height at which a run of `rounds` rounds ends: 106 for 2 rounds, 159 for 3.
pub fn end_height(rounds: u32, seats: u32) -> u32 {
    last_height(rounds, seats)
}

/// The slot of a block timestamp (seconds since the network epoch).
pub fn slot_of(timestamp_seconds: u64) -> u64 {
    timestamp_seconds / BLOCK_TIME
}

/// The index into a round's forging order of the validator scheduled for `slot`.
pub fn scheduled_index(slot: u64, seats: u32) -> usize {
    usize::try_from(slot % u64::from(seats.max(1))).unwrap_or(0)
}

/// The slots strictly between a parent's slot and its child's: the child's missed slots.
pub fn missed_slots(parent_slot: u64, slot: u64) -> std::ops::Range<u64> {
    parent_slot.saturating_add(1)..slot.max(parent_slot.saturating_add(1))
}

/// The tier (0 to 4) of the validator of rank `rank` (0 is rank 1), or `None` above 53 seats.
pub fn tier_of(rank: usize) -> Option<usize> {
    let mut left = rank;
    for (tier, seats) in TIER_SEATS.iter().enumerate() {
        let seats = usize::try_from(*seats).unwrap_or(0);
        if left < seats {
            return Some(tier);
        }
        left -= seats;
    }
    None
}

/// The forging order of `round` over `n` seated validators, as indices into the rank order: the
/// Durstenfeld shuffle of `blocks.md`, drawn from the SHA-256 stream of the round number.
pub fn forging_order(round: u32, n: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..n).collect();
    let mut stream = Words::new(round);
    for i in (1..n).rev() {
        let at = stream.draw(i as u64 + 1);
        order.swap(i, usize::try_from(at).unwrap_or(0));
    }
    order
}

/// The 32-bit little-endian words of the round's hash stream.
struct Words {
    block: [u8; 32],
    next: usize,
}

impl Words {
    fn new(round: u32) -> Words {
        let block: [u8; 32] = Sha256::digest(round.to_string().as_bytes()).into();
        Words { block, next: 0 }
    }

    fn word(&mut self) -> u32 {
        if self.next == 32 {
            self.block = Sha256::digest(self.block).into();
            self.next = 0;
        }
        let mut bytes = [0u8; 4];
        let end = self.next.saturating_add(4);
        if let Some(slice) = self.block.get(self.next..end) {
            bytes.copy_from_slice(slice);
        }
        self.next = end;
        u32::from_le_bytes(bytes)
    }

    /// `draw(b)` of `blocks.md`: a word below `b`, the biased tail of the range skipped.
    fn draw(&mut self, b: u64) -> u64 {
        let limit = (1u64 << 32) - ((1u64 << 32) % b);
        loop {
            let r = u64::from(self.word());
            if r < limit {
                return r % b;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounds_are_counted_in_heights_as_the_specification_says() {
        assert_eq!(round_of(1, 53), 1);
        assert_eq!(round_of(53, 53), 1);
        assert_eq!(round_of(54, 53), 2);
        assert_eq!(round_of(106, 53), 2);
        assert_eq!(round_of(107, 53), 3);
        assert_eq!(first_height(2, 53), 54);
        assert_eq!(last_height(2, 53), 106);
        assert_eq!(end_height(2, 53), 106);
        assert_eq!(end_height(3, 53), 159);
    }

    #[test]
    fn the_forging_order_is_the_one_of_the_specification_examples() {
        let round_1: Vec<usize> = vec![
            8, 15, 41, 21, 36, 47, 40, 50, 38, 10, 35, 16, 20, 31, 4, 48, 1, 18, 34, 0, 25, 46, 42,
            9, 3, 22, 17, 13, 39, 28, 45, 33, 30, 6, 44, 7, 26, 51, 24, 43, 19, 37, 12, 29, 32, 49,
            14, 2, 23, 5, 11, 52, 27,
        ];
        assert_eq!(forging_order(1, 53), round_1);
        assert_eq!(forging_order(7, 3), vec![1, 0, 2]);
    }

    #[test]
    fn the_forging_order_is_a_permutation() {
        for round in 1..=6 {
            let mut order = forging_order(round, 53);
            order.sort_unstable();
            assert_eq!(order, (0..53).collect::<Vec<_>>());
        }
    }

    #[test]
    fn slots_and_missed_slots_follow_the_timestamps() {
        assert_eq!(slot_of(0), 0);
        assert_eq!(slot_of(7), 0);
        assert_eq!(slot_of(8), 1);
        // A block of height 2 in slot 3 misses slots 1 and 2; in slot 1 it misses none.
        assert_eq!(missed_slots(0, 3).collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(missed_slots(0, 1).count(), 0);
        assert_eq!(scheduled_index(60, 53), 7);
    }

    #[test]
    fn the_tiers_are_ten_eleven_eleven_eleven_ten() {
        assert_eq!(tier_of(0), Some(0));
        assert_eq!(tier_of(9), Some(0));
        assert_eq!(tier_of(10), Some(1));
        assert_eq!(tier_of(20), Some(1));
        assert_eq!(tier_of(21), Some(2));
        assert_eq!(tier_of(43), Some(4));
        assert_eq!(tier_of(52), Some(4));
        assert_eq!(tier_of(53), None);
    }
}
