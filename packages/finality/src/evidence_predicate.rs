//! Whether two headers of one producer contradict (docs/finality.md section 8). The forger runs it
//! before signing against its last signed header; the evidence rules run it on a submitted pair.
//!
//! Two headers by the same producer are ordered by the key `(MHPF, MHP, height, block_id)`, the
//! integers compared as numbers and the block ids bytewise. With `a` the first and `b` the second,
//! they contradict when, checked in this order:
//!
//! 1. `a.MHP == b.MHP` and `b.height <= a.height` (double forging, two blocks at one height
//!    included);
//! 2. `b.MHPF < a.height` (the implied votes overlap);
//! 3. `b.MHP < a.MHP` (the prevoted height went down).
//!
//! Headers with equal block ids never contradict, even if their signatures differ, and headers by
//! different producers never do.

use std::cmp::Ordering;

use heartwood_crypto::blocks::evidence_object::compare_keys;

use crate::HeaderVotes;

/// The kind of a contradiction, named by the first condition that holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Contradiction {
    /// Condition 1: the same prevoted height and the second at or below the first's height.
    DoubleForge,
    /// Condition 2: the second claims a previous block below the first's height.
    OverlappingVotes,
    /// Condition 3: the second's prevoted height is below the first's.
    PrevotedDecreased,
}

impl Contradiction {
    /// The contradiction's name, as the interface shows it.
    pub const fn name(self) -> &'static str {
        match self {
            Contradiction::DoubleForge => "DoubleForge",
            Contradiction::OverlappingVotes => "OverlappingVotes",
            Contradiction::PrevotedDecreased => "PrevotedDecreased",
        }
    }
}

/// The order of section 8: `(MHPF, MHP, height, block_id)`, the block ids bytewise.
pub fn evidence_order(x: &HeaderVotes, y: &HeaderVotes) -> Ordering {
    let key = |v: &HeaderVotes| {
        (
            v.max_height_previously_forged,
            v.max_height_prevoted,
            v.height,
            *v.block_id.as_bytes(),
        )
    };
    compare_keys(&key(x), &key(y))
}

/// The pair in the order of section 8: the first, then the second.
pub fn ordered<'h>(x: &'h HeaderVotes, y: &'h HeaderVotes) -> (&'h HeaderVotes, &'h HeaderVotes) {
    if evidence_order(x, y) == Ordering::Greater {
        (y, x)
    } else {
        (x, y)
    }
}

/// `Some(kind)` when the two headers are evidence of misbehaviour, `None` otherwise. The answer
/// does not depend on the order of the arguments.
pub fn contradicting(x: &HeaderVotes, y: &HeaderVotes) -> Option<Contradiction> {
    if x.block_id == y.block_id || x.producer != y.producer {
        return None;
    }
    let (a, b) = ordered(x, y);
    if a.max_height_prevoted == b.max_height_prevoted && b.height <= a.height {
        return Some(Contradiction::DoubleForge);
    }
    if b.max_height_previously_forged < a.height {
        return Some(Contradiction::OverlappingVotes);
    }
    if b.max_height_prevoted < a.max_height_prevoted {
        return Some(Contradiction::PrevotedDecreased);
    }
    None
}

#[cfg(test)]
mod tests {
    use heartwood_crypto::blocks::BlockId;
    use heartwood_primitives::Address;

    use super::*;

    fn hv(height: u32, mhpf: u32, mhp: u32, id: u8) -> HeaderVotes {
        HeaderVotes {
            height,
            producer: Address::from_bytes([7; 32]),
            max_height_previously_forged: mhpf,
            max_height_prevoted: mhp,
            block_id: BlockId::from_bytes([id; 32]),
        }
    }

    /// The examples of section 8, with `a = (height 100, MHPF 40, MHP 20)`.
    #[test]
    fn the_examples_of_the_specification() {
        let a = hv(100, 40, 20, 1);
        let cases = [
            (hv(100, 40, 20, 2), Some(Contradiction::DoubleForge)),
            (hv(90, 80, 20, 2), Some(Contradiction::DoubleForge)),
            (hv(110, 100, 20, 2), None),
            (hv(110, 100, 25, 2), None),
            (hv(110, 60, 20, 2), Some(Contradiction::OverlappingVotes)),
            (hv(110, 100, 19, 2), Some(Contradiction::PrevotedDecreased)),
            (hv(100, 70, 30, 2), Some(Contradiction::OverlappingVotes)),
        ];
        for (b, want) in cases {
            assert_eq!(contradicting(&a, &b), want, "{b:?}");
            assert_eq!(contradicting(&b, &a), want, "{b:?} reversed");
        }
    }

    #[test]
    fn equal_block_ids_and_different_producers_never_contradict() {
        let a = hv(100, 40, 20, 1);
        // the same id with other fields: the id is all that is compared first
        assert_eq!(contradicting(&a, &hv(100, 41, 20, 1)), None);
        assert_eq!(contradicting(&a, &a), None);
        let mut other = hv(100, 40, 20, 2);
        other.producer = Address::from_bytes([8; 32]);
        assert_eq!(contradicting(&a, &other), None);
    }

    /// Condition 1 on its own: the same MHP, the second at or below the first's height; one
    /// height above is not condition 1.
    #[test]
    fn condition_one_double_forging() {
        // the same height: whatever the MHPF, the pair contradicts
        assert_eq!(
            contradicting(&hv(50, 10, 5, 1), &hv(50, 30, 5, 2)),
            Some(Contradiction::DoubleForge)
        );
        // the second (by the order) lower: MHPF 30 > 10 makes (55, 30) the second
        assert_eq!(
            contradicting(&hv(60, 10, 5, 1), &hv(55, 30, 5, 2)),
            Some(Contradiction::DoubleForge)
        );
        // the next block of an honest forger: MHPF the first's height, the same MHP
        assert_eq!(contradicting(&hv(50, 10, 5, 1), &hv(51, 50, 5, 2)), None);
    }

    /// Condition 2 on its own: different MHP, the second's MHPF below the first's height, and the
    /// boundary at equality.
    #[test]
    fn condition_two_overlapping_votes() {
        assert_eq!(
            contradicting(&hv(50, 10, 5, 1), &hv(70, 49, 6, 2)),
            Some(Contradiction::OverlappingVotes)
        );
        assert_eq!(contradicting(&hv(50, 10, 5, 1), &hv(70, 50, 6, 2)), None);
    }

    /// Condition 3 on its own: the second's MHPF at the first's height, its MHP lower.
    #[test]
    fn condition_three_prevoted_decreased() {
        assert_eq!(
            contradicting(&hv(50, 10, 8, 1), &hv(70, 50, 7, 2)),
            Some(Contradiction::PrevotedDecreased)
        );
        assert_eq!(contradicting(&hv(50, 10, 8, 1), &hv(70, 50, 8, 2)), None);
    }

    /// The conditions are checked in their order: a pair meeting 1 and 2 is DoubleForge, a pair
    /// meeting 2 and 3 is OverlappingVotes.
    #[test]
    fn the_first_condition_that_holds_names_the_kind() {
        // 1 and 2: the same MHP, the second below the first and its MHPF below the first's height
        assert_eq!(
            contradicting(&hv(80, 10, 5, 1), &hv(70, 20, 5, 2)),
            Some(Contradiction::DoubleForge)
        );
        // 2 and 3: MHPF of the second below the first's height and a lower MHP is impossible in the
        // order unless the MHPF is higher: (60, 30, 4) after (80, 10, 9)
        assert_eq!(
            contradicting(&hv(80, 10, 9, 1), &hv(60, 30, 4, 2)),
            Some(Contradiction::OverlappingVotes)
        );
    }

    /// Equal `(MHPF, MHP, height)`: the block ids decide the order, and either order gives the
    /// same verdict.
    #[test]
    fn the_block_id_breaks_a_tie_bytewise() {
        let low = hv(100, 40, 20, 0x01);
        let high = hv(100, 40, 20, 0xfe);
        assert_eq!(ordered(&high, &low).0.block_id, low.block_id);
        assert_eq!(ordered(&low, &high).0.block_id, low.block_id);
        assert_eq!(evidence_order(&low, &high), Ordering::Less);
        assert_eq!(contradicting(&high, &low), Some(Contradiction::DoubleForge));
        // bytewise, not by the first byte alone
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        a[31] = 2;
        b[0] = 1;
        let x = HeaderVotes {
            block_id: BlockId::from_bytes(a),
            ..low
        };
        let y = HeaderVotes {
            block_id: BlockId::from_bytes(b),
            ..low
        };
        assert_eq!(evidence_order(&x, &y), Ordering::Less);
    }
}
