//! The round of a height.
//!
//! With `n = activeValidators` (from the milestone at height 1): round `r` holds the heights
//! `(r − 1) × n + 1` to `r × n`, and a new round starts at every height `h` with `h = 1` or
//! `(h − 1) mod n = 0`.
//!
//! Height 0 is not a block height. It gives round 0, round height 0 and next round 1, and it
//! starts no round; the reference has no defined answer there.

use heartwood_crypto::Milestones;

/// What the round and slot arithmetic reads of the milestones: the round length and the block
/// time of the entry at height 1. The loader's [`Milestones`] gives them; a test may give them
/// directly.
pub trait RoundShape {
    /// `activeValidators`, the blocks of a round.
    fn active_validators(&self) -> u64;
    /// `blockTime`, the seconds of a slot.
    fn block_time(&self) -> u64;
}

impl RoundShape for Milestones {
    /// The seats of the first entry ([`Milestones::seats`], the only source of the round length),
    /// 1 when the file does not set it: a node checks that the keys are there before it starts
    /// (`Milestones::require_complete`).
    fn active_validators(&self) -> u64 {
        u64::from(self.seats())
    }

    /// 1 when the file does not set it (see [`RoundShape::active_validators`]).
    fn block_time(&self) -> u64 {
        self.at(1).block_time.map_or(1, u64::from)
    }
}

/// The round of a height, as the reference's `calculateRound` gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoundInfo {
    /// The round number, from 1.
    pub round: u64,
    /// The first height of the round.
    pub round_height: u64,
    /// The round of the next height: `round + 1` when the height is the last of its round, else
    /// `round`.
    pub next_round: u64,
    /// The number of validators of a round, `activeValidators`.
    pub max_validators: u64,
}

/// The round length: `activeValidators` at height 1, which the loader keeps at 1 or more.
fn round_length(milestones: &impl RoundShape) -> u64 {
    milestones.active_validators().max(1)
}

/// The round of `height` (1 or more).
pub fn calculate_round(height: u32, milestones: &impl RoundShape) -> RoundInfo {
    let n = round_length(milestones);
    let height = u64::from(height);
    let Some(index) = height.checked_sub(1).and_then(|h| h.checked_div(n)) else {
        return RoundInfo {
            round: 0,
            round_height: 0,
            next_round: 1,
            max_validators: n,
        };
    };
    // index ≤ height − 1 < 2^32 and index × n ≤ height − 1, so nothing here can overflow.
    let round = index.saturating_add(1);
    let ends_round = height.checked_rem(n) == Some(0);
    RoundInfo {
        round,
        round_height: index.saturating_mul(n).saturating_add(1),
        next_round: round.saturating_add(u64::from(ends_round)),
        max_validators: n,
    }
}

/// The index into a round's forging order of the validator scheduled for `slot`: `slot mod seats`
/// (`docs/spec/blocks.md`, The forging order). It is the one function the state's producer check,
/// the forger's slot loop and the peer verifier's fork judge all read, so that the three cannot
/// disagree about whose slot it is. `None` when the round has no seats.
pub fn scheduled_index(slot: u64, seats: usize) -> Option<usize> {
    let seats = u64::try_from(seats).ok()?;
    usize::try_from(slot.checked_rem(seats)?).ok()
}

/// Whether a new round starts at `height`.
pub fn is_new_round(height: u32, milestones: &impl RoundShape) -> bool {
    u64::from(height)
        .checked_sub(1)
        .and_then(|h| h.checked_rem(round_length(milestones)))
        == Some(0)
}

/// Where rounds by slot begin: the slot of the origin and the number of the round it opens
/// (`FIN-PLAN` sections 3.2 and 5.3: the origin of the transition).
///
/// On a fresh genesis the origin is slot 0 and the genesis block opens round 1, as the tree counts
/// rounds from 1 (`state::round_state`, [`calculate_round`]); [`SlotOrigin::FRESH_GENESIS`].
/// The plan, as amended, numbers the first slot round 1, as this tree does; the numbering, which
/// every stored round and vector already uses, is a value of `round` here, not a second rule.
/// Rounds start at 1 (`docs/finality.md` section 3.1): round 0 is not a round of this tree, and
/// the constructors of the groups that build an origin never give it. A chain activated in place
/// would take the slot of its activation block and the round after its last round by height;
/// that transition is not written (the in-place steps are decided again at the next milestone's
/// step 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotOrigin {
    /// The slot of the first block of the first round by slot.
    pub slot: u32,
    /// The number of the round that begins at [`SlotOrigin::slot`].
    pub round: u32,
}

impl SlotOrigin {
    /// The origin of a fresh genesis: slot 0, round 1.
    pub const FRESH_GENESIS: SlotOrigin = SlotOrigin { slot: 0, round: 1 };
}

/// How a block's round is found (`FIN-PLAN` section 5.3, `heartwood-kernel`): by height, as in the
/// interim rule of `docs/spec/blocks.md`, or by slot from the milestone `finality.roundsBySlot`.
///
/// Step 0 of the finality release writes the type and the definition of the slot scheme, that
/// with `N = activeValidators` (the milestone at height 1, 1 to 53; `docs/finality.md` section 3.2
/// and `finality-ref`'s `SlotRounds(n)`) round `r` covers the slots
/// `[S0 + N (r - origin_round), S0 + N (r - origin_round + 1))`. The round length `N` is not part
/// of the scheme: the three slot functions take it as an argument, so that a network of 6 seats
/// has rounds of 6 slots. There is no separate milestone key `finality.roundSlots`; the round
/// length is `activeValidators`, fixed at height 1.
///
/// The value of `round_slots` is the `activeValidators` of the FIRST milestone
/// entry, the value the configuration's merge already reads for the round starts, and never the
/// value in force at a later height. Under rounds by height a later entry may set
/// `activeValidators`; a caller that passed that value to a scheme by slot would change the round
/// length in the middle of the chain, for which the origin arithmetic of the slot functions is
/// not defined, and the loader refuses it in a file whose rounds are by slot.
/// [`Milestones::seats`] is the one accessor for it, and [`RoundScheme::in_force`] is the one
/// place that reads the milestone key `finality.roundsBySlot`.
///
/// No other crate calls the scheme yet: [`calculate_round`] and [`is_new_round`] are the by-height
/// scheme and are unchanged. The slots and rounds are `u32`, the bound of the reference
/// (`finality-ref`, `rounds.py`). Every function here is total: a slot before the origin, a round
/// length of 0 and a number that does not fit a `u32` give `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundScheme {
    /// `activeValidators` blocks by height.
    ByHeight,
    /// `N` consecutive slots (`activeValidators`) from the origin slot, the first round numbered
    /// `origin_round`.
    BySlot {
        /// The slot of the first block of the first round by slot.
        origin_slot: u32,
        /// The number of the round that begins at `origin_slot`.
        origin_round: u32,
    },
}

impl RoundScheme {
    /// The scheme by slot from `origin`.
    pub const fn by_slot(origin: SlotOrigin) -> RoundScheme {
        RoundScheme::BySlot {
            origin_slot: origin.slot,
            origin_round: origin.round,
        }
    }

    /// The scheme of a fresh genesis: by slot from [`SlotOrigin::FRESH_GENESIS`].
    pub const fn fresh_genesis() -> RoundScheme {
        RoundScheme::by_slot(SlotOrigin::FRESH_GENESIS)
    }

    /// The scheme in force at `height`: by height until the milestone `finality.roundsBySlot`
    /// takes effect, by slot from there on. This is the only place that reads the key.
    ///
    /// The switch is one way (PROVISIONAL): from the effective height of the first entry whose own
    /// values set the key to `true`, the scheme is by slot at every later height, even when a later
    /// entry sets the key to `false`. Height 0 reads as height 1, as [`Milestones::at`] does.
    ///
    /// When that entry is the one at height 1 (a fresh genesis) the origin is
    /// [`SlotOrigin::FRESH_GENESIS`] by definition and `origin` is ignored; otherwise (a chain that
    /// switches in place, which is not built yet) `origin` is the caller's to give.
    pub fn in_force(milestones: &Milestones, height: u32, origin: SlotOrigin) -> RoundScheme {
        let height = u64::from(height.max(1));
        let entries = milestones.entries().iter().zip(milestones.all());
        for (entry, params) in entries {
            if entry.values.rounds_by_slot != Some(true) {
                continue;
            }
            return match params.effective_height() {
                1 => RoundScheme::fresh_genesis(),
                effective if height >= effective => RoundScheme::by_slot(origin),
                _ => RoundScheme::ByHeight,
            };
        }
        RoundScheme::ByHeight
    }

    /// The origin of a scheme by slot; `None` by height.
    pub const fn origin(&self) -> Option<SlotOrigin> {
        match *self {
            RoundScheme::ByHeight => None,
            RoundScheme::BySlot {
                origin_slot,
                origin_round,
            } => Some(SlotOrigin {
                slot: origin_slot,
                round: origin_round,
            }),
        }
    }

    /// The round of `slot` under a scheme by slot with rounds of `round_slots` slots:
    /// `origin_round + (slot - origin_slot) / round_slots`. `None` by height, before the origin,
    /// when `round_slots` is 0, or when the round does not fit a `u32`. `round_slots` is the
    /// `activeValidators` of the first milestone entry (see [`RoundScheme`]), never the value in
    /// force at a later height.
    pub fn round_of_slot(&self, slot: u32, round_slots: u32) -> Option<u32> {
        let origin = self.origin()?;
        let rounds = slot.checked_sub(origin.slot)?.checked_div(round_slots)?;
        origin.round.checked_add(rounds)
    }

    /// The position of `slot` in its round, which is the index into the round's forging order of
    /// the validator of the slot: `(slot - origin_slot) mod round_slots`. `None` by height, before
    /// the origin or when `round_slots` is 0. `round_slots` is the `activeValidators` of the first
    /// milestone entry (see [`RoundScheme`]).
    pub fn producer_index(&self, slot: u32, round_slots: u32) -> Option<u32> {
        let origin = self.origin()?;
        slot.checked_sub(origin.slot)?.checked_rem(round_slots)
    }

    /// The first slot of `round` under a scheme by slot with rounds of `round_slots` slots. `None`
    /// by height, before the first round, when `round_slots` is 0, or when the slot does not fit a
    /// `u32`. `round_slots` is the `activeValidators` of the first milestone entry (see
    /// [`RoundScheme`]).
    pub fn first_slot_of_round(&self, round: u32, round_slots: u32) -> Option<u32> {
        let origin = self.origin()?;
        let rounds = round.checked_sub(origin.round)?;
        if round_slots == 0 {
            return None;
        }
        origin.slot.checked_add(rounds.checked_mul(round_slots)?)
    }

    /// Whether the block at `slot` opens a round: its round is greater than its parent's. The
    /// first block whose slot lies at or past the next round's first slot opens that round,
    /// however many slots stayed empty, and opens exactly one round: the empty rounds before it
    /// get no block and no opening. `parent_slot` is `None` for the genesis block, which opens
    /// the first round. `None` by height, or when the slot or the parent's slot has no round.
    pub fn opens_round(
        &self,
        round_slots: u32,
        parent_slot: Option<u32>,
        slot: u32,
    ) -> Option<bool> {
        let round = self.round_of_slot(slot, round_slots)?;
        match parent_slot {
            None => Some(true),
            Some(parent) => Some(round > self.round_of_slot(parent, round_slots)?),
        }
    }

    /// The height at which an activation at `activation` takes effect under this scheme: the
    /// height of the first block at or after `activation` that opens a round (`docs/finality.md`
    /// section 3.3), so that an activation falls on a round start whatever slots stayed empty.
    /// `blocks` are the chain's `(height, slot)` pairs in order and `parent_slot` is the slot of
    /// the block before the first one (`None` at genesis). `Ok(None)` when no listed block is such
    /// a block yet. The answer is found at the first such block: a block listed after it whose
    /// slot has no round (an invalid chain) is not looked at.
    pub fn activation_effective_height(
        &self,
        round_slots: u32,
        activation: u32,
        parent_slot: Option<u32>,
        blocks: impl IntoIterator<Item = (u32, u32)>,
    ) -> Result<Option<u32>, RoundError> {
        if matches!(self, RoundScheme::ByHeight) {
            return Err(RoundError::ByHeight);
        }
        let mut parent = parent_slot;
        for (height, slot) in blocks {
            let opens = self
                .opens_round(round_slots, parent, slot)
                .ok_or(RoundError::NoRound)?;
            if opens && height >= activation {
                return Ok(Some(height));
            }
            parent = Some(slot);
        }
        Ok(None)
    }
}

/// Why a question about rounds by slot has no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundError {
    /// The scheme counts rounds by height and has no slot arithmetic.
    ByHeight,
    /// A slot is before the origin, the round length is 0 or a number does not fit a `u32`.
    NoRound,
}

#[cfg(test)]
mod scheduled_index_tests {
    use super::scheduled_index;

    #[test]
    fn the_index_is_the_slot_modulo_the_seats() {
        assert_eq!(scheduled_index(0, 53), Some(0));
        assert_eq!(scheduled_index(52, 53), Some(52));
        assert_eq!(scheduled_index(53, 53), Some(0));
        assert_eq!(scheduled_index(54, 53), Some(1));
        assert_eq!(scheduled_index(u64::MAX, 53), Some(14));
        assert_eq!(scheduled_index(7, 1), Some(0));
    }

    #[test]
    fn a_round_without_seats_schedules_nobody() {
        assert_eq!(scheduled_index(0, 0), None);
        assert_eq!(scheduled_index(u64::MAX, 0), None);
    }
}

#[cfg(test)]
mod round_scheme_tests {
    use super::{RoundScheme, SlotOrigin};

    /// A fresh genesis with the 53 seats of the public networks: the genesis block's slot 0
    /// opens round 1, which holds the slots 0 to 52 (the genesis block and 52 forged blocks).
    #[test]
    fn round_one_of_a_fresh_genesis_holds_slots_0_to_52() {
        let scheme = RoundScheme::fresh_genesis();
        assert_eq!(scheme.origin(), Some(SlotOrigin { slot: 0, round: 1 }));
        assert_eq!(scheme.round_of_slot(0, 53), Some(1));
        assert_eq!(scheme.round_of_slot(52, 53), Some(1));
        assert_eq!(scheme.round_of_slot(53, 53), Some(2));
        assert_eq!(scheme.first_slot_of_round(1, 53), Some(0));
        assert_eq!(scheme.first_slot_of_round(2, 53), Some(53));
        assert_eq!(scheme.producer_index(0, 53), Some(0));
        assert_eq!(scheme.producer_index(52, 53), Some(52));
        assert_eq!(scheme.producer_index(53, 53), Some(0));
    }

    /// A network of 6 seats has rounds of 6 slots: the round length is `activeValidators`, not a
    /// constant.
    #[test]
    fn a_network_of_six_seats_has_rounds_of_six_slots() {
        let scheme = RoundScheme::fresh_genesis();
        assert_eq!(scheme.round_of_slot(5, 6), Some(1));
        assert_eq!(scheme.round_of_slot(6, 6), Some(2));
        assert_eq!(scheme.first_slot_of_round(3, 6), Some(12));
        assert_eq!(scheme.producer_index(13, 6), Some(1));
    }

    /// A round of no slots is not a round.
    #[test]
    fn a_round_length_of_zero_gives_no_answer() {
        let scheme = RoundScheme::fresh_genesis();
        assert_eq!(scheme.round_of_slot(7, 0), None);
        assert_eq!(scheme.producer_index(7, 0), None);
        assert_eq!(scheme.first_slot_of_round(2, 0), None);
    }

    /// The by-height scheme has no origin and answers no slot question.
    #[test]
    fn a_scheme_by_height_has_no_slot_arithmetic() {
        let scheme = RoundScheme::ByHeight;
        assert_eq!(scheme.origin(), None);
        assert_eq!(scheme.round_of_slot(7, 53), None);
        assert_eq!(scheme.producer_index(7, 53), None);
        assert_eq!(scheme.first_slot_of_round(1, 53), None);
    }

    /// Rows of the reference's round vectors (`finality-ref`, class V-F1, operation
    /// `round_of_slot`): (seats, first round, origin slot, slot, round, producer index). The 53
    /// seat rows are those of the public networks; the 6 seat row is a network of the lockstep
    /// recipes.
    #[test]
    fn the_slot_scheme_equals_rows_of_the_reference() {
        for (n, first_round, origin, slot, round, index) in [
            (53, 735, 804_779, 806_496, 767, 21),
            (53, 3559, 693_907, 694_523, 3570, 33),
            (53, 4513, 330_378, 331_132, 4527, 12),
            (53, 207, 754_264, 754_314, 207, 50),
            (53, 1660, 627_182, 627_605, 1667, 52),
            (53, 3141, 193_803, 194_404, 3152, 18),
            (6, 4538, 601_567, 601_616, 4546, 1),
            (6, 1107, 219_577, 220_596, 1276, 5),
            (6, 3728, 444_235, 444_478, 3768, 3),
        ] {
            let scheme = RoundScheme::by_slot(SlotOrigin {
                slot: origin,
                round: first_round,
            });
            assert_eq!(scheme.round_of_slot(slot, n), Some(round));
            assert_eq!(scheme.producer_index(slot, n), Some(index));
            let start = scheme.first_slot_of_round(round, n).expect("a slot");
            assert_eq!(start + index, slot);
            assert_eq!(scheme.round_of_slot(start, n), Some(round));
        }
    }

    /// A slot below the origin and a round below the first round are not in the scheme.
    ///
    /// The specification (`docs/finality.md` section 3.2) defines the round of a slot only from
    /// the origin on and names no first slot for a round below the first round, so `None` is the
    /// verdict here. The reference model's `round_first_slot` answers a slot before the origin for
    /// such a round (47 for origin slot 100, first round 9, round 8); until it refuses a round
    /// below its first round, this verdict of the Rust function is not agreed against it
    /// (`forTheMainSession` of the second review of step 0).
    #[test]
    fn a_slot_before_the_origin_has_no_round() {
        let scheme = RoundScheme::by_slot(SlotOrigin {
            slot: 100,
            round: 9,
        });
        assert_eq!(scheme.round_of_slot(99, 53), None);
        assert_eq!(scheme.producer_index(99, 53), None);
        assert_eq!(scheme.first_slot_of_round(8, 53), None);
        assert_eq!(scheme.round_of_slot(100, 53), Some(9));
    }

    /// The edges of the `u32` bounds: a round or a slot that does not fit gives no answer, the
    /// last one that fits gives its answer.
    #[test]
    fn the_u32_edges_give_the_last_answer_that_fits_and_then_none() {
        // The origin round is the largest: the first 53 slots are that round, the next slot would
        // open a round that does not exist.
        let last_round = RoundScheme::by_slot(SlotOrigin {
            slot: 0,
            round: u32::MAX,
        });
        assert_eq!(last_round.round_of_slot(52, 53), Some(u32::MAX));
        assert_eq!(last_round.round_of_slot(53, 53), None);
        assert_eq!(last_round.first_slot_of_round(u32::MAX, 53), Some(0));
        assert_eq!(last_round.first_slot_of_round(u32::MAX - 1, 53), None);

        // A fresh genesis of one seat: the round is one more than the slot.
        let fresh = RoundScheme::fresh_genesis();
        assert_eq!(fresh.round_of_slot(u32::MAX - 1, 1), Some(u32::MAX));
        assert_eq!(fresh.round_of_slot(u32::MAX, 1), None);
        assert_eq!(fresh.first_slot_of_round(u32::MAX, 1), Some(u32::MAX - 1));
        assert_eq!(fresh.first_slot_of_round(u32::MAX, 53), None);
        assert_eq!(fresh.first_slot_of_round(0, 53), None);
        assert_eq!(fresh.producer_index(u32::MAX, 53), Some(u32::MAX % 53));
    }

    /// One seat is the smallest `activeValidators`: every slot is its own round and the one seat
    /// forges it.
    #[test]
    fn a_network_of_one_seat_has_a_round_for_each_slot() {
        let scheme = RoundScheme::fresh_genesis();
        for slot in [0u32, 1, 2, 1000] {
            assert_eq!(scheme.round_of_slot(slot, 1), Some(1 + slot));
            assert_eq!(scheme.producer_index(slot, 1), Some(0));
            assert_eq!(scheme.first_slot_of_round(1 + slot, 1), Some(slot));
        }
    }

    /// The origin slot itself opens the first round at index 0, for every round length.
    #[test]
    fn the_origin_slot_opens_the_first_round() {
        let scheme = RoundScheme::by_slot(SlotOrigin {
            slot: 804_779,
            round: 735,
        });
        for n in [1u32, 2, 6, 53] {
            assert_eq!(scheme.round_of_slot(804_779, n), Some(735));
            assert_eq!(scheme.producer_index(804_779, n), Some(0));
            assert_eq!(scheme.first_slot_of_round(735, n), Some(804_779));
        }
    }
}
