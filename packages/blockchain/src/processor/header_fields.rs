//! The header rules of the finality fields (`docs/finality.md` section 5, "Validity rules"):
//! `max_height_previously_forged` (MHPF, offset 209), `max_height_prevoted` (MHP, offset 213) and
//! `validator_set_hash` (offset 217) of header version 1.
//!
//! 0. Before the milestone key `finality.fieldsFrom` lifts them, the three values are zero
//!    (`reserved_field_nonzero`). This rule is judged while the header is decoded (row 0 of
//!    `blocks.md`, Validity), as before the key existed: a chain whose milestones never set the key
//!    is judged exactly as it was.
//! 1. From the lift, `MHPF < height`.
//! 4. From the lift, the set hash equals the hash of the seated set of the block's round with the
//!    consensus key each seat holds for that round and the round's set sequence
//!    ([`expected_set_hash`]): 0 on a chain that lifts the fields without enforcing finality, the
//!    count of gated changes on one that enforces it (`finality.rulesFrom`).
//!
//! Rules 1 and 4 are judged after the producer (row 5, the generator check) and before the body
//! (row 6). Rules 2 and 3 (the expected MHP and the floor at the validator's latest block) are the
//! tally's, computed and counted from the lift and enforced only when finality is.
//!
//! The refusal codes of rules 1 and 4 are [`PREVIOUS_FORGED_HEIGHT_NOT_BELOW_HEIGHT`] and
//! [`SET_HASH_MISMATCH`], the names the finality reference uses for the same conditions; rule 1 is
//! judged before rule 4, in the order of the rules.

use heartwood_crypto::Params;
use heartwood_crypto::blocks::validator_set::Seat;
use heartwood_crypto::blocks::{BlockHeader, validator_set_hash};
use heartwood_state::finality::recovery::Crossing;
use heartwood_state::slot_rounds::{RoundRules, slot_of};
use heartwood_state::{OpeningPlans, State, StateError};

use super::ProcessError;

/// The refusal of rule 1: the header's MHPF is not below its height.
pub const PREVIOUS_FORGED_HEIGHT_NOT_BELOW_HEIGHT: &str = "previous_forged_height_not_below_height";
/// The refusal of rule 4: the header's set hash is not the hash of its round's seated set.
pub const SET_HASH_MISMATCH: &str = "set_hash_mismatch";

/// Rule 1: from the lift, `MHPF < height`.
pub fn check_previous_forged(header: &BlockHeader) -> Result<(), &'static str> {
    if header.max_height_previously_forged < header.height {
        Ok(())
    } else {
        Err(PREVIOUS_FORGED_HEIGHT_NOT_BELOW_HEIGHT)
    }
}

/// Rule 4: from the lift, the set hash is `expected`.
pub fn check_set_hash(header: &BlockHeader, expected: &[u8; 32]) -> Result<(), &'static str> {
    if header.validator_set_hash == *expected {
        Ok(())
    } else {
        Err(SET_HASH_MISMATCH)
    }
}

/// Rules 0, 1 and 4 on plain values: before the lift (`lifted` false) the three values are zero;
/// from it, rule 1 and then rule 4 against `expected`. The first failing rule names the refusal.
/// The processor judges rule 0 in the decoder and rules 1 and 4 after the producer.
pub fn check_fields(
    lifted: bool,
    header: &BlockHeader,
    expected: &[u8; 32],
) -> Result<(), &'static str> {
    if !lifted {
        return header.check_reserved(false).map_err(|error| error.code());
    }
    check_previous_forged(header)?;
    check_set_hash(header, expected)
}

/// Rules 1 and 4 for a block whose fields are lifted. `expected` gives the set hash of the block's
/// round and is asked only when rule 1 passes; an error of it is the node's, never the block's.
pub(crate) fn judge_lifted(
    header: &BlockHeader,
    expected: impl FnOnce() -> Result<[u8; 32], StateError>,
) -> Result<(), ProcessError> {
    check_previous_forged(header).map_err(ProcessError::Block)?;
    check_set_hash(header, &expected()?).map_err(ProcessError::Block)
}

/// The seats of the round of `header`, the block after the tip of `state`, with the consensus key
/// id each holds for that round, and the set sequence the round's set hash carries. By slot, a
/// block whose slot lies in a later round than its parent's opens that round: its seats are those
/// the round start would seat, with the keys it would enact ([`State::round_after_tip_at`], read
/// without changing the state; on a chain that enforces finality the seats after the gated change
/// that is due). Otherwise, and always by height (where the state's round is the block's round
/// once the block before ended the previous one), they are the state's round and its key table.
/// The block extends a chain whose ids at the anchors of the recovery records due at its round
/// start are `crossing`: at a round start that applies a record, the record's set with its set id.
/// Call it after the header passed rows 1 to 5.
pub fn round_set_at(
    state: &State,
    rules: (&RoundRules, &Crossing),
    params: &Params,
    header: &BlockHeader,
) -> Result<(Vec<Seat>, u32), StateError> {
    round_set_planned(state, rules, params, header, &OpeningPlans::new())
}

/// [`round_set_at`] reading the round start from `plans`, which the judgement of the header's
/// rows reads too.
pub fn round_set_planned(
    state: &State,
    (rules, crossing): (&RoundRules, &Crossing),
    params: &Params,
    header: &BlockHeader,
    plans: &OpeningPlans,
) -> Result<(Vec<Seat>, u32), StateError> {
    if rules.is_by_slot() {
        let block_time = params
            .block_time
            .ok_or(StateError::Invariant("blockTime is unset"))?;
        let tip = state.tip();
        let parent_round = rules.round_of_block(tip.height, slot_of(tip.timestamp, block_time)?)?;
        let round = rules.round_of_block(header.height, slot_of(header.timestamp, block_time)?)?;
        if round > parent_round {
            let (opened, sequence) =
                state.round_after_tip_planned(rules, crossing, round, params, plans)?;
            let seats = (opened.keys.iter())
                .map(|(validator, key)| (*validator, key.key_id()))
                .collect();
            return Ok((seats, sequence));
        }
    }
    let seats = (state.round_keys()?.seats().iter())
        .map(|seat| (seat.validator, seat.consensus_key))
        .collect();
    Ok((seats, state.set_sequence()))
}

/// The set hash that `header`, the block after the tip of `state`, must carry once the fields are
/// lifted: the validator-set hash of its round's seats and set sequence ([`round_set_at`]) on the chain
/// `chain_id` with the genesis hash `genesis_hash`.
pub fn expected_set_hash(
    state: &State,
    rules: &RoundRules,
    params: &Params,
    chain: (u64, &[u8; 32]),
    header: &BlockHeader,
) -> Result<[u8; 32], StateError> {
    expected_set_hash_at(state, (rules, &Crossing::none()), params, chain, header)
}

/// [`expected_set_hash`] of a block that extends a chain whose ids at the anchors of the recovery
/// records due at its round start are `crossing`.
pub fn expected_set_hash_at(
    state: &State,
    rules: (&RoundRules, &Crossing),
    params: &Params,
    (chain_id, genesis_hash): (u64, &[u8; 32]),
    header: &BlockHeader,
) -> Result<[u8; 32], StateError> {
    let (seats, sequence) = round_set_at(state, rules, params, header)?;
    Ok(validator_set_hash(chain_id, genesis_hash, sequence, &seats))
}

/// Whether some entry of the milestones lifts the finality fields: when none does, the processor
/// reads every header exactly as it did before the key existed.
pub(crate) fn lifted_anywhere(milestones: &heartwood_crypto::Milestones) -> bool {
    milestones
        .all()
        .iter()
        .any(|params| params.lifts_finality_fields())
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_crypto::blocks::BodySummary;

    fn header(height: u32, mhpf: u32, mhp: u32, set_hash: [u8; 32]) -> BlockHeader {
        BlockHeader {
            height,
            max_height_previously_forged: mhpf,
            max_height_prevoted: mhp,
            validator_set_hash: set_hash,
            ..BlockHeader::genesis(
                [0; 32],
                &BodySummary {
                    count: 0,
                    payload_length: 0,
                    payload_root: [0; 32],
                    witness_root: [0; 32],
                },
            )
        }
    }

    #[test]
    fn before_the_lift_the_three_values_are_zero() {
        let good = [7; 32];
        assert_eq!(
            check_fields(false, &header(50, 0, 0, [0; 32]), &good),
            Ok(())
        );
        for (mhpf, mhp, hash) in [(1, 0, [0; 32]), (0, 1, [0; 32]), (0, 0, good)] {
            assert_eq!(
                check_fields(false, &header(50, mhpf, mhp, hash), &good),
                Err("reserved_field_nonzero")
            );
        }
    }

    #[test]
    fn from_the_lift_mhpf_is_below_the_height_and_the_set_hash_is_the_rounds() {
        let good = [7; 32];
        assert_eq!(check_fields(true, &header(50, 49, 20, good), &good), Ok(()));
        assert_eq!(check_fields(true, &header(50, 0, 0, good), &good), Ok(()));
        for mhpf in [50, 51, u32::MAX] {
            assert_eq!(
                check_fields(true, &header(50, mhpf, 0, good), &good),
                Err(PREVIOUS_FORGED_HEIGHT_NOT_BELOW_HEIGHT)
            );
        }
        assert_eq!(
            check_fields(true, &header(50, 49, 0, [9; 32]), &good),
            Err(SET_HASH_MISMATCH)
        );
        // A zero hash is a hash like any other once the fields are lifted.
        assert_eq!(
            check_fields(true, &header(50, 49, 0, [0; 32]), &good),
            Err(SET_HASH_MISMATCH)
        );
        // Rule 1 is judged first.
        assert_eq!(
            check_fields(true, &header(50, 50, 0, [9; 32]), &good),
            Err(PREVIOUS_FORGED_HEIGHT_NOT_BELOW_HEIGHT)
        );
    }

    #[test]
    fn the_set_hash_is_not_asked_when_rule_1_refuses_and_its_error_is_the_nodes() {
        let asked = std::cell::Cell::new(0_u32);
        let expected = || {
            asked.set(asked.get().saturating_add(1));
            Ok([7; 32])
        };
        assert_eq!(
            judge_lifted(&header(50, 50, 0, [7; 32]), expected),
            Err(ProcessError::Block(PREVIOUS_FORGED_HEIGHT_NOT_BELOW_HEIGHT))
        );
        assert_eq!(asked.get(), 0);
        assert_eq!(judge_lifted(&header(50, 49, 0, [7; 32]), expected), Ok(()));
        assert_eq!(asked.get(), 1);
        let broken = judge_lifted(&header(50, 49, 0, [7; 32]), || {
            Err(StateError::Invariant("broken"))
        });
        assert_eq!(
            broken.map_err(|error| error.verdict()),
            Err(super::super::Verdict::Stop)
        );
    }
}
