//! The finality-gated set change inside the state (`docs/finality.md` section 11; the decisions are
//! `heartwood_finality::set_change`'s).
//!
//! On a chain that enforces finality the block that opens a round makes, on the completed state of
//! its parent: first the recovery records that are due (step 0, [`super::recovery`]), then the effect of a pending change whose election block is final at the parent,
//! then the seating of the round (the seated set ranked among themselves by the ranking of every
//! registered validator, the pending keys that are due enacted, the forging order, the key table),
//! then the election check when the round's number is a multiple of `finality.electionCheckRounds`
//! and nothing is pending. The check treats as jailed, besides the validators jailed in the round,
//! every seated validator that must leave (`docs/finality.md` section 9.3): its last evidence is at
//! or above its seat start in the tally after the parent, whatever its jail end says. The genesis block opens the first round and records nothing: it is never
//! applied as a block, so no check runs in its round.
//!
//! PROVISIONAL (the seated rank of a resigned or jailed seated validator, `votes.md` section 4 ranks
//! only the active): the seated set is ranked by the ranking of every registered validator
//! restricted to it, so such a validator keeps a rank and the tier of that rank until it leaves.
//! PROVISIONAL (an effect that would overflow the set sequence): the block that opens the round is
//! refused, `round_start_failed`; no chain reaches 2^32 changes.

use std::collections::BTreeSet;

use heartwood_crypto::Params;
use heartwood_crypto::managers::Recovery;
use heartwood_finality::Params as FinalityParams;
use heartwood_finality::Tally;
use heartwood_finality::set_change::{self as gate, CheckOutcome, Pending};
use heartwood_primitives::Address;

use super::penalties::{PenaltyDelta, record_enacted};
use super::recovery::{Crossing, StepZero, step_zero};
use super::{JailView, RulesState};
use crate::accounts::VoteWeightRules;
use crate::dpos::{RankedValidator, forging_order, rank_all_validators};
use crate::errors::StateError;
use crate::ledger::Ledger;
use crate::refusal::Refusal;
use crate::round_state::RoundState;
use crate::slot_rounds::{OpenedRound, Parent, enact_due_keys, key_table_of, rank_seated};
use crate::validators::ValidatorStatus;

/// The set change's part of the rules state: the set sequence (one more at each gated change and
/// the record's set id at a recovery; 0 for the set the genesis state seats) and the change
/// recorded by an election block and not yet in effect, in the form of the rules record.
pub type SetChangeState = heartwood_finality::rules_record::SetChangePart;

/// What the round start of a block that opened a round of an enforced chain did to the set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetChangeOutcome {
    /// The change that took effect at this round start.
    pub effect: Option<Pending>,
    /// The election check of this round start; a change it records is pending from this block.
    pub check: CheckOutcome,
}

/// What a round start of an enforced chain reads besides the ledger and the rules state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Gate {
    /// The finalized height of the tally after the parent of the opening block.
    pub finalized_at_parent: u32,
    /// `finality.electionCheckRounds`.
    pub election_check_rounds: u32,
    /// The seats `N`.
    pub seats: u8,
}

/// The seated set of the round the block after the parent opens: the seated set of the parent's
/// round `previous` with the effect that is due applied, sorted by account. Answers the set, the
/// set-change state after the effect and the change that took effect.
fn effect(
    state: &SetChangeState,
    previous: &[Address],
    finalized_at_parent: u32,
) -> Result<(Vec<Address>, SetChangeState, Option<Pending>), StateError> {
    let mut seated = previous.to_vec();
    seated.sort();
    let Some(pending) = state
        .pending
        .filter(|pending| gate::takes_effect(pending, finalized_at_parent, true))
    else {
        return Ok((seated, *state, None));
    };
    let after = gate::apply_effect(&seated, &pending).map_err(|_| {
        StateError::Invariant("the pending change does not apply to the seated set")
    })?;
    let sequence = gate::next_sequence(state.sequence).map_err(|_| Refusal::RoundStartFailed)?;
    Ok((
        after,
        SetChangeState {
            sequence,
            pending: None,
        },
        Some(pending),
    ))
}

/// The round `number` seated by `seated` (in any order): the seated validators ranked among
/// themselves by `ranked` (the ranking of every registered validator), then the forging order.
fn seat_round(
    ranked: &[RankedValidator],
    number: u32,
    seated: &[Address],
) -> Result<RoundState, StateError> {
    let order = rank_seated(ranked, seated)?;
    let forging = forging_order(number, &order)?;
    Ok(RoundState::from_parts(
        number,
        order,
        forging,
        Default::default(),
    ))
}

/// The election check of round `number`, whose opening block is at `opener_height`, on the ledger
/// of the parent (`ranked` is its ranking of every registered validator) and the seated set after
/// the effect. `tally` is the tally after the parent, whose seat starts decide which seated
/// validators must leave. A change found is recorded in `state` as pending from the opening block.
#[allow(clippy::too_many_arguments)]
fn check(
    state: &mut SetChangeState,
    (number, opener_height): (u32, u32),
    values: &Gate,
    ranked: &[RankedValidator],
    ledger: &Ledger,
    seated: &[Address],
    jail: &impl JailView,
    tally: &Tally,
) -> CheckOutcome {
    let ranking: Vec<Address> = ranked.iter().map(|entry| entry.account).collect();
    let validators = ledger.validators();
    let mut jailed: BTreeSet<Address> = (validators.iter())
        .map(|record| record.account)
        .filter(|account| jail.is_jailed(account, number))
        .collect();
    jailed.extend(seated.iter().copied().filter(|account| {
        let seat_start = tally.validator(account).map(|votes| votes.seat_start);
        gate::must_leave(seat_start, jail.evidence_height(account))
    }));
    let eligible: BTreeSet<Address> = (validators.iter())
        .filter(|record| record.status == ValidatorStatus::Active)
        .map(|record| record.account)
        .collect();
    let params = FinalityParams {
        election_check_rounds: values.election_check_rounds,
        ..FinalityParams::scaled(values.seats)
    };
    let outcome = gate::election_check(
        number,
        &params,
        &ranking,
        seated,
        &jailed,
        &eligible,
        state.pending.as_ref(),
    );
    if let Some((leaving, entering)) = outcome.change() {
        state.pending = Some(Pending {
            election_height: opener_height,
            leaving,
            entering,
        });
    }
    outcome
}

/// A round opened by a block of an enforced chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GatedOpen {
    /// The round and its key table.
    pub opened: OpenedRound,
    /// The set change's part of the rules state after the round start.
    pub set_change: SetChangeState,
    /// What the round start did to the set.
    pub outcome: SetChangeOutcome,
    /// The seated set of the parent's round in the rank order of this round start: the list that a
    /// round with no block between the parent and the opening block is shuffled from.
    pub between: Vec<Address>,
    /// Step 0: the recovery records the round start decided.
    pub recovery: StepZero,
}

/// What a round start of an enforced chain reads of the chain's recovery records: the records and
/// the ids of the chain the opening block extends at the anchors of those that are due.
pub(crate) type Recoveries<'a> = (&'a [Recovery], &'a Crossing);

/// Step 0 and the effect: the set-change state and the seated set after a recovery record applied
/// at this round start (none when no record is due), then the effect of the change that is due.
fn recover_then_effect(
    ledger: &Ledger,
    rules: &RulesState,
    finalized_at_parent: u32,
    (records, crossing): Recoveries<'_>,
    (parent, number): (Parent, u32),
    previous: &[Address],
) -> Result<(StepZero, Vec<Address>, SetChangeState, Option<Pending>), StateError> {
    let zero = step_zero(
        ledger,
        (&rules.set_change, finalized_at_parent),
        records,
        (parent, number),
        crossing,
    )?;
    let state = zero.set_change.unwrap_or(rules.set_change);
    let set = zero.seated().unwrap_or(previous);
    let (seated, after, applied) = effect(&state, set, finalized_at_parent)?;
    Ok((zero, seated, after, applied))
}

/// The round start of round `number` by the block at `opener_height` on an enforced chain, on
/// `ledger` (the state after `parent`): step 0 (the recovery records that are due), the effect, the
/// seating with the enactment of the due keys (journaled in the ledger's open scope, the keys they
/// replace recorded in the block's `delta`) and the key table, then the election check, which reads
/// the seat starts of `tally`, the tally after `parent`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn open_gated(
    ledger: &mut Ledger,
    rules: &RulesState,
    delta: &mut PenaltyDelta,
    values: &Gate,
    (number, opener_height): (u32, u32),
    parent: &Parent,
    (previous, recoveries): (&[Address], Recoveries<'_>),
    params: &Params,
    tally: &Tally,
) -> Result<GatedOpen, StateError> {
    let (zero, seated, mut after, applied) = recover_then_effect(
        ledger,
        rules,
        values.finalized_at_parent,
        recoveries,
        (*parent, number),
        previous,
    )?;
    let ranked = rank_all_validators(ledger, &VoteWeightRules::from_params(params)?)?;
    let round = seat_round(&ranked, number, &seated)?;
    let between = rank_seated(&ranked, previous)?;
    let enacted = enact_due_keys(ledger, parent, number)?;
    record_enacted(rules.penalties(), delta, enacted, number)?;
    let keys = key_table_of(ledger, &round)?;
    let outcome = check(
        &mut after,
        (number, opener_height),
        values,
        &ranked,
        ledger,
        &seated,
        rules,
        tally,
    );
    Ok(GatedOpen {
        opened: OpenedRound { round, keys },
        set_change: after,
        outcome: SetChangeOutcome {
            effect: applied,
            check: outcome,
        },
        between,
        recovery: zero,
    })
}

/// The round `number` that a block after `parent` would open on an enforced chain, read without
/// changing anything: step 0, the effect that is due and the seating (never the check, which
/// changes nothing in the round it runs in). Answers the round, the set sequence of its set hash
/// and what step 0 decided.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_gated(
    ledger: &Ledger,
    rules: &RulesState,
    finalized_at_parent: u32,
    (parent, number): (Parent, u32),
    previous: &[Address],
    recoveries: Recoveries<'_>,
    params: &Params,
) -> Result<(RoundState, u32, StepZero), StateError> {
    let (zero, seated, after, _) = recover_then_effect(
        ledger,
        rules,
        finalized_at_parent,
        recoveries,
        (parent, number),
        previous,
    )?;
    let ranked = rank_all_validators(ledger, &VoteWeightRules::from_params(params)?)?;
    Ok((seat_round(&ranked, number, &seated)?, after.sequence, zero))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::dpos::rank_all_by_weight;
    use crate::validators::{KeyRecord, ValidatorKeys, ValidatorRecord};
    use heartwood_primitives::{AnyPublicKey, Name, SchemeId};

    fn address(i: u8) -> Address {
        Address::from_bytes([i; 32])
    }

    /// Six validators with no votes, accounts 10 to 15: the ranking is by account. The listed ones
    /// have resigned.
    fn ledger_of_six(resigned: &[u8]) -> Ledger {
        let mut ledger = Ledger::new();
        for i in 0..6u8 {
            let key = |byte: u8| {
                let mut bytes = vec![byte; 1952];
                bytes[40] = 1;
                KeyRecord {
                    key: AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).unwrap(),
                    since: 1,
                }
            };
            let status = if resigned.contains(&(10 + i)) {
                ValidatorStatus::ResignedTemporarily
            } else {
                ValidatorStatus::Active
            };
            ledger.parts_mut().validators.put(ValidatorRecord {
                account: address(10 + i),
                name: Name::from_bytes(&[b'v', b'a', b'a' + i]).unwrap(),
                keys: ValidatorKeys {
                    consensus: key(i),
                    node: key(i + 100),
                    pending_consensus: None,
                },
                status,
                resigned: 0,
                terms: None,
                registered: 1,
                production: Default::default(),
            });
        }
        ledger
    }

    /// A jail table of plain values: the jail end and the evidence height of each accused.
    struct Jail(BTreeMap<Address, (u32, u32)>);

    impl JailView for Jail {
        fn jail_end(&self, account: &Address) -> Option<u32> {
            self.0.get(account).map(|(end, _)| *end)
        }

        fn evidence_height(&self, account: &Address) -> Option<u32> {
            self.0.get(account).map(|(_, height)| *height)
        }
    }

    fn run_check(ledger: &Ledger, round: u32, jail: &Jail) -> (SetChangeState, CheckOutcome) {
        let ranked = rank_all_by_weight(ledger.validators(), &BTreeMap::new());
        let seated = [10, 11, 12, 13].map(address);
        // Every seated validator votes from height 2, the lift.
        let tally = Tally::anchored(&FinalityParams::scaled(4), 1, &seated).unwrap();
        let values = Gate {
            finalized_at_parent: 0,
            election_check_rounds: 1,
            seats: 4,
        };
        let mut state = SetChangeState::default();
        let outcome = check(
            &mut state,
            (round, 40),
            &values,
            &ranked,
            ledger,
            &seated,
            jail,
            &tally,
        );
        (state, outcome)
    }

    /// A jailed seated validator leaves with priority while an eligible validator can enter; with no
    /// entrant it is kept (the outcome names it for the operator alert) and nothing is recorded;
    /// once its jail has ended it still must leave, found guilty in the seat it holds; an accused
    /// whose evidence lies below its seat start is an ordinary seated validator once its jail ends.
    #[test]
    fn a_jailed_seated_validator_leaves_first_or_is_kept_for_lack_of_an_entrant() {
        let jail = Jail([(address(11), (9, 30))].into());
        let (state, outcome) = run_check(&ledger_of_six(&[]), 5, &jail);
        assert_eq!(outcome.change(), Some((address(11), address(14))));
        assert_eq!(
            state.pending.as_ref(),
            Some(&Pending {
                election_height: 40,
                leaving: address(11),
                entering: address(14),
            })
        );
        let nobody = ledger_of_six(&[14, 15]);
        let (state, outcome) = run_check(&nobody, 5, &jail);
        assert_eq!(
            outcome,
            CheckOutcome::KeptJailed {
                jailed: vec![address(11)]
            }
        );
        assert_eq!(state.pending, None);
        // The jail ends at round 9: the validator still must leave, and is kept for lack of an
        // entrant; with one it leaves.
        let (state, outcome) = run_check(&nobody, 9, &jail);
        assert_eq!(
            outcome,
            CheckOutcome::KeptJailed {
                jailed: vec![address(11)]
            }
        );
        assert_eq!(state.pending, None);
        let (_, outcome) = run_check(&ledger_of_six(&[]), 9, &jail);
        assert_eq!(outcome.change(), Some((address(11), address(14))));
        // Evidence below the seat start (height 1, the seat starts at 2): once the jail ends the
        // validator is eligible and kept by no one.
        let earlier = Jail([(address(11), (9, 1))].into());
        let (_, outcome) = run_check(&nobody, 5, &earlier);
        assert_eq!(outcome.kept_jailed(), [address(11)]);
        let (state, outcome) = run_check(&nobody, 9, &earlier);
        assert_eq!(outcome, CheckOutcome::Unchanged);
        assert_eq!(state.pending, None);
        // A resigned seated validator with no entrant: no change, and no alert.
        let resigned = ledger_of_six(&[12, 14, 15]);
        let (_, outcome) = run_check(&resigned, 5, &Jail(BTreeMap::new()));
        assert_eq!(outcome, CheckOutcome::NoEntrant);
    }

    #[test]
    fn the_effect_waits_for_the_election_block_to_be_final_and_counts_the_sequence() {
        let previous = [3, 1, 2].map(address);
        let pending = Pending {
            election_height: 20,
            leaving: address(2),
            entering: address(7),
        };
        let state = SetChangeState {
            sequence: 4,
            pending: Some(pending),
        };
        let (seated, after, applied) = effect(&state, &previous, 19).unwrap();
        assert_eq!(seated, [1, 2, 3].map(address));
        assert_eq!(after, state);
        assert_eq!(applied, None);
        let (seated, after, applied) = effect(&state, &previous, 20).unwrap();
        assert_eq!(seated, [1, 3, 7].map(address));
        assert_eq!((after.sequence, after.pending), (5, None));
        assert_eq!(applied, Some(pending));
        // An effect at the u32 limit of the sequence refuses the opening block.
        let full = SetChangeState {
            sequence: u32::MAX,
            pending: Some(pending),
        };
        assert_eq!(
            effect(&full, &previous, 20),
            Err(StateError::Refused(Refusal::RoundStartFailed))
        );
        // A change whose leaving validator is not seated is a broken state.
        assert!(matches!(
            effect(&state, &[address(1)], 20),
            Err(StateError::Invariant(_))
        ));
    }
}
