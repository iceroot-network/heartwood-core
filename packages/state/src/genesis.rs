//! The height-1 rules (`docs/spec/genesis.md`, Body and Rules that hold only at height 1;
//! `operations.md`, section 8).
//!
//! Group ID2-G. The genesis block carries four groups of transactions in this order: `GENESIS_ISSUE`
//! records, `MULTISIG_REGISTER`, `NAME_REGISTER`, then exactly `activeValidators`
//! `VALIDATOR_REGISTER`. [`GenesisTracker`] is the block-level state of that judgement: the group
//! order, the order of senders inside a group, the issuance recipients strictly increasing across
//! records, the issued sum against the genesis supply and the validator count. The operations' own
//! rules (GI-1 and the effects of each) are the handlers'. Every transaction of the block is
//! applied by the ordinary path (`TransactionHandlers::apply`) with fee 0.
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::asset::ROOT_GENESIS_SUPPLY;
use heartwood_primitives::{Address, Amount};

use crate::errors::{GenesisError, StateError};
use crate::finality::stall::Pause;
use crate::handlers::{ApplyContext, BlockScope, Rejection, TransactionHandlers};
use crate::ledger::Ledger;
use crate::machine::{BlockInput, State, Tip};
use crate::refusal::Refusal;
use crate::round_state::start_round;
use crate::supply::{check_conservation, check_hosted_matches_balances};

/// The block-level progress of the genesis judgement.
///
/// The groups of the body are 1 (`GENESIS_ISSUE`), 2 (`MULTISIG_REGISTER`), 3 (`NAME_REGISTER`)
/// and 4 (`VALIDATOR_REGISTER`); `group` is the group of the last transaction admitted and 0 before
/// the first. The issuance is closed by the first transaction of a later group, and the supply sum
/// is judged at that moment, so `group > 1` is the tracker's "closed" flag.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GenesisTracker {
    group: u8,
    last_sender: Option<Address>,
    last_recipient: Option<Address>,
    issued: Amount,
    validators: u32,
}

/// The group of a genesis transaction type; `None` for a type the genesis block does not admit.
fn group_of(kind: OperationKind) -> Option<u8> {
    if !kind.allowed_in_genesis() {
        return None;
    }
    match kind {
        OperationKind::GenesisIssue => Some(1),
        OperationKind::MultisigRegister => Some(2),
        OperationKind::NameRegister => Some(3),
        OperationKind::ValidatorRegister => Some(4),
        _ => None,
    }
}

impl GenesisTracker {
    /// A tracker before the first transaction.
    pub fn new() -> GenesisTracker {
        GenesisTracker::default()
    }

    /// Admit the next transaction of the block: `kind` sent by `sender` with `fee`, whose issuance
    /// lines (if it is an issuance record) have the recipients `recipients` and the sum `issued`.
    /// Checks, in the order of `genesis.md` (Order of the checks; the Python model's
    /// `apply_genesis` runs them before the ordinary stages of the transaction, so the machine
    /// calls this before `TransactionHandlers::apply`): the type is one of the four
    /// (`genesis_type_not_allowed`), the group order (`genesis_order`), at the first transaction
    /// after the issuance records the supply sum (`genesis_supply`), the fee is 0 (`genesis_fee`),
    /// the order of senders inside the group (`genesis_order`) and of recipients
    /// (`not_increasing`). The operation's own rules follow in the ordinary path.
    ///
    /// The recipients of one record are strictly increasing already when the record decodes; they
    /// are checked here as well, within the record and across records, because the rule is the
    /// block's. A tracker that refuses has not recorded the transaction: the block is refused and
    /// the tracker is dropped with it.
    pub fn admit(
        &mut self,
        kind: OperationKind,
        sender: &Address,
        fee: Amount,
        recipients: &[Address],
        issued: Amount,
    ) -> Result<(), StateError> {
        let group = group_of(kind).ok_or(Refusal::GenesisTypeNotAllowed)?;
        if group < self.group {
            return Err(Refusal::GenesisOrder.into());
        }
        let closes_issuance = group > 1 && self.group <= 1;
        if closes_issuance && self.issued != ROOT_GENESIS_SUPPLY {
            return Err(Refusal::GenesisSupply.into());
        }
        if fee != Amount::ZERO {
            return Err(Refusal::GenesisFee.into());
        }
        // Inside groups 2 to 4 the senders strictly ascend; a new group starts afresh.
        let same_group = group == self.group;
        if group > 1 && same_group && self.last_sender.as_ref().is_some_and(|last| sender <= last) {
            return Err(Refusal::GenesisOrder.into());
        }
        let mut issued_total = self.issued;
        let mut last_recipient = self.last_recipient;
        if group == 1 {
            for recipient in recipients {
                if last_recipient
                    .as_ref()
                    .is_some_and(|last| recipient <= last)
                {
                    return Err(Refusal::NotIncreasing.into());
                }
                last_recipient = Some(*recipient);
            }
            issued_total = issued_total.checked_add(issued)?;
        }
        self.group = group;
        self.last_sender = if group > 1 { Some(*sender) } else { None };
        self.last_recipient = last_recipient;
        self.issued = issued_total;
        if group == 4 {
            self.validators = self.validators.saturating_add(1);
        }
        Ok(())
    }

    /// After the last transaction: the number of registrations is `active_validators`
    /// (`genesis_validator_count`), and the issued sum equals `genesis_supply` (`genesis_supply`).
    ///
    /// The supply is judged first, as the model does: a block that never left the issuance group
    /// has its sum judged here, and one that left it has had it judged at the first later
    /// transaction.
    pub fn finish(&self, active_validators: u8, genesis_supply: Amount) -> Result<(), StateError> {
        if self.issued != genesis_supply {
            return Err(Refusal::GenesisSupply.into());
        }
        if self.validators != u32::from(active_validators) {
            return Err(Refusal::GenesisValidatorCount.into());
        }
        Ok(())
    }
}

/// The recipients and the sum of the lines of an issuance record; empty and 0 for any other
/// operation.
fn issuance_of(operation: &Operation) -> Result<(Vec<Address>, Amount), StateError> {
    let Operation::GenesisIssue(record) = operation else {
        return Ok((Vec::new(), Amount::ZERO));
    };
    let mut recipients = Vec::new();
    let mut sum = Amount::ZERO;
    for line in &record.lines {
        recipients.push(Address::from_bytes(line.recipient));
        sum = sum.checked_add(Amount::new(line.amount))?;
    }
    Ok((recipients, sum))
}

/// A refusal of the block's own rules keeps its code; anything else is a state error.
fn block_error<E: Rejection>(error: StateError) -> GenesisError<E> {
    match error {
        StateError::Refused(refusal) => GenesisError::Refused(refusal),
        StateError::AmountOverflow => GenesisError::Refused(Refusal::AmountOverflow),
        other => GenesisError::State(other),
    }
}

/// The state after the genesis block: every transaction applied in order, the tracker's checks,
/// the supply counters balanced (the identity of the counters, and `hosted` against the sum of the
/// balances), and round 1 started from the state after the block.
///
/// The transactions are applied outside any undo scope, by the ordinary path with fee 0; a block
/// that is refused leaves nothing behind, because the state is only built here. The header, the
/// roots and the transaction witnesses are judged before the block reaches this function; the
/// context's height must be 1 and so must the header's.
pub fn build<H: TransactionHandlers>(
    handlers: &H,
    ctx: &ApplyContext<'_>,
    block: &BlockInput<'_>,
) -> Result<State, GenesisError<H::Error>> {
    if !ctx.in_genesis() || block.header.height != 1 {
        return Err(GenesisError::State(StateError::Invariant(
            "the genesis block is built at height 1",
        )));
    }
    let active_validators =
        ctx.params
            .active_validators
            .ok_or(GenesisError::State(StateError::Invariant(
                "activeValidators is unset",
            )))?;
    let mut ledger = Ledger::new();
    // On a network that has an asset feature from height 1 its migration runs here, on ROOT's
    // record alone, before the first transaction.
    crate::migrations::run_due(&mut ledger, ctx.params, 1).map_err(block_error)?;
    let mut tracker = GenesisTracker::new();
    for (index, transaction) in block.transactions.iter().enumerate() {
        let unsigned = transaction.unsigned();
        let (recipients, issued) = issuance_of(&unsigned.operation).map_err(block_error)?;
        tracker
            .admit(
                unsigned.operation.kind(),
                &Address::from_bytes(unsigned.sender),
                Amount::new(unsigned.fee),
                &recipients,
                issued,
            )
            .map_err(block_error)?;
        handlers
            .apply(
                ctx,
                &mut ledger,
                transaction,
                &mut BlockScope::plain(Pause::Free),
            )
            .map_err(|error| GenesisError::Transaction { index, error })?;
    }
    tracker
        .finish(active_validators, ROOT_GENESIS_SUPPLY)
        .map_err(block_error)?;
    check_conservation(ledger.supply(), 1).map_err(block_error)?;
    check_hosted_matches_balances(ledger.accounts(), ledger.supply()).map_err(block_error)?;
    let round = start_round(&mut ledger, 1, ctx.params).map_err(block_error)?;
    // The tally of a chain with the finality fields key is anchored here, on the first round.
    let tally = crate::tally_glue::anchor(ctx.params, &round).map_err(block_error)?;
    let tip = Tip {
        height: 1,
        id: block.id,
        timestamp: block.header.timestamp,
    };
    // A chain that enforces finality seats the genesis set as sequence 0 with nothing pending, the
    // genesis block applies the anchor (the record of the last advance is its own), and every
    // validator of the genesis block has its key history from the first round.
    let rules = crate::finality::initial(ctx.params, round.number(), &ledger);
    Ok(State::from_parts(ledger, round, Vec::new(), tip, tally).with_rules(rules))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
#[allow(clippy::cast_possible_truncation)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use std::cell::Cell;

    use heartwood_crypto::blocks::{BlockHeader, BlockId};
    use heartwood_crypto::transactions::builders::{Builder, assemble_genesis, genesis_issue};
    use heartwood_crypto::transactions::{MemberKey, Transaction, TxRules, public_key_of};
    use heartwood_crypto::{Milestones, Params};
    use heartwood_primitives::mldsa::{
        AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest,
    };
    use heartwood_primitives::{
        AnySecretKey, AssetId, ChainIdentity, Hrp, KeyRole, SigningContext, SigningScope,
    };
    use thiserror::Error;

    use super::*;
    use crate::accounts::{Account, AuthRecord};
    use crate::key_index::{Membership, MembershipRole};
    use crate::names::NameRecord;
    use crate::testkit::{Rng, address};
    use crate::validators::{
        KeyRecord, Production, ValidatorKeys, ValidatorRecord, ValidatorStatus,
    };

    use OperationKind as K;

    const SUPPLY: Amount = ROOT_GENESIS_SUPPLY;

    fn one(kind: OperationKind, sender: u8, fee: u128) -> (OperationKind, Address, Amount) {
        (kind, address(sender), Amount::new(fee))
    }

    // ---- the tracker, one refusal at a time ---------------------------------------------------

    fn admit(
        tracker: &mut GenesisTracker,
        step: (OperationKind, Address, Amount),
    ) -> Result<(), StateError> {
        tracker.admit(step.0, &step.1, step.2, &[], Amount::ZERO)
    }

    fn issue(
        tracker: &mut GenesisTracker,
        recipients: &[u8],
        amount: Amount,
    ) -> Result<(), StateError> {
        let recipients: Vec<Address> = recipients.iter().map(|b| address(*b)).collect();
        tracker.admit(
            K::GenesisIssue,
            &Address::from_bytes([0; 32]),
            Amount::ZERO,
            &recipients,
            amount,
        )
    }

    fn refusal(result: Result<(), StateError>) -> Refusal {
        match result {
            Err(StateError::Refused(refusal)) => refusal,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_block_in_the_order_of_the_four_groups_is_admitted() {
        let mut tracker = GenesisTracker::new();
        issue(&mut tracker, &[1, 2], Amount::new(SUPPLY.units() / 2)).expect("first record");
        issue(&mut tracker, &[3], Amount::new(SUPPLY.units() / 2)).expect("second record");
        admit(&mut tracker, one(K::MultisigRegister, 5, 0)).expect("pool");
        admit(&mut tracker, one(K::MultisigRegister, 6, 0)).expect("pool");
        admit(&mut tracker, one(K::NameRegister, 5, 0)).expect("name");
        admit(&mut tracker, one(K::NameRegister, 7, 0)).expect("name");
        admit(&mut tracker, one(K::ValidatorRegister, 1, 0)).expect("validator");
        admit(&mut tracker, one(K::ValidatorRegister, 2, 0)).expect("validator");
        tracker.finish(2, SUPPLY).expect("finish");
        assert_eq!(
            tracker.finish(3, SUPPLY),
            Err(Refusal::GenesisValidatorCount.into())
        );
    }

    #[test]
    fn a_type_the_genesis_block_does_not_admit_is_refused_first() {
        for kind in OperationKind::ALL {
            let mut tracker = GenesisTracker::new();
            let result = admit(&mut tracker, one(kind, 1, 7));
            if kind.allowed_in_genesis() {
                assert_ne!(refusal(result), Refusal::GenesisTypeNotAllowed);
            } else {
                // The type is judged before the group, the supply and the fee.
                assert_eq!(refusal(result), Refusal::GenesisTypeNotAllowed, "{kind:?}");
            }
        }
    }

    #[test]
    fn the_checks_run_in_the_order_of_the_specification() {
        // Group order before the supply sum: an issuance record after a registration.
        let mut tracker = GenesisTracker::new();
        admit(&mut tracker, one(K::MultisigRegister, 1, 0)).expect_err("supply");
        let mut tracker = GenesisTracker::new();
        issue(&mut tracker, &[1], SUPPLY).expect("issue");
        admit(&mut tracker, one(K::ValidatorRegister, 1, 0)).expect("validator");
        assert_eq!(
            refusal(issue(&mut tracker, &[9], Amount::new(1))),
            Refusal::GenesisOrder
        );
        // The supply sum before the fee: the first registration with a wrong sum and a fee.
        let mut tracker = GenesisTracker::new();
        issue(&mut tracker, &[1], Amount::new(5)).expect("issue");
        assert_eq!(
            refusal(admit(&mut tracker, one(K::ValidatorRegister, 1, 9))),
            Refusal::GenesisSupply
        );
        // The fee before the order of the senders.
        let mut tracker = GenesisTracker::new();
        issue(&mut tracker, &[1], SUPPLY).expect("issue");
        admit(&mut tracker, one(K::ValidatorRegister, 9, 0)).expect("validator");
        assert_eq!(
            refusal(admit(&mut tracker, one(K::ValidatorRegister, 3, 1))),
            Refusal::GenesisFee
        );
        assert_eq!(
            refusal(admit(&mut tracker, one(K::ValidatorRegister, 3, 0))),
            Refusal::GenesisOrder
        );
        // A refused transaction records nothing: the next one is judged against the last admitted.
        admit(&mut tracker, one(K::ValidatorRegister, 10, 0)).expect("after the refusals");
    }

    #[test]
    fn a_block_whose_first_transaction_is_a_registration_has_issued_nothing() {
        let mut tracker = GenesisTracker::new();
        assert_eq!(
            refusal(admit(&mut tracker, one(K::ValidatorRegister, 1, 0))),
            Refusal::GenesisSupply
        );
        let mut tracker = GenesisTracker::new();
        assert_eq!(
            refusal(admit(&mut tracker, one(K::NameRegister, 1, 0))),
            Refusal::GenesisSupply
        );
    }

    #[test]
    fn senders_ascend_strictly_inside_groups_two_to_four_and_start_afresh_in_each() {
        for kind in [K::MultisigRegister, K::NameRegister, K::ValidatorRegister] {
            let mut tracker = GenesisTracker::new();
            issue(&mut tracker, &[1], SUPPLY).expect("issue");
            admit(&mut tracker, one(kind, 5, 0)).expect("first");
            assert_eq!(
                refusal(admit(&mut tracker, one(kind, 5, 0))),
                Refusal::GenesisOrder,
                "equal {kind:?}"
            );
            assert_eq!(
                refusal(admit(&mut tracker, one(kind, 4, 0))),
                Refusal::GenesisOrder,
                "below {kind:?}"
            );
            admit(&mut tracker, one(kind, 6, 0)).expect("above");
        }
        // The same account may appear in two groups; the order starts again in the next group.
        let mut tracker = GenesisTracker::new();
        issue(&mut tracker, &[1], SUPPLY).expect("issue");
        admit(&mut tracker, one(K::MultisigRegister, 9, 0)).expect("pool");
        admit(&mut tracker, one(K::NameRegister, 2, 0)).expect("name below the pool's sender");
        admit(&mut tracker, one(K::ValidatorRegister, 2, 0)).expect("validator, the name's holder");
    }

    #[test]
    fn issuance_recipients_increase_inside_and_across_records() {
        let mut tracker = GenesisTracker::new();
        issue(&mut tracker, &[1, 2], Amount::new(10)).expect("first");
        assert_eq!(
            refusal(issue(&mut tracker, &[2], Amount::new(1))),
            Refusal::NotIncreasing,
            "equal to the last"
        );
        assert_eq!(
            refusal(issue(&mut tracker, &[1], Amount::new(1))),
            Refusal::NotIncreasing,
            "below the last"
        );
        assert_eq!(
            refusal(issue(&mut tracker, &[5, 4], Amount::new(1))),
            Refusal::NotIncreasing,
            "inside a record"
        );
        assert_eq!(
            refusal(issue(&mut tracker, &[6, 6], Amount::new(1))),
            Refusal::NotIncreasing,
            "twice inside a record"
        );
        issue(&mut tracker, &[3], Amount::new(1)).expect("above");
    }

    #[test]
    fn the_issued_sum_is_checked_when_the_issuance_closes_and_at_the_end() {
        let mut tracker = GenesisTracker::new();
        issue(&mut tracker, &[1], Amount::new(SUPPLY.units() - 1)).expect("one short");
        assert_eq!(
            refusal(admit(&mut tracker, one(K::MultisigRegister, 1, 0))),
            Refusal::GenesisSupply
        );
        assert_eq!(
            tracker.finish(1, SUPPLY),
            Err(Refusal::GenesisSupply.into())
        );
        // More than the supply is judged when the issuance closes, not when it is written.
        let mut tracker = GenesisTracker::new();
        issue(&mut tracker, &[1], SUPPLY).expect("all");
        issue(&mut tracker, &[2], Amount::new(1)).expect("one more");
        assert_eq!(
            refusal(admit(&mut tracker, one(K::MultisigRegister, 1, 0))),
            Refusal::GenesisSupply
        );
    }

    #[test]
    fn a_sum_past_128_bits_is_an_overflow_not_a_wrap() {
        let mut tracker = GenesisTracker::new();
        issue(&mut tracker, &[1], Amount::MAX).expect("the largest");
        assert_eq!(
            issue(&mut tracker, &[2], Amount::new(1)),
            Err(StateError::AmountOverflow)
        );
    }

    #[test]
    fn an_empty_block_has_issued_nothing() {
        let tracker = GenesisTracker::new();
        assert_eq!(
            tracker.finish(1, SUPPLY),
            Err(Refusal::GenesisSupply.into())
        );
    }

    // ---- the same checks against a transcription of the model's `apply_genesis` ---------------

    /// `ChainModel.apply_genesis` of `tools/idref/idref/model.py`, the checks before the
    /// operation's own rules, written again from that text.
    fn model(
        steps: &[(OperationKind, u8, u128, Vec<u8>, u128)],
        active: u32,
    ) -> Result<(), &'static str> {
        let group = |kind: OperationKind| match kind {
            K::GenesisIssue => Some(1u8),
            K::MultisigRegister => Some(2),
            K::NameRegister => Some(3),
            K::ValidatorRegister => Some(4),
            _ => None,
        };
        let (mut last_group, mut closed, mut issued, mut validators) = (0u8, false, 0u128, 0u32);
        let mut last_sender: [Option<u8>; 5] = [None; 5];
        let mut last_recipient: Option<u8> = None;
        for (kind, sender, fee, recipients, amount) in steps {
            let Some(grp) = group(*kind) else {
                return Err("genesis_type_not_allowed");
            };
            if grp < last_group {
                return Err("genesis_order");
            }
            if grp > 1 && !closed {
                closed = true;
                if issued != SUPPLY.units() {
                    return Err("genesis_supply");
                }
            }
            if *fee != 0 {
                return Err("genesis_fee");
            }
            last_group = grp;
            if grp >= 2 {
                if last_sender[usize::from(grp)].is_some_and(|last| *sender <= last) {
                    return Err("genesis_order");
                }
                last_sender[usize::from(grp)] = Some(*sender);
            }
            if grp == 1 {
                for recipient in recipients {
                    if last_recipient.is_some_and(|last| *recipient <= last) {
                        return Err("not_increasing");
                    }
                    last_recipient = Some(*recipient);
                }
                issued = issued.checked_add(*amount).ok_or("amount_overflow")?;
            }
            if grp == 4 {
                validators += 1;
            }
        }
        if !closed && issued != SUPPLY.units() {
            return Err("genesis_supply");
        }
        if validators != active {
            return Err("genesis_validator_count");
        }
        Ok(())
    }

    fn tracker_verdict(
        steps: &[(OperationKind, u8, u128, Vec<u8>, u128)],
        active: u8,
    ) -> Result<(), &'static str> {
        let mut tracker = GenesisTracker::new();
        for (kind, sender, fee, recipients, amount) in steps {
            let recipients: Vec<Address> = recipients.iter().map(|b| address(*b)).collect();
            tracker
                .admit(
                    *kind,
                    &address(*sender),
                    Amount::new(*fee),
                    &recipients,
                    Amount::new(*amount),
                )
                .map_err(|e| e.code().unwrap_or("other"))?;
        }
        tracker
            .finish(active, SUPPLY)
            .map_err(|e| e.code().unwrap_or("other"))
    }

    #[test]
    fn the_tracker_agrees_with_the_model_on_random_blocks() {
        let mut accepted = 0;
        for seed in 0..20_000u64 {
            let mut rng = Rng::new(0x6E5 ^ seed);
            let active = 1 + rng.below(3) as u8;
            let mut steps = Vec::new();
            // Mostly a block that has the shape of a genesis block, sometimes a damaged one.
            let sloppy = rng.chance(50);
            let records = 1 + rng.index(2);
            let mut last = 0u8;
            for record in 0..records {
                let mut recipients = Vec::new();
                for _ in 0..(1 + rng.index(3)) {
                    last = if sloppy && rng.chance(10) {
                        last.saturating_sub(1)
                    } else {
                        last.saturating_add(1 + rng.below(3) as u8)
                    };
                    recipients.push(last);
                }
                let share = SUPPLY.units() / records as u128;
                let amount = if sloppy && rng.chance(5) {
                    u128::MAX - 10
                } else if sloppy && rng.chance(10) {
                    share + 1
                } else if record + 1 == records {
                    SUPPLY.units() - share * (records as u128 - 1)
                } else {
                    share
                };
                steps.push((K::GenesisIssue, 0u8, 0u128, recipients, amount));
            }
            for (kind, count) in [
                (K::MultisigRegister, rng.index(3)),
                (K::NameRegister, rng.index(3)),
                (K::ValidatorRegister, usize::from(active)),
            ] {
                let mut sender = 0u8;
                for _ in 0..count {
                    sender = if sloppy && rng.chance(10) {
                        sender
                    } else {
                        sender.saturating_add(1 + rng.below(5) as u8)
                    };
                    let fee = u128::from(sloppy && rng.chance(5));
                    steps.push((kind, sender, fee, Vec::new(), 0));
                }
            }
            if sloppy && rng.chance(30) {
                let at = rng.index(steps.len());
                let other = rng.index(steps.len());
                steps.swap(at, other);
            }
            if sloppy && rng.chance(10) {
                let at = rng.index(steps.len());
                steps[at].0 = OperationKind::ALL[rng.index(OperationKind::ALL.len())];
            }
            if sloppy && rng.chance(10) {
                steps.truncate(rng.index(steps.len() + 1));
            }
            let expected = model(&steps, u32::from(active));
            assert_eq!(
                tracker_verdict(&steps, active),
                expected,
                "seed {seed}: {steps:?}"
            );
            accepted += usize::from(expected.is_ok());
        }
        assert!(
            accepted > 3_000,
            "the property saw {accepted} accepted blocks"
        );
    }

    // ---- the build, with a stand-in for the transaction rules ---------------------------------

    #[derive(Debug, Clone, PartialEq, Eq, Error)]
    enum MockError {
        #[error(transparent)]
        State(#[from] StateError),
        #[error("the mock refuses")]
        Refused,
    }

    impl Rejection for MockError {
        fn code(&self) -> Option<&'static str> {
            None
        }
    }

    /// The effects the genesis block needs from the rules, no more: credits and the supply for an
    /// issuance, a validator with its account, its name and its keys for a registration.
    struct Mock {
        fail_at: Option<usize>,
        calls: Cell<usize>,
        /// A rule that credits without counting the credit in `hosted`.
        forget_hosted: bool,
    }

    impl TransactionHandlers for Mock {
        type Error = MockError;

        fn apply(
            &self,
            _ctx: &ApplyContext<'_>,
            ledger: &mut Ledger,
            transaction: &Transaction<Operation>,
            _block: &mut BlockScope<'_>,
        ) -> Result<(), MockError> {
            let call = self.calls.get();
            self.calls.set(call + 1);
            if self.fail_at == Some(call) {
                return Err(MockError::Refused);
            }
            let sender = Address::from_bytes(transaction.unsigned().sender);
            let parts = ledger.parts_mut();
            match &transaction.unsigned().operation {
                Operation::GenesisIssue(record) => {
                    for line in &record.lines {
                        let recipient = Address::from_bytes(line.recipient);
                        let amount = Amount::new(line.amount);
                        let mut account = parts
                            .accounts
                            .get(&recipient)
                            .cloned()
                            .unwrap_or_else(|| Account::empty(recipient));
                        account.credit(AssetId::ROOT, amount)?;
                        parts.accounts.put(account)?;
                        parts.supply.record_issued(AssetId::ROOT, amount)?;
                        if !self.forget_hosted {
                            parts.supply.record_credit(AssetId::ROOT, amount)?;
                        }
                    }
                }
                Operation::ValidatorRegister(registration) => {
                    let key = transaction
                        .carried_key()
                        .cloned()
                        .ok_or(StateError::Invariant("a key"))?;
                    let name =
                        crate::testkit::name(registration.name.as_deref().unwrap_or("missing"));
                    let mut account = parts
                        .accounts
                        .get(&sender)
                        .cloned()
                        .unwrap_or_else(|| Account::empty(sender));
                    account.set_nonce(1);
                    account.set_auth(AuthRecord::Key(key.clone()));
                    account.set_name(Some(name.clone()));
                    account.mark_validator();
                    parts.accounts.put(account)?;
                    parts.names.set(
                        name.clone(),
                        Some(NameRecord {
                            holder: sender,
                            registered_at: 1,
                            transfer_count: 0,
                            last_claim_at: 0,
                        }),
                    );
                    for (kid, role) in [
                        (key.key_id(), MembershipRole::Account),
                        (
                            registration.consensus.key.key_id(),
                            MembershipRole::Consensus,
                        ),
                        (registration.node.key.key_id(), MembershipRole::Node),
                    ] {
                        parts.key_index.add(
                            kid,
                            Membership {
                                role,
                                holder: sender,
                            },
                        );
                    }
                    parts.validators.put(ValidatorRecord {
                        account: sender,
                        name,
                        keys: ValidatorKeys {
                            consensus: KeyRecord {
                                key: registration.consensus.key.clone(),
                                since: 1,
                            },
                            node: KeyRecord {
                                key: registration.node.key.clone(),
                                since: 1,
                            },
                            pending_consensus: None,
                        },
                        status: ValidatorStatus::Active,
                        resigned: 0,
                        terms: None,
                        registered: 1,
                        production: Production::default(),
                    });
                }
                _ => {}
            }
            Ok(())
        }
    }

    fn mock() -> Mock {
        Mock {
            fail_at: None,
            calls: Cell::new(0),
            forget_hosted: false,
        }
    }

    const POLICY: CrossCheckPolicy = CrossCheckPolicy {
        transactions: Sampling { every: 0 },
        consensus_objects: AfterAccept,
    };

    struct Network {
        params: Params,
        scope: SigningScope,
        rules: TxRules,
        secrets: Vec<(Address, AnySecretKey)>,
    }

    fn network(validators: u8) -> Network {
        selftest::run().expect("the verifier's self-test");
        let file = format!(
            "{{\"milestones\":[{{\"height\":1,\"activeValidators\":{validators},\"blockTime\":8,\
              \"reward.tiers\":[\"1\",\"2\",\"3\",\"4\",\"5\"],\"reward.secondary\":\"6\",\
              \"voteWeight.supplyThresholdBasisPoints\":500}}]}}"
        );
        let params = Milestones::load(&file, Hrp::Tice)
            .expect("milestones")
            .at(1)
            .clone();
        let mut secrets: Vec<(Address, AnySecretKey)> = (0..validators)
            .map(|_| {
                let secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
                (Address::from_public_key(&public_key_of(&secret)), secret)
            })
            .collect();
        secrets.sort_by_key(|(address, _)| *address);
        Network {
            params,
            scope: SigningScope {
                chain: ChainIdentity {
                    chain_id: 27_668,
                    genesis_hash: [0; 32],
                    hrp: Hrp::Tice,
                },
                context: SigningContext::Ceremony([0x33; 32]),
            },
            rules: TxRules::default().for_genesis(),
            secrets,
        }
    }

    impl Network {
        fn issuance(&self, total: Amount) -> Transaction<Operation> {
            let each = Amount::new(total.units() / self.secrets.len() as u128);
            let mut lines: Vec<(Address, Amount)> =
                self.secrets.iter().map(|(a, _)| (*a, each)).collect();
            let rest = total.units() - each.units() * self.secrets.len() as u128;
            lines[0].1 = Amount::new(each.units() + rest);
            assemble_genesis(
                &genesis_issue(&lines, &self.rules).expect("an issuance"),
                &self.rules,
            )
            .expect("assembled")
        }

        fn registration(&self, index: usize) -> Transaction<Operation> {
            let (sender, account) = &self.secrets[index];
            let builder = Builder::new(*sender, 1, Amount::ZERO, &self.scope, &self.rules);
            let consensus = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
            let node = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
            let unsigned = builder
                .validator_register(
                    Some(&format!("validator{}", char::from(b'a' + index as u8))),
                    builder
                        .prove(KeyRole::Consensus, &consensus)
                        .expect("proof"),
                    builder.prove(KeyRole::Node, &node).expect("proof"),
                )
                .expect("a registration");
            builder
                .sign(
                    &unsigned,
                    &[MemberKey {
                        member: 0,
                        secret: account,
                    }],
                )
                .expect("signed")
        }

        fn burn(&self) -> Transaction<Operation> {
            let (sender, account) = &self.secrets[0];
            // The codec of the genesis block refuses this type, so it is read under the rules of
            // an ordinary block here and the state's tracker refuses it.
            let rules = TxRules::default();
            let builder = Builder::new(*sender, 1, Amount::ZERO, &self.scope, &rules);
            let unsigned = builder
                .burn(Amount::new(20_000_000_000_000_000))
                .expect("a burn");
            builder
                .sign(
                    &unsigned,
                    &[MemberKey {
                        member: 0,
                        secret: account,
                    }],
                )
                .expect("signed")
        }

        fn context(&self, height: u32) -> ApplyContext<'_> {
            ApplyContext {
                height,
                params: &self.params,
                scope: &self.scope,
                policy: &POLICY,
                slot: 0,
                finalized_height: None,
            }
        }
    }

    fn header(height: u32) -> BlockHeader {
        BlockHeader {
            version: 1,
            timestamp: 0,
            height,
            previous_block: [0x33; 32],
            number_of_transactions: 0,
            total_fee: 0,
            reward: 0,
            payload_length: 0,
            payload_root: [0; 32],
            witness_root: [0; 32],
            economics_hash: [0; 32],
            producer: [0; 32],
            max_height_previously_forged: 0,
            max_height_prevoted: 0,
            validator_set_hash: [0; 32],
        }
    }

    fn built(
        network: &Network,
        handlers: &Mock,
        transactions: &[Transaction<Operation>],
        height: u32,
    ) -> Result<State, GenesisError<MockError>> {
        let header = header(1);
        let block = BlockInput {
            header: &header,
            id: BlockId::from_bytes([0xB1; 32]),
            transactions,
        };
        build(handlers, &network.context(height), &block)
    }

    #[test]
    fn the_genesis_block_builds_the_state_after_it() {
        let network = network(3);
        let mut transactions = vec![network.issuance(SUPPLY)];
        transactions.extend((0..3).map(|i| network.registration(i)));
        let handlers = mock();
        let state = built(&network, &handlers, &transactions, 1).expect("built");
        assert_eq!(
            handlers.calls.get(),
            4,
            "every transaction is applied once, in order"
        );
        assert_eq!(state.height(), 1);
        assert_eq!(state.tip().id, BlockId::from_bytes([0xB1; 32]));
        assert_eq!(state.tip().timestamp, 0);
        assert!(state.missed().is_empty());
        assert_eq!(
            state.round().number(),
            1,
            "round 1 starts from the state after the block"
        );
        assert_eq!(state.round().seated().len(), 3);
        assert_eq!(state.ledger().validators().len(), 3);
        let root = state.ledger().supply().get(&AssetId::ROOT).expect("ROOT");
        assert_eq!(
            (root.issued, root.hosted, root.burned),
            (SUPPLY, SUPPLY, Amount::ZERO)
        );
        state.check().expect("the state is consistent");
        // The journal is empty: nothing of the genesis block can be reverted.
        assert!(state.journal().is_empty());
    }

    #[test]
    fn a_block_with_the_wrong_sum_the_wrong_count_or_the_wrong_order_is_refused_with_its_code() {
        let network = network(2);
        let registrations: Vec<_> = (0..2).map(|i| network.registration(i)).collect();
        let refused = |transactions: &[Transaction<Operation>]| match built(
            &network,
            &mock(),
            transactions,
            1,
        ) {
            Err(GenesisError::Refused(refusal)) => refusal,
            other => panic!("expected a refusal, got {:?}", other.map(|s| s.height())),
        };
        let short = network.issuance(Amount::new(SUPPLY.units() - 1));
        assert_eq!(
            refused(&[
                short.clone(),
                registrations[0].clone(),
                registrations[1].clone()
            ]),
            Refusal::GenesisSupply
        );
        assert_eq!(refused(&[short]), Refusal::GenesisSupply);
        let issuance = network.issuance(SUPPLY);
        assert_eq!(
            refused(&[issuance.clone(), registrations[0].clone()]),
            Refusal::GenesisValidatorCount
        );
        assert_eq!(
            refused(std::slice::from_ref(&issuance)),
            Refusal::GenesisValidatorCount
        );
        assert_eq!(
            refused(&[
                registrations[0].clone(),
                issuance.clone(),
                registrations[1].clone()
            ]),
            Refusal::GenesisSupply
        );
        assert_eq!(
            refused(&[
                issuance.clone(),
                registrations[1].clone(),
                registrations[0].clone()
            ]),
            Refusal::GenesisOrder
        );
        assert_eq!(
            refused(&[issuance.clone(), registrations[0].clone(), issuance.clone()]),
            Refusal::GenesisOrder
        );
        assert_eq!(refused(&[]), Refusal::GenesisSupply);
        // A transaction of another type: judged before anything else of that transaction.
        assert_eq!(
            refused(&[issuance, network.burn()]),
            Refusal::GenesisTypeNotAllowed
        );
    }

    #[test]
    fn a_refusal_of_the_rules_names_the_transaction() {
        let network = network(2);
        let mut transactions = vec![network.issuance(SUPPLY)];
        transactions.extend((0..2).map(|i| network.registration(i)));
        let handlers = Mock {
            fail_at: Some(2),
            ..mock()
        };
        match built(&network, &handlers, &transactions, 1) {
            Err(GenesisError::Transaction { index, error }) => {
                assert_eq!((index, error), (2, MockError::Refused));
            }
            other => panic!(
                "expected a transaction error, got {:?}",
                other.map(|s| s.height())
            ),
        }
        assert_eq!(
            handlers.calls.get(),
            3,
            "the block stops at the refused transaction"
        );
    }

    #[test]
    fn a_rule_that_credits_without_counting_it_is_found_by_the_conservation_checks() {
        let network = network(2);
        let mut transactions = vec![network.issuance(SUPPLY)];
        transactions.extend((0..2).map(|i| network.registration(i)));
        let handlers = Mock {
            forget_hosted: true,
            ..mock()
        };
        match built(&network, &handlers, &transactions, 1) {
            Err(GenesisError::State(StateError::Conservation(_) | StateError::Invariant(_))) => {}
            other => panic!(
                "expected a conservation error, got {:?}",
                other.map(|s| s.height())
            ),
        }
    }

    #[test]
    fn the_genesis_block_is_built_at_height_one_only() {
        let network = network(1);
        let transactions = [network.issuance(SUPPLY), network.registration(0)];
        let result = built(&network, &mock(), &transactions, 2);
        assert!(matches!(
            result,
            Err(GenesisError::State(StateError::Invariant(_)))
        ));
        let header = header(2);
        let block = BlockInput {
            header: &header,
            id: BlockId::from_bytes([1; 32]),
            transactions: &transactions,
        };
        let result = build(&mock(), &network.context(1), &block);
        assert!(matches!(
            result,
            Err(GenesisError::State(StateError::Invariant(_)))
        ));
    }
}
