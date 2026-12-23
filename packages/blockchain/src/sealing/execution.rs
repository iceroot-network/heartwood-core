//! Staged replay of the historical prefix. No live caller can select this handler.
use std::cell::RefCell;
use std::collections::BTreeSet;

use heartwood_crypto::transactions::TxRules;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::utils::fee_floor::minimum_fee_of;
use heartwood_state::accounts::AuthRecord;
use heartwood_state::{ApplyContext, BlockScope, Ledger, Refusal, StateError, TransactionHandlers};
use heartwood_transactions::handlers::{registry, transaction};
use heartwood_transactions::{Handlers, TxError};

use super::{Tx, authority, project};
const ENTRY: usize = 6 + heartwood_crypto::transactions::codec::WITNESS_SIGNATURE_LEN;

/// The header only commits the sum. Keep every reachable sum, never choose a
/// signer allocation from a hint. Each extra v1 entry adds the same 3315 bytes,
/// hence at most 1 + count * max_entries distinct sums.
struct Sizes {
    remaining: usize,
    target: usize,
    reachable: BTreeSet<usize>,
}

impl Sizes {
    fn add(&mut self, lengths: &[usize]) -> Result<(), TxError> {
        let remaining = self
            .remaining
            .checked_sub(1)
            .ok_or(StateError::Invariant("unexpected historical row"))?;
        let mut next = BTreeSet::new();
        for sum in &self.reachable {
            for len in lengths {
                if let Some(n) = sum.checked_add(*len).filter(|n| *n <= self.target) {
                    next.insert(n);
                }
            }
        }
        if next.is_empty() || (remaining == 0 && !next.contains(&self.target)) {
            return Err(StateError::Invariant("impossible historical payload_length").into());
        }
        self.reachable = next;
        self.remaining = remaining;
        Ok(())
    }
}

pub struct Historical<'a> {
    rules: &'a TxRules,
    sizes: RefCell<Sizes>,
}

impl<'a> Historical<'a> {
    pub fn new(rules: &'a TxRules, count: usize, payload: u32) -> Result<Self, &'static str> {
        if count == 0 && payload != 0 {
            return Err("nonempty payload without transactions");
        }
        Ok(Self {
            rules,
            sizes: RefCell::new(Sizes {
                remaining: count,
                target: usize::try_from(payload).map_err(|_| "payload length")?,
                reachable: BTreeSet::from([0]),
            }),
        })
    }

    fn admissible(&self, ctx: &ApplyContext<'_>, ledger: &Ledger, tx: &Tx) -> Result<u8, TxError> {
        let env = transaction::env_of(ctx, tx)?;
        let auth = ledger
            .account(&env.sender)
            .map_or(&AuthRecord::None, |a| a.auth());
        let (low, high) = match (auth, env.carried_key) {
            (AuthRecord::None, Some(_)) if env.nonce == 1 => (1, 1),
            (AuthRecord::Key(_), None) => (1, 1),
            (AuthRecord::KeyAndSecond { .. }, None) => (2, 2),
            (AuthRecord::Multisig { threshold, members }, None) => (
                *threshold,
                u8::try_from(members.len()).map_err(|_| Refusal::WitnessMembers)?,
            ),
            _ => return Err(Refusal::BadNonce.into()),
        };
        let mut lengths = Vec::new();
        let mut example = None;
        let u = tx.unsigned();
        let base = tx
            .unsigned_bytes()
            .len()
            .saturating_add(1)
            .saturating_add(env.carried_key.map_or(0, |k| k.as_bytes().len()));
        for k in low..=high.min(self.rules.max_witness_entries) {
            let length = base.saturating_add(ENTRY.saturating_mul(usize::from(k)));
            let signatures = usize::from(k).saturating_add(u.operation.body_signature_count());
            if length <= self.rules.max_transaction_bytes
                && minimum_fee_of(&u.operation, length, signatures, ctx.height, ctx.params)?
                    <= u.fee
            {
                lengths.push(length);
                example.get_or_insert(k);
            }
        }
        let k = example.ok_or(Refusal::FeeTooLow)?;
        self.sizes.borrow_mut().add(&lengths)?;
        Ok(k)
    }
}

impl TransactionHandlers for Historical<'_> {
    type Error = TxError;

    fn apply(
        &self,
        ctx: &ApplyContext<'_>,
        ledger: &mut Ledger,
        tx: &Tx,
        scope: &mut BlockScope<'_>,
    ) -> Result<(), TxError> {
        let op = &tx.unsigned().operation;
        if authority(op.kind()) || matches!(op, Operation::Evidence(_)) {
            self.sizes.borrow_mut().add(&[tx.len()])?;
            return Handlers.apply(ctx, ledger, tx, scope);
        }
        if ctx.in_genesis() || matches!(op, Operation::GenesisIssue(_)) {
            return Err(Refusal::GenesisOnly.into());
        }
        // These operations read U and the carried key. Only the base fee test
        // reads a shape. Run it at a feasible count and check the aggregate above.
        let k = self.admissible(ctx, ledger, tx)?;
        let sized;
        let tx = if k == 1 {
            tx
        } else {
            sized = project(tx.unsigned_bytes(), &[], k, self.rules)
                .map_err(|_| StateError::Invariant("invalid historical shape"))?;
            &sized
        };
        let env = transaction::env_of(ctx, tx)?;
        transaction::check_pause(scope.pause, op)?;
        registry::check(&env, ledger, op)?;
        transaction::check_base(&env, ledger, registry::root_moved(op)?)?;
        registry::verify_embedded(&env, ledger, op)?;
        transaction::apply_common_effects(&env, ledger)?;
        registry::effects(&env, ledger, op)
    }
}

#[test]
fn aggregate_must_be_reachable() {
    let rules = TxRules::default();
    let choices = [3 * ENTRY, 4 * ENTRY];
    for total in [7 * ENTRY, 7 * ENTRY + 1, 9 * ENTRY] {
        let replay = Historical::new(&rules, 2, u32::try_from(total).unwrap()).unwrap();
        replay.sizes.borrow_mut().add(&choices).unwrap();
        assert_eq!(
            replay.sizes.borrow_mut().add(&choices).is_ok(),
            total == 7 * ENTRY
        );
    }
    assert!(Historical::new(&rules, 0, 1).is_err());
}
