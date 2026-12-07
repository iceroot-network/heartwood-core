//! A sender's view: the confirmed state with the sender's pending transactions applied in nonce
//! order, which is the state the sender's next transaction is judged in.
//!
//! The confirmed ledger is lent to the pool for the length of one call, and nothing is copied: a
//! view is built in place inside an undo scope of the lent ledger and undone by restoring the
//! scope's log, so the ledger equals the confirmed one again before the next sender is judged. A
//! sender with nothing pending is judged on the ledger as it stands. The holder of the ledger
//! wraps the whole call in a scope of its own (`State::with_scratch`), which makes good whatever
//! a failed restore here could have left.

use heartwood_crypto::transactions::TransactionId;
use heartwood_state::{ApplyContext, Ledger};
use heartwood_transactions::errors::TxError;
use heartwood_transactions::pool_query::{SlotBounds, apply_unsigned};

use crate::index::Pooled;

/// Why a view could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ViewError {
    /// A pending transaction no longer applies to the state it is judged in: a clean-up will
    /// remove it. The code is the refusal's (`unlock_not_in_future`, `htlc_expired`, `bad_nonce`,
    /// ...), `"internal_error"` for a verdict that is not a refusal.
    Stale(TransactionId, &'static str),
    /// A scope could not be restored: the lent ledger is not trusted for the rest of the call.
    Poisoned,
}

/// The lent ledger.
pub(crate) struct Views<'c> {
    ledger: &'c mut Ledger,
    poisoned: bool,
}

impl<'c> Views<'c> {
    pub(crate) fn new(ledger: &'c mut Ledger) -> Views<'c> {
        Views {
            ledger,
            poisoned: false,
        }
    }

    /// The confirmed ledger, as it stands between two views; `None` once a restore has failed.
    pub(crate) fn confirmed(&self) -> Option<&Ledger> {
        (!self.poisoned).then_some(&*self.ledger)
    }

    /// Run `judge` on the view of the sender whose pending transactions are `pending` (nonce
    /// order): on the confirmed ledger when there are none, else on the ledger with the pending
    /// transactions applied inside a scope that is restored afterwards.
    pub(crate) fn with_pending<R>(
        &mut self,
        ctx: &ApplyContext<'_>,
        slots: SlotBounds,
        pending: &[&Pooled],
        judge: impl FnOnce(&Ledger) -> R,
    ) -> Result<R, ViewError> {
        if self.poisoned {
            return Err(ViewError::Poisoned);
        }
        if pending.is_empty() {
            return Ok(judge(self.ledger));
        }
        self.ledger.begin_scope();
        for entry in pending {
            // Each pending transaction applies under the context of its own rule: the slot of a
            // time-locked transaction is the slot its rule is judged at.
            let own = slots.context(ctx, &entry.tx.unsigned().operation);
            if let Err(error) = apply_unsigned(&own, self.ledger, &entry.tx) {
                return self.put_back(Err(ViewError::Stale(entry.id(), code_of(&error))));
            }
        }
        let verdict = judge(self.ledger);
        self.put_back(Ok(verdict))
    }

    /// Run `walk` on the ledger inside a scope that is restored afterwards: the collation applies
    /// a whole block's transactions to it.
    pub(crate) fn scoped<R>(
        &mut self,
        walk: impl FnOnce(&mut Ledger) -> R,
    ) -> Result<R, ViewError> {
        if self.poisoned {
            return Err(ViewError::Poisoned);
        }
        self.ledger.begin_scope();
        let result = walk(self.ledger);
        self.put_back(Ok(result))
    }

    /// Close the scope and restore its log; a restore that fails poisons the views.
    fn put_back<R>(&mut self, result: Result<R, ViewError>) -> Result<R, ViewError> {
        let log = self.ledger.end_scope();
        if self.ledger.restore(&log).is_err() {
            self.poisoned = true;
            return Err(ViewError::Poisoned);
        }
        result
    }
}

/// The stable code of a verdict that stopped a pending transaction, for the log of evictions.
fn code_of(error: &TxError) -> &'static str {
    error.code().unwrap_or(match error {
        TxError::Unjudged => "verifier_unavailable",
        _ => "internal_error",
    })
}
