//! 7.1 `GENESIS_ISSUE` (0 / 0): the rule (group ID2-L), `docs/spec/operations.md` section 7.1.
//!
//! GI-1 the block's height is 1 (`genesis_only`). GI-2 and GI-3, the order of recipients across
//! records and the supply sum, are the block-level judgement of
//! `heartwood_state::genesis::GenesisTracker`; the admissible types and the group order are its too.
//! Effects: each recipient's ROOT balance is credited (the account is created) and ROOT's `issued`
//! grows by the record's total. The transaction touches no sender account: no fee, no nonce, none of
//! the common effects of section 4.

use heartwood_crypto::transactions::types::GenesisIssue;
use heartwood_primitives::{Address, Amount, AssetId};
use heartwood_state::{Ledger, Refusal};

use crate::errors::TxError;
use crate::handlers::{OperationRule, TxEnv, sum_amounts};

/// The rule of `GenesisIssue`.
#[derive(Debug, Clone, Copy)]
pub struct GenesisIssueRule;

impl OperationRule for GenesisIssueRule {
    type Body = GenesisIssue;

    fn check(env: &TxEnv<'_>, _ledger: &Ledger, _body: &GenesisIssue) -> Result<(), TxError> {
        // GI-1.
        if !env.ctx.in_genesis() {
            return Err(Refusal::GenesisOnly.into());
        }
        Ok(())
    }

    fn effects(_env: &TxEnv<'_>, ledger: &mut Ledger, body: &GenesisIssue) -> Result<(), TxError> {
        let total = issued_total(body)?;
        for line in &body.lines {
            ledger.credit(
                Address::from_bytes(line.recipient),
                AssetId::ROOT,
                Amount::new(line.amount),
            )?;
        }
        ledger.record_issued(AssetId::ROOT, total)?;
        Ok(())
    }
}

/// The sum of the record's amounts in checked `u128` (`amount_overflow`).
pub fn issued_total(body: &GenesisIssue) -> Result<Amount, TxError> {
    sum_amounts(body.lines.iter().map(|line| line.amount))
}
