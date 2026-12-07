//! 7.13 `SHARE_DECLARE` (4 / 2): the rule (group ID2-E), `docs/spec/operations.md` section 7.13.
//!
//! SD-1 the sender is a validator whatever its status (`not_validator`). Effects: the validator
//! record stores the share, the interval, the payout and the block's height, replacing any earlier
//! terms. Consensus pays nothing.

use heartwood_crypto::transactions::types::ShareTerms as BodyTerms;
use heartwood_primitives::Address;
use heartwood_state::validators::{ShareTerms, ValidatorSet};
use heartwood_state::{Ledger, Refusal};

use crate::errors::TxError;
use crate::handlers::{OperationRule, TxEnv};

/// The rule of `ShareTerms`.
#[derive(Debug, Clone, Copy)]
pub struct ShareDeclareRule;

/// The state rule SD-1 for the sender `sender`.
pub fn check_share_declare(validators: &ValidatorSet, sender: &Address) -> Result<(), TxError> {
    if validators.get(sender).is_none() {
        return Err(Refusal::NotValidator.into());
    }
    Ok(())
}

/// The terms that the validator record stores, set at `height`.
pub fn stored_terms(body: &BodyTerms, height: u32) -> ShareTerms {
    ShareTerms {
        share_bp: body.share_basis_points,
        interval_days: body.interval_days,
        payout: Address::from_bytes(body.payout),
        changed_at: height,
    }
}

impl OperationRule for ShareDeclareRule {
    type Body = BodyTerms;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, _body: &BodyTerms) -> Result<(), TxError> {
        check_share_declare(ledger.validators(), &env.sender)
    }

    fn effects(env: &TxEnv<'_>, ledger: &mut Ledger, body: &BodyTerms) -> Result<(), TxError> {
        let terms = stored_terms(body, env.ctx.height);
        ledger.modify_validator(env.sender, |record| {
            record.terms = Some(terms);
            Ok(())
        })?;
        Ok(())
    }
}
