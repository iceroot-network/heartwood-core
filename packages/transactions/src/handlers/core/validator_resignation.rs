//! 7.5 `VALIDATOR_RESIGN` (1 / 7): the rule (group ID2-E), `docs/spec/operations.md` section 7.5.
//!
//! RS-1 the sender is a validator (`not_validator`). RS-2 by status and kind
//! (`already_permanently_resigned`, `resignation_irrevocable`, `already_temporarily_resigned`,
//! `revoke_too_early` against `validator.revokeDelay`, `not_resigned`). RS-3 an active sender's
//! resignation leaves at least `activeValidators` active validators (`too_few_validators`). Fee floor
//! 0. Effects: the status changes at once and every kind records the block's height in `resigned`.

use heartwood_crypto::transactions::types::ResignKind;
use heartwood_state::validators::{ValidatorRecord, ValidatorSet, ValidatorStatus};
use heartwood_state::{Ledger, Refusal, StateError};

use crate::errors::TxError;
use crate::handlers::{OperationRule, TxEnv};

/// The rule of `ResignKind`.
#[derive(Debug, Clone, Copy)]
pub struct ValidatorResignationRule;

/// The state rules RS-1 to RS-3, in that order, for the `kind` of resignation that the validator
/// `record` (`None`: the sender is not one) sends in the block at `height`. `validators` gives the
/// number of active validators, `active_validators` is the milestone's seat count and
/// `revoke_delay` its `validator.revokeDelay`; the two numbers are read only where a rule needs
/// them.
pub fn check_resignation(
    record: Option<&ValidatorRecord>,
    validators: &ValidatorSet,
    height: u32,
    kind: ResignKind,
    active_validators: impl FnOnce() -> Result<u8, StateError>,
    revoke_delay: impl FnOnce() -> Result<u32, StateError>,
) -> Result<(), TxError> {
    // RS-1.
    let record = record.ok_or(Refusal::NotValidator)?;
    // RS-2 and RS-3.
    match (record.status, kind) {
        (ValidatorStatus::ResignedPermanently, ResignKind::Permanent) => {
            Err(Refusal::AlreadyPermanentlyResigned.into())
        }
        (ValidatorStatus::ResignedPermanently, _) => Err(Refusal::ResignationIrrevocable.into()),
        (ValidatorStatus::ResignedTemporarily, ResignKind::Temporary) => {
            Err(Refusal::AlreadyTemporarilyResigned.into())
        }
        (ValidatorStatus::ResignedTemporarily, ResignKind::Revoke) => {
            let since = height.saturating_sub(1).saturating_sub(record.resigned);
            if since < revoke_delay()? {
                Err(Refusal::RevokeTooEarly.into())
            } else {
                Ok(())
            }
        }
        // A temporary resignation made permanent leaves the count of active validators unchanged.
        (ValidatorStatus::ResignedTemporarily, ResignKind::Permanent) => Ok(()),
        (ValidatorStatus::Active, ResignKind::Revoke) => Err(Refusal::NotResigned.into()),
        (ValidatorStatus::Active, ResignKind::Temporary | ResignKind::Permanent) => {
            let active = validators.count_with_status(ValidatorStatus::Active);
            if active.saturating_sub(1) < usize::from(active_validators()?) {
                Err(Refusal::TooFewValidators.into())
            } else {
                Ok(())
            }
        }
    }
}

/// The status that `kind` gives.
pub const fn status_after(kind: ResignKind) -> ValidatorStatus {
    match kind {
        ResignKind::Temporary => ValidatorStatus::ResignedTemporarily,
        ResignKind::Permanent => ValidatorStatus::ResignedPermanently,
        ResignKind::Revoke => ValidatorStatus::Active,
    }
}

impl OperationRule for ValidatorResignationRule {
    type Body = ResignKind;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &ResignKind) -> Result<(), TxError> {
        let params = env.ctx.params;
        check_resignation(
            ledger.validators().get(&env.sender),
            ledger.validators(),
            env.ctx.height,
            *body,
            || {
                params
                    .active_validators
                    .ok_or(StateError::Invariant("activeValidators is unset"))
            },
            || {
                params
                    .revoke_delay
                    .ok_or(StateError::Invariant("validator.revokeDelay is unset"))
            },
        )
    }

    fn effects(env: &TxEnv<'_>, ledger: &mut Ledger, body: &ResignKind) -> Result<(), TxError> {
        let status = status_after(*body);
        let height = env.ctx.height;
        ledger.modify_validator(env.sender, |record| {
            record.status = status;
            record.resigned = height;
            Ok(())
        })?;
        Ok(())
    }
}
