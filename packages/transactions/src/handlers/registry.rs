//! From a decoded operation to its rule, and the implementation of `TransactionHandlers`.
//!
//! Integrator-owned. [`Handlers`] is the one implementation the state is compiled with. The asset
//! group's rules are in their own files.

use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::Amount;
use heartwood_state::{ApplyContext, BlockScope, Ledger, StateError, TransactionHandlers};

use super::assets::{
    authority::{
        AuthorityAcceptRule, AuthorityCancelRule, AuthorityProposeRule, AuthorityRenounceRule,
    },
    create::AssetCreateRule,
    exit::AssetExitRule,
    metadata::AssetMetadataUpdateRule,
};
use super::core::{
    second_key_registration::SecondKeyRule, transfer::TransferRule,
    validator_registration::ValidatorRegistrationRule,
    validator_resignation::ValidatorResignationRule, validator_update::ValidatorUpdateRule,
};
use super::escrow::{
    htlc::{HtlcClaimRule, HtlcLockRule, HtlcRefundRule},
    time_lock::{TimeLockClaimRule, TimeLockTransferRule},
};
use super::genesis_issue::GenesisIssueRule;
use super::group2::{burn::BurnRule, vote::VoteRule};
use super::keys::{key_rotate::KeyRotateRule, multisig_register::MultisigRegisterRule};
use super::names::{claim::NameClaimRule, register::NameRegisterRule};
use super::share_declare::ShareDeclareRule;
use super::swap::SwapRule;
use super::{OperationRule, TxEnv, transaction};
use crate::errors::TxError;

/// The transaction rules of Heartwood Core.
#[derive(Debug, Clone, Copy, Default)]
pub struct Handlers;

impl TransactionHandlers for Handlers {
    type Error = TxError;

    fn apply(
        &self,
        ctx: &ApplyContext<'_>,
        ledger: &mut Ledger,
        transaction: &Transaction<Operation>,
        block: &mut BlockScope<'_>,
    ) -> Result<(), TxError> {
        transaction::apply_in_block(ctx, ledger, transaction, block)
    }
}

/// Run `$call` with `$rule` naming the rule type of the operation and `$body` its body.
macro_rules! on_rule {
    ($operation:expr, |$rule:ident, $body:ident| $call:expr) => {
        match $operation {
            // The evidence transaction is judged by the driver itself (it has no sender and no
            // stage 2 or 4); no operation rule is reached for it.
            Operation::Evidence(_) => Err(TxError::State(StateError::Invariant(
                "an EVIDENCE transaction reached an operation rule",
            ))),
            Operation::GenesisIssue($body) => {
                type $rule = GenesisIssueRule;
                $call
            }
            Operation::SecondKeyRegister($body) => {
                type $rule = SecondKeyRule;
                $call
            }
            Operation::ValidatorRegister($body) => {
                type $rule = ValidatorRegistrationRule;
                $call
            }
            Operation::Transfer($body) => {
                type $rule = TransferRule;
                $call
            }
            Operation::ValidatorResign($body) => {
                type $rule = ValidatorResignationRule;
                $call
            }
            Operation::Burn($body) => {
                type $rule = BurnRule;
                $call
            }
            Operation::Vote($body) => {
                type $rule = VoteRule;
                $call
            }
            Operation::KeyRotate($body) => {
                type $rule = KeyRotateRule;
                $call
            }
            Operation::ValidatorUpdate($body) => {
                type $rule = ValidatorUpdateRule;
                $call
            }
            Operation::MultisigRegister($body) => {
                type $rule = MultisigRegisterRule;
                $call
            }
            Operation::NameRegister($body) => {
                type $rule = NameRegisterRule;
                $call
            }
            Operation::NameClaim($body) => {
                type $rule = NameClaimRule;
                $call
            }
            Operation::ShareDeclare($body) => {
                type $rule = ShareDeclareRule;
                $call
            }
            // The asset group's rules. No decoded transaction reaches one while its feature switch
            // is off.
            Operation::AssetCreate($body) => {
                type $rule = AssetCreateRule;
                $call
            }
            Operation::AssetMetadataUpdate($body) => {
                type $rule = AssetMetadataUpdateRule;
                $call
            }
            Operation::AuthorityPropose($body) => {
                type $rule = AuthorityProposeRule;
                $call
            }
            Operation::AuthorityAccept($body) => {
                type $rule = AuthorityAcceptRule;
                $call
            }
            Operation::AuthorityCancel($body) => {
                type $rule = AuthorityCancelRule;
                $call
            }
            Operation::AuthorityRenounce($body) => {
                type $rule = AuthorityRenounceRule;
                $call
            }
            Operation::TimeLockTransfer($body) => {
                type $rule = TimeLockTransferRule;
                $call
            }
            Operation::TimeLockClaim($body) => {
                type $rule = TimeLockClaimRule;
                $call
            }
            Operation::HtlcLock($body) => {
                type $rule = HtlcLockRule;
                $call
            }
            Operation::HtlcClaim($body) => {
                type $rule = HtlcClaimRule;
                $call
            }
            Operation::HtlcRefund($body) => {
                type $rule = HtlcRefundRule;
                $call
            }
            Operation::Swap($body) => {
                type $rule = SwapRule;
                $call
            }
            Operation::AssetExit($body) => {
                type $rule = AssetExitRule;
                $call
            }
        }
    };
}

/// Stage 3 of the operation `operation`.
pub fn check(env: &TxEnv<'_>, ledger: &Ledger, operation: &Operation) -> Result<(), TxError> {
    on_rule!(operation, |Rule, body| Rule::check(env, ledger, body))
}

/// What `operation` moves in ROOT.
pub fn root_moved(operation: &Operation) -> Result<Amount, TxError> {
    on_rule!(operation, |Rule, body| Rule::root_moved(body))
}

/// Stage 5 of the operation `operation`.
pub fn verify_embedded(
    env: &TxEnv<'_>,
    ledger: &Ledger,
    operation: &Operation,
) -> Result<(), TxError> {
    on_rule!(operation, |Rule, body| Rule::verify_embedded(
        env, ledger, body
    ))
}

/// The own effects of the operation `operation`.
pub fn effects(env: &TxEnv<'_>, ledger: &mut Ledger, operation: &Operation) -> Result<(), TxError> {
    on_rule!(operation, |Rule, body| Rule::effects(env, ledger, body))
}
