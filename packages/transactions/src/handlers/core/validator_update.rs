//! 7.9 `VALIDATOR_UPDATE` (2 / 4): the rule (group ID2-E), `docs/spec/operations.md` section 7.9.
//!
//! VU-1 the sender is a validator whatever its status (`not_validator`). VU-2 the new key differs
//! from the current key in that role (`key_unchanged`). VU-3 it meets its row (`key_in_use`). VU-4
//! role 2: no consensus-key change is pending (`update_pending`). VU-5 stage 5: the proof verifies
//! with the body's role (`bad_proof`). Effects: the key index gains `(node, sender)` or `(consensus,
//! sender)` at once; a node key is replaced at once; a consensus key becomes pending and is enacted
//! at the round start of `round_state::enactment_round`.

use heartwood_crypto::transactions::types::ValidatorKeyUpdate;
use heartwood_primitives::{AnyPublicKey, KeyRole};
use heartwood_state::key_index::{Introduction, KeyIndex, Membership, MembershipRole};
use heartwood_state::round_state::enactment_round;
use heartwood_state::validators::{KeyRecord, ValidatorRecord};
use heartwood_state::{Ledger, Refusal, StateError};

use crate::errors::TxError;
use crate::handlers::keys::proof::verify_proven_key;
use crate::handlers::{OperationRule, TxEnv};

/// The rule of `ValidatorKeyUpdate`.
#[derive(Debug, Clone, Copy)]
pub struct ValidatorUpdateRule;

/// The state rules VU-1 to VU-4, in that order, for the update of the `role` key of the validator
/// `record` (`None`: the sender is not one) to `key`. `carried` is the account key the transaction
/// carries.
pub fn check_update(
    record: Option<&ValidatorRecord>,
    key_index: &KeyIndex,
    carried: Option<&AnyPublicKey>,
    role: KeyRole,
    key: &AnyPublicKey,
) -> Result<(), TxError> {
    // VU-1.
    let record = record.ok_or(Refusal::NotValidator)?;
    let id = key.key_id();
    let carried = carried.map(AnyPublicKey::key_id);
    let (current, introduction) = match role {
        KeyRole::Consensus => (
            record.keys.consensus.key_id(),
            Introduction::ConsensusKey { carried },
        ),
        KeyRole::Node => (record.keys.node.key_id(), Introduction::NodeKey { carried }),
        KeyRole::Account | KeyRole::Second => {
            return Err(StateError::Invariant("a validator update carries role 0 or 1").into());
        }
    };
    // VU-2.
    if id == current {
        return Err(Refusal::KeyUnchanged.into());
    }
    // VU-3.
    key_index.check_introduction(&id, &introduction)?;
    // VU-4.
    if role == KeyRole::Consensus && record.keys.pending_consensus.is_some() {
        return Err(Refusal::UpdatePending.into());
    }
    Ok(())
}

impl OperationRule for ValidatorUpdateRule {
    type Body = ValidatorKeyUpdate;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &ValidatorKeyUpdate) -> Result<(), TxError> {
        check_update(
            ledger.validators().get(&env.sender),
            ledger.key_index(),
            env.carried_key,
            body.role,
            &body.key.key,
        )
    }

    fn verify_embedded(
        env: &TxEnv<'_>,
        _ledger: &Ledger,
        body: &ValidatorKeyUpdate,
    ) -> Result<(), TxError> {
        verify_proven_key(env, body.role, &body.key)
    }

    fn effects(
        env: &TxEnv<'_>,
        ledger: &mut Ledger,
        body: &ValidatorKeyUpdate,
    ) -> Result<(), TxError> {
        let height = env.ctx.height;
        let record = KeyRecord {
            key: body.key.key.clone(),
            since: height,
        };
        let id = record.key_id();
        match body.role {
            KeyRole::Node => {
                ledger.modify_validator(env.sender, |validator| {
                    validator.keys.node = record;
                    Ok(())
                })?;
                ledger.add_membership(id, Membership::new(MembershipRole::Node, env.sender))?;
            }
            KeyRole::Consensus => {
                let seats = env
                    .ctx
                    .params
                    .active_validators
                    .ok_or(StateError::Invariant("activeValidators is unset"))?;
                let at_round = enactment_round(height, seats)?;
                ledger.modify_validator(env.sender, |validator| {
                    validator.keys.pending_consensus = Some((record, at_round));
                    Ok(())
                })?;
                ledger
                    .add_membership(id, Membership::new(MembershipRole::Consensus, env.sender))?;
            }
            KeyRole::Account | KeyRole::Second => {
                return Err(StateError::Invariant("a validator update carries role 0 or 1").into());
            }
        }
        Ok(())
    }
}
