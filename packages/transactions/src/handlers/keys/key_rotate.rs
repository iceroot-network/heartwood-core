//! 7.8 `KEY_ROTATE` (2 / 3): the rule (group ID2-L), `docs/spec/operations.md` section 7.8.
//!
//! KR-1 the sender is not a multisig account (`multisig_account`). KR-2 target 1 needs a second key
//! (`no_second_key`). KR-3 the new key differs from the one it replaces (`key_unchanged`). KR-4 it
//! differs from the account's other key (`key_equals_other_key`). KR-5 it meets the rotation row
//! (`key_is_validator_key`, `key_in_use`). KR-6 stage 5: the proof verifies under the new key with
//! role `target` (`bad_proof`). A first transaction (nonce 1) binds the carried key first, and the
//! rotation then replaces it. Effects: the target key is replaced at once and the key index changes
//! as the key table lists: the replaced key loses its `account` or `second` membership (its
//! `proven` membership, if it has one, stays), and the new key gains the same role and `proven`.

use heartwood_crypto::transactions::types::{KeyRotation, RotateTarget};
use heartwood_state::Ledger;
use heartwood_state::accounts::AuthRecord;
use heartwood_state::errors::StateError;
use heartwood_state::key_index::{Membership, MembershipRole};

use super::proof::verify_proven_key;
use super::rules::check_rotation;
use crate::errors::TxError;
use crate::handlers::{OperationRule, TxEnv};

/// The rule of `KeyRotation`.
#[derive(Debug, Clone, Copy)]
pub struct KeyRotateRule;

impl OperationRule for KeyRotateRule {
    type Body = KeyRotation;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &KeyRotation) -> Result<(), TxError> {
        check_rotation(
            ledger.account(&env.sender),
            ledger.key_index(),
            env.carried_key,
            body,
        )
    }

    fn verify_embedded(
        env: &TxEnv<'_>,
        _ledger: &Ledger,
        body: &KeyRotation,
    ) -> Result<(), TxError> {
        // KR-6.
        verify_proven_key(env, body.target.proof_role(), &body.key)
    }

    fn effects(env: &TxEnv<'_>, ledger: &mut Ledger, body: &KeyRotation) -> Result<(), TxError> {
        let sender = env.sender;
        let new = body.key.key.clone();
        let (role, replaced) = ledger.modify_account(sender, |account| {
            let (first, second) = (
                account.auth().account_key().cloned(),
                account.auth().second_key().cloned(),
            );
            let missing = StateError::Invariant("a rotation replaces a key the account lacks");
            let (role, replaced, record) = match (body.target, first, second) {
                (RotateTarget::Account, Some(old), None) => {
                    (MembershipRole::Account, old, AuthRecord::Key(new.clone()))
                }
                (RotateTarget::Account, Some(old), Some(second)) => (
                    MembershipRole::Account,
                    old,
                    AuthRecord::KeyAndSecond {
                        account: new.clone(),
                        second,
                    },
                ),
                (RotateTarget::Second, Some(first), Some(old)) => (
                    MembershipRole::Second,
                    old,
                    AuthRecord::KeyAndSecond {
                        account: first,
                        second: new.clone(),
                    },
                ),
                _ => return Err(missing),
            };
            account.set_auth(record);
            Ok((role, replaced))
        })?;
        let removed =
            ledger.remove_membership(replaced.key_id(), &Membership::new(role, sender))?;
        if !removed {
            return Err(StateError::Invariant("a replaced key lacks its membership").into());
        }
        let id = body.key.key.key_id();
        for role in [role, MembershipRole::Proven] {
            ledger.add_membership(id, Membership::new(role, sender))?;
        }
        Ok(())
    }
}
