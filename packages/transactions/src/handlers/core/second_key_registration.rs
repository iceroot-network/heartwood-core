//! 7.2 `SECOND_KEY_REGISTER` (1 / 1): the rule (group ID2-L), `docs/spec/operations.md` section 7.2.
//!
//! SK-1 the sender is not a multisig account (`multisig_account`). SK-2 it has no second key
//! (`second_key_exists`). SK-3 the key is not the account key, the carried key included
//! (`key_equals_account_key`). SK-4 the key meets the second-key row of the key table
//! (`key_is_validator_key`, `key_in_use`). SK-5 stage 5: the proof verifies under the new key with
//! role 1 (`bad_proof`). Effects: the account has a second key; the key index gains `(second,
//! sender)` and `(proven, sender)`.

use heartwood_crypto::transactions::types::SecondKey;
use heartwood_state::Ledger;
use heartwood_state::accounts::AuthRecord;
use heartwood_state::errors::StateError;
use heartwood_state::key_index::{Membership, MembershipRole};

use crate::errors::TxError;
use crate::handlers::keys::{proof::verify_proven_key, rules::check_second_key};
use crate::handlers::{OperationRule, TxEnv};

/// The rule of `SecondKey`.
#[derive(Debug, Clone, Copy)]
pub struct SecondKeyRule;

impl OperationRule for SecondKeyRule {
    type Body = SecondKey;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &SecondKey) -> Result<(), TxError> {
        check_second_key(
            ledger.account(&env.sender),
            ledger.key_index(),
            env.carried_key,
            &body.key.key,
        )
    }

    fn verify_embedded(env: &TxEnv<'_>, _ledger: &Ledger, body: &SecondKey) -> Result<(), TxError> {
        // SK-5.
        verify_proven_key(env, SecondKey::PROOF_ROLE, &body.key)
    }

    fn effects(env: &TxEnv<'_>, ledger: &mut Ledger, body: &SecondKey) -> Result<(), TxError> {
        let sender = env.sender;
        let second = body.key.key.clone();
        ledger.modify_account(sender, |account| {
            // The common effects bound the carried key of a first transaction before this runs.
            let first = account
                .auth()
                .account_key()
                .cloned()
                .ok_or(StateError::Invariant(
                    "a second key is registered for an account with no account key",
                ))?;
            account.set_auth(AuthRecord::KeyAndSecond {
                account: first,
                second: second.clone(),
            });
            Ok(())
        })?;
        let id = body.key.key.key_id();
        for role in [MembershipRole::Second, MembershipRole::Proven] {
            ledger.add_membership(id, Membership::new(role, sender))?;
        }
        Ok(())
    }
}
