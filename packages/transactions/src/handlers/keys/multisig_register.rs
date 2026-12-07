//! 7.10 `MULTISIG_REGISTER` (2 / 5): the rule (group ID2-L), `docs/spec/operations.md` section 7.10.
//!
//! MS-1 no member is the sender's current account key or second key, or the carried key
//! (`key_equals_account_key`). MS-2 no member is a validator key on record, and none is the current
//! account key or second key of another account (`key_is_validator_key`, `key_in_use`). Members carry
//! no proof. Effects: the account keeps its address and becomes a multisig account with the members
//! in body order, replacing its keys or its earlier record; the index drops only this account's
//! `account`, `second` and `member` memberships and gains `(member, sender)` for each member.

use heartwood_crypto::transactions::types::MultisigRegistration;
use heartwood_primitives::KeyId;
use heartwood_state::Ledger;
use heartwood_state::accounts::AuthRecord;
use heartwood_state::errors::StateError;
use heartwood_state::key_index::{Membership, MembershipRole};

use super::rules::check_multisig;
use crate::errors::TxError;
use crate::handlers::{OperationRule, TxEnv};

/// The rule of `MultisigRegistration`.
#[derive(Debug, Clone, Copy)]
pub struct MultisigRegisterRule;

impl OperationRule for MultisigRegisterRule {
    type Body = MultisigRegistration;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &MultisigRegistration) -> Result<(), TxError> {
        check_multisig(
            ledger.account(&env.sender),
            ledger.key_index(),
            env.carried_key,
            body,
        )
    }

    fn effects(
        env: &TxEnv<'_>,
        ledger: &mut Ledger,
        body: &MultisigRegistration,
    ) -> Result<(), TxError> {
        let sender = env.sender;
        let earlier = ledger.modify_account(sender, |account| {
            let earlier = account.auth().clone();
            account.set_auth(AuthRecord::Multisig {
                threshold: body.threshold,
                members: body.members.clone(),
            });
            Ok(earlier)
        })?;
        // The earlier memberships of this account go first, so that a member kept from an earlier
        // record is added again below. Another account's membership of the same key is untouched.
        let dropped: Vec<(KeyId, MembershipRole)> = match &earlier {
            AuthRecord::None => Vec::new(),
            AuthRecord::Key(key) => vec![(key.key_id(), MembershipRole::Account)],
            AuthRecord::KeyAndSecond { account, second } => vec![
                (account.key_id(), MembershipRole::Account),
                (second.key_id(), MembershipRole::Second),
            ],
            AuthRecord::Multisig { members, .. } => members
                .iter()
                .map(|member| (member.key_id(), MembershipRole::Member))
                .collect(),
        };
        for (id, role) in dropped {
            let removed = ledger.remove_membership(id, &Membership::new(role, sender))?;
            if !removed {
                return Err(StateError::Invariant("a converted key lacks its membership").into());
            }
        }
        for member in &body.members {
            ledger.add_membership(
                member.key_id(),
                Membership::new(MembershipRole::Member, sender),
            )?;
        }
        Ok(())
    }
}
