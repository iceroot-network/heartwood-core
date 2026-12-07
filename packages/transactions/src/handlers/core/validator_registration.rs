//! 7.3 `VALIDATOR_REGISTER` (1 / 2): the rule (group ID2-E), `docs/spec/operations.md` section 7.3.
//!
//! VR-1 the sender is not a validator (`already_validator`). VR-2 a name is given exactly when none
//! is held (`name_given_but_held`, `name_missing`). VR-3 a new name follows `names.md`
//! (`name_forbidden_substring`, `name_reserved`, `name_banned`, `name_taken`). VR-4 the sender has no
//! active vote (`has_active_vote`). VR-5 the two key ids differ (`duplicate_key`). VR-6 the consensus
//! key and the node key meet their rows (`key_in_use`). VR-7 stage 5: the consensus proof, then the
//! node proof, verify with the role of their slot (`bad_proof`). Surcharge 250 ROOT is in the fee
//! floor. Effects: the sender becomes a validator, active, with both keys at the registration height
//! and no pending key and no terms; the new name is registered; `ever_validator` becomes 1; the key
//! index gains `(consensus, sender)` and `(node, sender)`.
//!
//! [`check_registration`] is the state rule on plain records, so that it can be judged without a
//! ledger. The proofs are read only in stage 5 (`verify_proven_key`).

use heartwood_crypto::Params;
use heartwood_crypto::transactions::types::ValidatorRegistration;
use heartwood_primitives::{Address, AnyPublicKey, KeyRole, Name};
use heartwood_state::accounts::Account;
use heartwood_state::key_index::{Introduction, KeyIndex, Membership, MembershipRole};
use heartwood_state::names::{NameRegistry, name_rules};
use heartwood_state::validators::{ValidatorRecord, ValidatorSet};
use heartwood_state::{Ledger, Refusal, StateError};

use crate::errors::TxError;
use crate::handlers::keys::proof::verify_proven_key;
use crate::handlers::{OperationRule, TxEnv};

/// The rule of `ValidatorRegistration`.
#[derive(Debug, Clone, Copy)]
pub struct ValidatorRegistrationRule;

/// What the state rules of a registration read.
#[derive(Debug, Clone, Copy)]
pub struct RegistrationView<'a> {
    /// The sender.
    pub sender: &'a Address,
    /// The sender's account, `None` while it does not exist.
    pub account: Option<&'a Account>,
    /// The validators.
    pub validators: &'a ValidatorSet,
    /// The names.
    pub names: &'a NameRegistry,
    /// The key index.
    pub key_index: &'a KeyIndex,
    /// The milestone in force (it names the list version of the name rules).
    pub params: &'a Params,
    /// Whether the block is the genesis block (the substring rule of `names.md` is lifted).
    pub in_genesis: bool,
    /// The account key the transaction carries (nonce 1).
    pub carried: Option<&'a AnyPublicKey>,
}

impl<'a> RegistrationView<'a> {
    fn of(env: &'a TxEnv<'a>, ledger: &'a Ledger) -> RegistrationView<'a> {
        RegistrationView {
            sender: &env.sender,
            account: ledger.account(&env.sender),
            validators: ledger.validators(),
            names: ledger.names(),
            key_index: ledger.key_index(),
            params: env.ctx.params,
            in_genesis: env.ctx.in_genesis(),
            carried: env.carried_key,
        }
    }
}

/// The state rules VR-1 to VR-6, in that order, for a registration of `name` (`None`: use the name
/// the account holds) with the keys `consensus` and `node`.
pub fn check_registration(
    view: &RegistrationView<'_>,
    name: Option<&str>,
    consensus: &AnyPublicKey,
    node: &AnyPublicKey,
) -> Result<(), TxError> {
    // VR-1.
    if view.validators.get(view.sender).is_some() {
        return Err(Refusal::AlreadyValidator.into());
    }
    // VR-2.
    let held = view.account.and_then(Account::name).is_some();
    match (name.is_some(), held) {
        (true, true) => return Err(Refusal::NameGivenButHeld.into()),
        (false, false) => return Err(Refusal::NameMissing.into()),
        _ => {}
    }
    // VR-3.
    if let Some(text) = name {
        let name = parse_name(text)?;
        let rules = name_rules(view.params)?;
        view.names.check_new_name(&name, &rules, view.in_genesis)?;
    }
    // VR-4.
    if view.account.and_then(Account::vote).is_some() {
        return Err(Refusal::HasActiveVote.into());
    }
    // VR-5.
    let consensus_id = consensus.key_id();
    let node_id = node.key_id();
    if consensus_id == node_id {
        return Err(Refusal::DuplicateKey.into());
    }
    // VR-6: the consensus key first, then the node key.
    let carried = view.carried.map(AnyPublicKey::key_id);
    view.key_index
        .check_introduction(&consensus_id, &Introduction::ConsensusKey { carried })?;
    view.key_index
        .check_introduction(&node_id, &Introduction::NodeKey { carried })?;
    Ok(())
}

/// A name that reached a rule has passed the decoder; a malformed one is a caller's error.
fn parse_name(text: &str) -> Result<Name, StateError> {
    Name::new(text).map_err(|_| StateError::Invariant("a registration carries a malformed name"))
}

impl OperationRule for ValidatorRegistrationRule {
    type Body = ValidatorRegistration;

    fn check(
        env: &TxEnv<'_>,
        ledger: &Ledger,
        body: &ValidatorRegistration,
    ) -> Result<(), TxError> {
        check_registration(
            &RegistrationView::of(env, ledger),
            body.name.as_deref(),
            &body.consensus.key,
            &body.node.key,
        )
    }

    fn verify_embedded(
        env: &TxEnv<'_>,
        _ledger: &Ledger,
        body: &ValidatorRegistration,
    ) -> Result<(), TxError> {
        // VR-7: the consensus proof, then the node proof.
        verify_proven_key(env, KeyRole::Consensus, &body.consensus)?;
        verify_proven_key(env, KeyRole::Node, &body.node)
    }

    fn effects(
        env: &TxEnv<'_>,
        ledger: &mut Ledger,
        body: &ValidatorRegistration,
    ) -> Result<(), TxError> {
        let height = env.ctx.height;
        let sender = env.sender;
        let name = match body.name.as_deref() {
            Some(text) => {
                let name = parse_name(text)?;
                ledger.register_name(name.clone(), sender, height)?;
                name
            }
            None => ledger
                .account(&sender)
                .and_then(Account::name)
                .cloned()
                .ok_or(StateError::Invariant(
                    "a registration without a name found none",
                ))?,
        };
        ledger.modify_account(sender, |account| {
            account.mark_validator();
            Ok(())
        })?;
        ledger.insert_validator(ValidatorRecord::registered_at(
            sender,
            name,
            body.consensus.key.clone(),
            body.node.key.clone(),
            height,
        ))?;
        ledger.add_membership(
            body.consensus.key.key_id(),
            Membership::new(MembershipRole::Consensus, sender),
        )?;
        ledger.add_membership(
            body.node.key.key_id(),
            Membership::new(MembershipRole::Node, sender),
        )?;
        Ok(())
    }
}
