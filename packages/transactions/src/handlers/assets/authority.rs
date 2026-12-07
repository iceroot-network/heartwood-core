//! The four authority operations (3 / 2 to 3 / 5) and the helpers the rules of the asset layer
//! share (`docs/spec/assets.md` section 11).
//!
//! Every rule reads an asset's slot through one function, `slot_rule`: a slot that is `protocol`
//! gives `asset_has_no_authority`, one that is `renounced` gives `authority_renounced`, and only
//! then is the holder or the pending holder compared; an operation on ROOT therefore answers
//! `asset_has_no_authority`. The metadata update and the four authority operations use it. The
//! effects go through the state's own transitions, which refuse the same way and change nothing
//! when they do.

use heartwood_crypto::assets::{AuthorityPropose, AuthorityTarget};
use heartwood_crypto::managers::SeedbedFeatures;
use heartwood_primitives::{Address, AssetId};
use heartwood_state::Ledger;
use heartwood_state::Refusal;
use heartwood_state::assets::authority::{
    accept_holder, cancel_proposal, propose_holder, renounce_authority,
};
use heartwood_state::assets::record::AuthoritySlot;
use heartwood_state::assets::registry::AssetRegistry;
use heartwood_state::errors::StateError;

use crate::errors::TxError;
use crate::handlers::{OperationRule, TxEnv};

/// The first check of every rule of a feature of the asset release: the switch of the context's
/// milestone values is on. No decoded transaction of an inactive type reaches a rule, so this is a
/// guard with a typed answer (`operation_not_active`).
pub(crate) fn guard_with(
    env: &TxEnv<'_>,
    switch: fn(&SeedbedFeatures) -> bool,
) -> Result<(), TxError> {
    if switch(&env.ctx.params.seedbed_features()) {
        Ok(())
    } else {
        Err(Refusal::OperationNotActive.into())
    }
}

/// The guard of the rules of `seedbed.assets`.
pub(super) fn guard(env: &TxEnv<'_>) -> Result<(), TxError> {
    guard_with(env, |features| features.assets)
}

/// The registry of the asset layer. Where the switch is on the layer exists (the migration of the
/// activation block ran before the first transaction); a layer that is missing is an internal error.
pub(crate) fn registry(ledger: &Ledger) -> Result<&AssetRegistry, TxError> {
    ledger
        .assets()
        .ok_or_else(|| StateError::Invariant("the asset layer does not exist").into())
}

/// The asset authority's slot of `asset`: ROOT's is the protocol's, a native asset's is its
/// record's, an asset that is not registered is `asset_not_found`.
pub(crate) fn slot_of(ledger: &Ledger, asset: &AssetId) -> Result<AuthoritySlot, TxError> {
    registry(ledger)?
        .slot_of(asset)
        .ok_or_else(|| Refusal::AssetNotFound.into())
}

/// The shared rule of the slot: the holder and the pending holder of a `held` slot, the refusal of
/// the slot otherwise. Nothing is compared with an account here.
pub(super) fn slot_rule(slot: &AuthoritySlot) -> Result<(Address, Option<Address>), Refusal> {
    match slot {
        AuthoritySlot::Protocol => Err(Refusal::AssetHasNoAuthority),
        AuthoritySlot::Renounced => Err(Refusal::AuthorityRenounced),
        AuthoritySlot::Held { holder, pending } => Ok((*holder, *pending)),
    }
}

/// [`slot_rule`] with `sender` required to be the holder (`not_authority_holder`); the pending
/// holder of the slot.
pub(super) fn held_by(slot: &AuthoritySlot, sender: &Address) -> Result<Option<Address>, Refusal> {
    let (holder, pending) = slot_rule(slot)?;
    if holder == *sender {
        Ok(pending)
    } else {
        Err(Refusal::NotAuthorityHolder)
    }
}

/// Stage 3 of an authority operation of `sender` on `asset`: the guard, the registry, then `rule`
/// on the slot.
fn judge(
    env: &TxEnv<'_>,
    ledger: &Ledger,
    asset: &AssetId,
    rule: impl FnOnce(&AuthoritySlot, &Address) -> Result<(), Refusal>,
) -> Result<(), TxError> {
    guard(env)?;
    let slot = slot_of(ledger, asset)?;
    rule(&slot, &env.sender)?;
    Ok(())
}

/// The rule of `AUTHORITY_PROPOSE`.
#[derive(Debug, Clone, Copy)]
pub struct AuthorityProposeRule;

impl OperationRule for AuthorityProposeRule {
    type Body = AuthorityPropose;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &AuthorityPropose) -> Result<(), TxError> {
        judge(env, ledger, &body.asset, |slot, sender| {
            held_by(slot, sender)?;
            if body.holder == *sender {
                return Err(Refusal::ProposalToHolder);
            }
            Ok(())
        })
    }

    fn effects(
        env: &TxEnv<'_>,
        ledger: &mut Ledger,
        body: &AuthorityPropose,
    ) -> Result<(), TxError> {
        let (sender, holder) = (env.sender, body.holder);
        ledger.change_authority(&body.asset, body.role, |slot| {
            propose_holder(slot, &sender, holder)
        })?;
        Ok(())
    }
}

/// The rule of `AUTHORITY_ACCEPT`.
#[derive(Debug, Clone, Copy)]
pub struct AuthorityAcceptRule;

impl OperationRule for AuthorityAcceptRule {
    type Body = AuthorityTarget;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &AuthorityTarget) -> Result<(), TxError> {
        judge(env, ledger, &body.asset, |slot, sender| {
            let (_, pending) = slot_rule(slot)?;
            if pending == Some(*sender) {
                Ok(())
            } else {
                Err(Refusal::NotPendingHolder)
            }
        })
    }

    fn effects(
        env: &TxEnv<'_>,
        ledger: &mut Ledger,
        body: &AuthorityTarget,
    ) -> Result<(), TxError> {
        let sender = env.sender;
        ledger.change_authority(&body.asset, body.role, |slot| accept_holder(slot, &sender))?;
        Ok(())
    }
}

/// The rule of `AUTHORITY_CANCEL`.
#[derive(Debug, Clone, Copy)]
pub struct AuthorityCancelRule;

impl OperationRule for AuthorityCancelRule {
    type Body = AuthorityTarget;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &AuthorityTarget) -> Result<(), TxError> {
        judge(env, ledger, &body.asset, |slot, sender| {
            match held_by(slot, sender)? {
                Some(_) => Ok(()),
                None => Err(Refusal::NoPendingProposal),
            }
        })
    }

    fn effects(
        env: &TxEnv<'_>,
        ledger: &mut Ledger,
        body: &AuthorityTarget,
    ) -> Result<(), TxError> {
        let sender = env.sender;
        ledger.change_authority(&body.asset, body.role, |slot| {
            cancel_proposal(slot, &sender)
        })?;
        Ok(())
    }
}

/// The rule of `AUTHORITY_RENOUNCE`.
#[derive(Debug, Clone, Copy)]
pub struct AuthorityRenounceRule;

impl OperationRule for AuthorityRenounceRule {
    type Body = AuthorityTarget;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &AuthorityTarget) -> Result<(), TxError> {
        judge(env, ledger, &body.asset, |slot, sender| {
            held_by(slot, sender).map(drop)
        })
    }

    fn effects(
        env: &TxEnv<'_>,
        ledger: &mut Ledger,
        body: &AuthorityTarget,
    ) -> Result<(), TxError> {
        let sender = env.sender;
        ledger.change_authority(&body.asset, body.role, |slot| {
            renounce_authority(slot, &sender)
        })?;
        Ok(())
    }
}
