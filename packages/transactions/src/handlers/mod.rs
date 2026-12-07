//! The handlers: one rule per operation and the staged judgement that drives them.
//!
//! Handler layout (each handler lives in its own module; only the
//! integrator edits a `mod.rs` or this file):
//!
//! | File | Group |
//! |---|---|
//! | [`transaction`] (the stages), `../errors.rs` | ID2-F |
//! | `core/validator_registration.rs`, `core/validator_resignation.rs`, `core/validator_update.rs`, [`share_declare`] | ID2-E |
//! | `group2/vote.rs` | ID2-C |
//! | `names/**` | ID2-D |
//! | [`genesis_issue`], `core/transfer.rs`, `core/second_key_registration.rs`, `group2/burn.rs`, `keys/**` | ID2-L |
//! | this file, [`registry`], the `mod.rs` of `core/` and `group2/` | the integrator |
//! | `assets/**` (the asset operations) | AC 1c |
//! | `escrow/time_lock.rs` | AC 2c |
//! | `escrow/htlc.rs` | AC 3a |
//! | [`swap`] | AC 4b |
//! | [`authorization`] (the shared off-chain authorization helper) | AC 4a |
//! | the `mod.rs` of `assets/` and `escrow/` | the integrator (step 0 of the asset stage) |
//!
//! A group that needs a file of its own inside a directory it owns adds the `mod` line to that
//! directory's `mod.rs` (`names/` and `keys/` have one each, owned by their group); in `core/` and
//! `group2/` it asks the integrator, or keeps the code in its own files.
//!
//! An operation's rule is an [`OperationRule`]: [`check`](OperationRule::check) is stage 3 of
//! `operations.md` (the operation's rules in the order its section lists them, except the embedded
//! signatures), [`root_moved`](OperationRule::root_moved) is what the operation moves in ROOT for
//! the balance rule of stage 4, [`verify_embedded`](OperationRule::verify_embedded) is stage 5 and
//! [`effects`](OperationRule::effects) is step 4 of the common effects (section 4). The driver
//! ([`transaction::apply_transaction`]) runs the stages in order and the common effects around the
//! operation's own.

use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::{Address, Amount, AnyPublicKey, AssetId};
use heartwood_state::{ApplyContext, Ledger, Refusal};

use crate::errors::TxError;

pub mod assets;
pub mod authorization;
pub mod core;
pub mod escrow;
pub mod genesis_issue;
pub mod group2;
pub mod keys;
pub mod names;
pub mod registry;
pub mod share_declare;
pub mod swap;
pub mod system;
pub mod transaction;

pub use self::registry::Handlers;

/// What `who` holds of `asset` (nothing for an account that does not exist).
pub(crate) fn held(ledger: &Ledger, who: &Address, asset: AssetId) -> Amount {
    ledger
        .account(who)
        .map_or(Amount::ZERO, |account| account.balance(asset))
}

/// The refusal when `who` holds less than `needed` of `asset`.
pub(crate) fn require_held(
    ledger: &Ledger,
    who: &Address,
    asset: AssetId,
    needed: Amount,
) -> Result<(), TxError> {
    if held(ledger, who, asset) < needed {
        return Err(Refusal::InsufficientBalance.into());
    }
    Ok(())
}

/// The refusal when `asset` has no record in the registry.
pub(crate) fn require_registered(ledger: &Ledger, asset: &AssetId) -> Result<(), TxError> {
    if !ledger
        .assets()
        .is_some_and(|assets| assets.get(asset).is_some())
    {
        return Err(Refusal::AssetNotFound.into());
    }
    Ok(())
}

/// The sum of `amounts` in checked `u128` (`amount_overflow`).
pub(crate) fn sum_amounts(mut amounts: impl Iterator<Item = u128>) -> Result<Amount, TxError> {
    amounts.try_fold(Amount::ZERO, |sum, amount| {
        sum.checked_add(Amount::new(amount)).map_err(TxError::from)
    })
}

/// What a rule reads of the transaction besides its body.
#[derive(Debug, Clone, Copy)]
pub struct TxEnv<'a> {
    /// The height, milestone, signing scope and verification policy.
    pub ctx: ApplyContext<'a>,
    /// The whole transaction.
    pub transaction: &'a Transaction<Operation>,
    /// The sender's address.
    pub sender: Address,
    /// The transaction's nonce.
    pub nonce: u64,
    /// The account key the transaction carries (nonce 1 only).
    pub carried_key: Option<&'a AnyPublicKey>,
}

/// The rule of one operation.
pub trait OperationRule {
    /// The decoded body of the operation.
    type Body;

    /// Stage 3: the operation's rules against the ledger, in the order of its section of
    /// `operations.md`. Reads only; the embedded signatures are not verified here.
    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &Self::Body) -> Result<(), TxError>;

    /// What the operation moves in ROOT, for the balance rule of stage 4 (the sender's balance
    /// must cover this plus the fee): a transfer's sum, a burn's amount, 0 for the others.
    fn root_moved(_body: &Self::Body) -> Result<Amount, TxError> {
        Ok(Amount::ZERO)
    }

    /// Stage 5: the proofs of possession in body order, or a name claim's authorization. Runs only
    /// when every earlier stage passed. The default has none.
    fn verify_embedded(
        _env: &TxEnv<'_>,
        _ledger: &Ledger,
        _body: &Self::Body,
    ) -> Result<(), TxError> {
        Ok(())
    }

    /// The operation's own effects (step 4), after the common effects of section 4 (the carried
    /// key bound, the fee debited, the nonce set).
    fn effects(env: &TxEnv<'_>, ledger: &mut Ledger, body: &Self::Body) -> Result<(), TxError>;
}
