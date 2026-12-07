//! The staged judgement of a transaction (group ID2-F): `operations.md`, sections 3 and 4.
//!
//! In order, the first failing check names the refusal:
//!
//! 1. Decode (done by the codec before a transaction reaches here).
//! 2. Witness ([`check_witness`]): a sender with no authentication record and a nonce other than 1
//!    is `bad_nonce`; the signers present are exactly the required members (`witness_members`);
//!    every signature verifies, member 0 first (`bad_signature`). The carried key is the record of
//!    a sender with none.
//! 3. Operation: first the pause of the stall rule, on a network that enforces finality (`paused`:
//!    a kind that is not on the pause list in a paused block, `docs/finality.md` section 13); then
//!    the operation's rules (`registry::check`).
//! 4. Base ([`check_base`]): if the transaction carries the account key, the key's roles
//!    (`key_is_validator_key`, `key_in_use`); then the fee against the floor ([`fee_floor`]:
//!    `fee_too_low`, and `genesis_fee` at height 1), the nonce (`bad_nonce`), and the ROOT balance
//!    against the fee plus what the operation moves (`insufficient_balance`).
//! 5. Embedded signatures (`registry::verify_embedded`): `bad_proof`, `bad_authorization`. No proof
//!    is verified for a transaction that failed an earlier stage.
//!
//! Then the effects ([`apply_common_effects`] and `registry::effects`): the carried key becomes the
//! account key and the key index gains `(account, sender)`; the fee is debited; the nonce becomes
//! `nonce`; then the operation's own effects. The genesis issuance has no sender account and none
//! of the common effects.

use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Authentication, Transaction};
use heartwood_crypto::utils::fee_floor::minimum_fee_of;
use heartwood_primitives::{Address, Amount, AnyPublicKey, AssetId};
use heartwood_state::accounts::AuthRecord;
use heartwood_state::finality::stall::Pause;
use heartwood_state::{ApplyContext, BlockScope, Ledger, Refusal, StateError};

use super::{TxEnv, authorization, registry, system};
use crate::errors::TxError;

/// Judge `transaction` in the five stages under the block's `pause` and apply its effects to
/// `ledger`.
///
/// The genesis issuance has no sender account: above height 1 it is `genesis_only` (`paused` first
/// in a paused block), otherwise it is judged by its own rule (stage 3) and applied by its own
/// effects, with none of the common ones.
pub fn apply_transaction(
    ctx: &ApplyContext<'_>,
    ledger: &mut Ledger,
    transaction: &Transaction<Operation>,
    pause: Pause,
) -> Result<(), TxError> {
    let env = env_of(ctx, transaction)?;
    let operation = &transaction.unsigned().operation;
    if matches!(operation, Operation::Evidence(_)) {
        // The evidence reads the block's book of the penalties: [`apply_in_block`].
        return Err(StateError::Invariant("an EVIDENCE is applied with its block's scope").into());
    }
    if matches!(operation, Operation::GenesisIssue(_)) {
        // The issuance mints, so its one height rule is also held here, ahead of the operation's
        // own rule (the same refusal, in the same first place, as the reference).
        if !ctx.in_genesis() {
            check_pause(pause, operation)?;
            return Err(Refusal::GenesisOnly.into());
        }
        registry::check(&env, ledger, operation)?;
        return registry::effects(&env, ledger, operation);
    }
    check_witness(&env, ledger)?;
    check_pause(pause, operation)?;
    registry::check(&env, ledger, operation)?;
    check_base_with(&env, ledger, || registry::root_moved(operation))?;
    registry::verify_embedded(&env, ledger, operation)?;
    apply_common_effects(&env, ledger)?;
    registry::effects(&env, ledger, operation)
}

/// [`apply_transaction`] in a block: an `EVIDENCE` has no sender, so no stage 2 or 4 and no common
/// effect; its stage 3 (the pause first, then its rules), stage 5 and effects read and record the
/// penalties of `block` (`operations.md` 7.14). Every other operation is [`apply_transaction`]
/// under the block's pause.
pub fn apply_in_block(
    ctx: &ApplyContext<'_>,
    ledger: &mut Ledger,
    transaction: &Transaction<Operation>,
    block: &mut BlockScope<'_>,
) -> Result<(), TxError> {
    let Operation::Evidence(body) = &transaction.unsigned().operation else {
        return apply_transaction(ctx, ledger, transaction, block.pause);
    };
    check_pause(block.pause, &transaction.unsigned().operation)?;
    let Some(scope) = &mut block.evidence else {
        return Err(
            StateError::Invariant("an EVIDENCE outside a chain that enforces finality").into(),
        );
    };
    system::evidence::apply(ctx, scope, ledger, body)
}

/// The first check of stage 3: a paused block takes only the kinds of the pause list (`paused`).
pub fn check_pause(pause: Pause, operation: &Operation) -> Result<(), TxError> {
    if pause.allows(operation) {
        Ok(())
    } else {
        Err(Refusal::Paused.into())
    }
}

/// What the rules read of `transaction`: the sender, the nonce and the carried key.
pub fn env_of<'a>(
    ctx: &ApplyContext<'a>,
    transaction: &'a Transaction<Operation>,
) -> Result<TxEnv<'a>, TxError> {
    let unsigned = transaction.unsigned();
    Ok(TxEnv {
        ctx: *ctx,
        transaction,
        sender: Address::from_bytes(unsigned.sender),
        nonce: unsigned.nonce,
        carried_key: transaction.carried_key(),
    })
}

/// Stage 2: the witness against the sender's authentication record.
///
/// A sender with no record (an account that has never sent, or one that does not exist) can send
/// only nonce 1, and its record is the key the transaction carries; any other nonce is
/// `bad_nonce`, judged before the signers are compared. Otherwise the signers present must be
/// exactly the required members (`witness_members`) and every signature must verify, member 0
/// first (`bad_signature`). A verifier that is unavailable in this process is not a refusal
/// ([`TxError::Unjudged`]).
///
/// The carried key hashes to the sender, which the decoder checked (stage 1). When an entry carries
/// a key, it is the key its signature is verified under, as the reference model does: for a
/// sender with a record this only changes which code a nonce-1 replay reports, since the nonce
/// rule of stage 4 refuses it either way.
pub fn check_witness(env: &TxEnv<'_>, ledger: &Ledger) -> Result<(), TxError> {
    let keyless = AuthRecord::None;
    let record = ledger
        .account(&env.sender)
        .map_or(&keyless, |account| account.auth());
    let required = match (record.authentication(), env.carried_key) {
        (None, carried) => {
            if env.nonce != 1 {
                return Err(Refusal::BadNonce.into());
            }
            let Some(key) = carried else {
                return Err(
                    StateError::Invariant("a nonce-1 transaction decoded without its key").into(),
                );
            };
            Authentication::Key(key.clone())
        }
        (Some(authentication), None) => authentication,
        (Some(authentication), Some(key)) => with_member_zero(authentication, key),
    };
    env.transaction
        .verify_witness(&required, env.ctx.scope, env.ctx.policy)?;
    Ok(())
}

/// `record` with the key of member 0 replaced by `key`, the key the transaction carries.
fn with_member_zero(record: Authentication, key: &AnyPublicKey) -> Authentication {
    match record {
        Authentication::Key(_) => Authentication::Key(key.clone()),
        Authentication::KeyAndSecond { second, .. } => Authentication::KeyAndSecond {
            account: key.clone(),
            second,
        },
        Authentication::Multisig {
            threshold,
            mut members,
        } => {
            if let Some(first) = members.first_mut() {
                *first = key.clone();
            }
            Authentication::Multisig { threshold, members }
        }
    }
}

/// The fee floor of `transaction` in ROOT base units (`fees.md`): `(addonBytes x units + ceil(size /
/// 2)) x minFee` with `size = max(len(T) - witnessAllowance x w, 0)`, `w` the signatures of the
/// witness and of the body ([`signature_count`]); 0 at height 1, for a ROOT `BURN` and for a
/// `VALIDATOR_RESIGN`. Checked `u128`; an overflow is `amount_overflow`.
pub fn fee_floor(
    ctx: &ApplyContext<'_>,
    transaction: &Transaction<Operation>,
) -> Result<u128, TxError> {
    Ok(minimum_fee_of(
        &transaction.unsigned().operation,
        transaction.len(),
        signature_count(transaction),
        ctx.height,
        ctx.params,
    )?)
}

/// The signatures `w` that the fee floor counts: the witness's entries plus the proofs and
/// authorization entries the body carries (`fees.md`, section 2).
pub fn signature_count(transaction: &Transaction<Operation>) -> usize {
    transaction
        .witnesses()
        .len()
        .saturating_add(transaction.unsigned().operation.body_signature_count())
}

/// Stage 4: the key roles of a carried key, the fee against the floor, the nonce and the ROOT
/// balance against the fee plus `moved`.
///
/// In this order: a carried key with a server membership is `key_is_validator_key`, one with an
/// account, second or proven membership of any holder is `key_in_use`; at height 1 a fee other
/// than 0 is `genesis_fee`, above it a fee below the floor is `fee_too_low`; a nonce other than
/// the sender's plus 1 is `bad_nonce`; the ROOT balance below the fee plus `moved` is
/// `insufficient_balance`, and a sum that does not fit `u128` is `amount_overflow`.
pub fn check_base(env: &TxEnv<'_>, ledger: &Ledger, moved: Amount) -> Result<(), TxError> {
    check_base_with(env, ledger, || Ok(moved))
}

/// [`check_base`] with `moved` computed where the reference reads it, after the key roles, the fee
/// and the nonce, so that a failure to compute it cannot pre-empt those refusals.
fn check_base_with(
    env: &TxEnv<'_>,
    ledger: &Ledger,
    moved: impl FnOnce() -> Result<Amount, TxError>,
) -> Result<(), TxError> {
    if let Some(key) = env.carried_key {
        authorization::check_carried_key(ledger, key)?;
    }
    let fee = env.transaction.unsigned().fee;
    if env.ctx.in_genesis() {
        if fee != 0 {
            return Err(Refusal::GenesisFee.into());
        }
    } else if fee < fee_floor(&env.ctx, env.transaction)? {
        return Err(Refusal::FeeTooLow.into());
    }
    let account = ledger.account(&env.sender);
    let current = account.map_or(0, |account| account.nonce());
    if current.checked_add(1) != Some(env.nonce) {
        return Err(Refusal::BadNonce.into());
    }
    let needed = Amount::new(fee).checked_add(moved()?)?;
    let balance = account.map_or(Amount::ZERO, |account| account.balance(AssetId::ROOT));
    if balance < needed {
        return Err(Refusal::InsufficientBalance.into());
    }
    Ok(())
}

/// Steps 1 to 3 of the common effects: bind the carried key (account key and the key index), debit
/// the fee from the sender's ROOT balance and burn its share per block (the block accounts for
/// the burned part), set the nonce.
pub fn apply_common_effects(env: &TxEnv<'_>, ledger: &mut Ledger) -> Result<(), TxError> {
    let sender = env.sender;
    if let Some(key) = env.carried_key {
        // Only an account with no record sends a first transaction (stage 4 judged the nonce).
        authorization::bind_carried_key(ledger, sender, key)?;
    }
    let fee = Amount::new(env.transaction.unsigned().fee);
    if fee != Amount::ZERO {
        ledger.debit(sender, AssetId::ROOT, fee)?;
    }
    let nonce = env.nonce;
    ledger.modify_account(sender, |account| {
        account.set_nonce(nonce);
        Ok(())
    })?;
    Ok(())
}
