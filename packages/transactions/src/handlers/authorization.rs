//! The off-chain authorization helper used by `NAME_CLAIM` and, for the nonce and key helpers, `SWAP` (`docs/spec/assets.md`
//! section 6, `operations.md` section 7.12): an object that a holder signs off-chain and another
//! account submits.
//!
//! What the uses share is here, once: the check of a name claim's witness against an account's
//! keys over the object's own signing message ([`verify_object_witness`], which is the function that
//! checks a transaction's witness, so the framings cannot drift; a swap's offer is checked by
//! `verify_offer_witness` of the crypto crate); the check and the advance of the
//! non-sender holder's nonce ([`holder_nonce_matches`], [`advance_holder_nonce`]); and the
//! introduction and binding of a key that an object or a first transaction carries through the key
//! index ([`check_carried_key`], [`bind_carried_key`]). Every change goes through the ledger's
//! journaled mutators, so a revert restores the account and the key index exactly. The pool's view
//! of a reserved nonce is the pool's (`heartwood-pool`, `nonce_reservation`).

use heartwood_crypto::transactions::Witness;
use heartwood_primitives::mldsa::CrossCheckPolicy;
use heartwood_primitives::signing::SigningMessage;
use heartwood_primitives::{Address, AnyPublicKey};
use heartwood_state::accounts::{Account, AuthRecord};
use heartwood_state::key_index::{Introduction, Membership, MembershipRole};
use heartwood_state::{Ledger, Refusal, StateError};

use super::names::NameStore;
use crate::errors::TxError;

/// Check `entries` against the keys of `record` over `message`: the members present, then every
/// signature, member 0 first. An account with no record asks for nothing that can be given. Any
/// failure to verify is `invalid`, the use's own code; a verifier that cannot judge is
/// [`TxError::Unjudged`].
pub fn verify_object_witness(
    record: &AuthRecord,
    entries: &[Witness],
    message: &SigningMessage,
    policy: &CrossCheckPolicy,
    invalid: Refusal,
) -> Result<(), TxError> {
    use heartwood_crypto::transactions::VerifyError;
    let Some(required) = record.authentication() else {
        return Err(invalid.into());
    };
    match required.verify_entries(entries, message, policy) {
        Ok(()) => Ok(()),
        Err(VerifyError::Unavailable) => Err(TxError::Unjudged),
        Err(VerifyError::WitnessMembers | VerifyError::BadSignature { .. }) => Err(invalid.into()),
    }
}

/// Whether `nonce` is the nonce an object of `holder` is bound to: the holder's current nonce (0
/// for an account that does not exist) and below the largest, which no object can bind (its
/// successor would not fit).
pub fn holder_nonce_matches(holder: Option<&Account>, nonce: u64) -> bool {
    holder.map_or(0, Account::nonce) == nonce && nonce < u64::MAX
}

/// Advance the nonce of the non-sender `holder` by one: executing an object signed against the
/// holder's nonce `N` leaves it at `N + 1`, so the object executes at most once and any other
/// transaction by the holder voids every open object it signed. A nonce that cannot grow is an
/// invariant error (the check refused it before).
pub fn advance_holder_nonce<S: NameStore>(store: &mut S, holder: Address) -> Result<(), TxError> {
    store.modify_account(holder, |account| {
        let next = account
            .nonce()
            .checked_add(1)
            .ok_or(StateError::Invariant("a holder's nonce cannot grow"))?;
        account.set_nonce(next);
        Ok(())
    })?;
    Ok(())
}

/// The uniqueness rule for a key that is introduced as an account's first key: a key that a server
/// holds is `key_is_validator_key`, a key that an account, a second or a proven record holds is
/// `key_in_use` (`operations.md` section 6, in that order). A `member` membership never blocks it.
pub fn check_carried_key(ledger: &Ledger, key: &AnyPublicKey) -> Result<(), TxError> {
    ledger
        .key_index()
        .check_introduction(&key.key_id(), &Introduction::FirstTransactionKey)?;
    Ok(())
}

/// Bind the key `key` that an object or a first transaction carries to `holder`: it becomes the
/// account key and the key index gains `(key, account, holder)`. Only an account with no record can
/// be bound; any other is an invariant error (the check judged it before).
pub fn bind_carried_key(
    ledger: &mut Ledger,
    holder: Address,
    key: &AnyPublicKey,
) -> Result<(), TxError> {
    ledger.modify_account(holder, |account| {
        if !account.auth().is_none() {
            return Err(StateError::Invariant(
                "a key was carried to an account that has a record",
            ));
        }
        account.set_auth(AuthRecord::Key(key.clone()));
        Ok(())
    })?;
    ledger.add_membership(
        key.key_id(),
        Membership::new(MembershipRole::Account, holder),
    )?;
    Ok(())
}
