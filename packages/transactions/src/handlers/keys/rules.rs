//! The state rules of the three key operations as functions of what they read: the sender's
//! account (`None` while it does not exist), the key index and the key the transaction carries.
//!
//! The carried key is not bound yet when stage 3 runs (the common effects come after stage 4), so a
//! sender with no authentication record has the carried key as its account key here: a first
//! transaction (nonce 1) is judged as if it were already bound (`operations.md`, sections 7.2, 7.8
//! and 7.10). The uniqueness rows of section 6 are `KeyIndex::check_introduction`'s.

use heartwood_crypto::transactions::types::{KeyRotation, MultisigRegistration, RotateTarget};
use heartwood_primitives::{AnyPublicKey, KeyId};
use heartwood_state::Refusal;
use heartwood_state::accounts::{Account, AuthRecord};
use heartwood_state::key_index::{Introduction, KeyIndex};

use crate::errors::TxError;

/// The authentication record of the sender, `None` while the account does not exist.
fn auth_of(account: Option<&Account>) -> &AuthRecord {
    static NONE: AuthRecord = AuthRecord::None;
    account.map_or(&NONE, Account::auth)
}

/// The account key as the rules read it: the recorded one, or the carried one for a sender that
/// has no key yet.
fn account_key<'a>(
    auth: &'a AuthRecord,
    carried: Option<&'a AnyPublicKey>,
) -> Option<&'a AnyPublicKey> {
    auth.account_key().or(carried)
}

/// SK-1 to SK-4 for the second key `key`, in that order.
pub fn check_second_key(
    account: Option<&Account>,
    index: &KeyIndex,
    carried: Option<&AnyPublicKey>,
    key: &AnyPublicKey,
) -> Result<(), TxError> {
    let auth = auth_of(account);
    // SK-1.
    if auth.is_multisig() {
        return Err(Refusal::MultisigAccount.into());
    }
    // SK-2.
    if auth.second_key().is_some() {
        return Err(Refusal::SecondKeyExists.into());
    }
    // SK-3: the account key, which for a first transaction is the key it carries (the carried key
    // is named too, as the reference model does, for a record that already has a key).
    let id = key.key_id();
    let own = account_key(auth, carried).map(AnyPublicKey::key_id);
    if own == Some(id) || carried.map(AnyPublicKey::key_id) == Some(id) {
        return Err(Refusal::KeyEqualsAccountKey.into());
    }
    // SK-4.
    index.check_introduction(&id, &Introduction::SecondOrRotationKey)?;
    Ok(())
}

/// KR-1 to KR-5 for the rotation `body`, in that order.
pub fn check_rotation(
    account: Option<&Account>,
    index: &KeyIndex,
    carried: Option<&AnyPublicKey>,
    body: &KeyRotation,
) -> Result<(), TxError> {
    let auth = auth_of(account);
    // KR-1.
    if auth.is_multisig() {
        return Err(Refusal::MultisigAccount.into());
    }
    // KR-2.
    let second = auth.second_key();
    if body.target == RotateTarget::Second && second.is_none() {
        return Err(Refusal::NoSecondKey.into());
    }
    let first = account_key(auth, carried);
    let (replaced, other) = match body.target {
        RotateTarget::Account => (first, second),
        RotateTarget::Second => (second, first),
    };
    let id = body.key.key.key_id();
    // KR-3.
    if replaced.map(AnyPublicKey::key_id) == Some(id) {
        return Err(Refusal::KeyUnchanged.into());
    }
    // KR-4.
    if other.map(AnyPublicKey::key_id) == Some(id) {
        return Err(Refusal::KeyEqualsOtherKey.into());
    }
    // KR-5.
    index.check_introduction(&id, &Introduction::SecondOrRotationKey)?;
    Ok(())
}

/// MS-1 for every member, then MS-2 for every member, for the registration `body`: the first
/// failing member of the first failing rule names the refusal, as the reference model orders them.
pub fn check_multisig(
    account: Option<&Account>,
    index: &KeyIndex,
    carried: Option<&AnyPublicKey>,
    body: &MultisigRegistration,
) -> Result<(), TxError> {
    let auth = auth_of(account);
    let account_id = auth.account_key().map(AnyPublicKey::key_id);
    let second_id = auth.second_key().map(AnyPublicKey::key_id);
    let carried_id = carried.map(AnyPublicKey::key_id);
    // MS-1: the sender's own keys, the carried key included.
    let is_own =
        |id: KeyId| account_id == Some(id) || second_id == Some(id) || carried_id == Some(id);
    if body.members.iter().any(|member| is_own(member.key_id())) {
        return Err(Refusal::KeyEqualsAccountKey.into());
    }
    // MS-2.
    let introduction = Introduction::MultisigMember {
        account_key: account_id,
        second_key: second_id,
        carried: carried_id,
    };
    for member in &body.members {
        index.check_introduction(&member.key_id(), &introduction)?;
    }
    Ok(())
}
