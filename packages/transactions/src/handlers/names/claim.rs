//! 7.12 `NAME_CLAIM` (4 / 1): the rule (group ID2-D), `docs/spec/operations.md` section 7.12.
//!
//! NC-1 the claim is the claimant's first transaction (`claim_not_first`). NC-2 the holder holds the
//! name (`not_holder`). NC-3 `holder_nonce` equals the holder's nonce (`stale_authorization`). NC-4
//! the height is below `expiry` (`authorization_expired`). NC-5 the holder is not and never was a
//! validator (`holder_was_validator`). NC-6 stage 5: the authorization satisfies the holder's record
//! over the name-transfer message (`bad_authorization`). Effects: the name moves to the sender, the
//! holder holds no name and its nonce grows by 1, the record's transfer count grows and its last
//! claim is the block's height.
//!
//! The body's layout (the name, the authorization's entry count, member indexes and lengths, and
//! that no entry carries a key) belongs to the decoder in `heartwood-crypto`. The authorization is
//! judged in two steps so that the state part needs no cryptography: [`check_authorization_members`]
//! (the signers present are those the holder's record asks for) and the signatures themselves in
//! [`verify_authorization`]. A signature that does not verify is `bad_authorization` like a wrong
//! set of signers; a verifier that cannot judge is [`TxError::Unjudged`].

use heartwood_crypto::transactions::Witness;
use heartwood_crypto::transactions::types::{AddressBytes, NameClaim};
use heartwood_primitives::mldsa::CrossCheckPolicy;
use heartwood_primitives::signing::{self, SigningScope};
use heartwood_primitives::{Address, SchemeId};
use heartwood_state::accounts::{Account, AccountRepository, AuthRecord};
use heartwood_state::names::NameRegistry;
use heartwood_state::{Ledger, Refusal, StateError};

use super::NameStore;
use super::register::well_formed;
use crate::errors::TxError;
use crate::handlers::authorization;
use crate::handlers::{OperationRule, TxEnv};

/// The rule of `NameClaim`.
#[derive(Debug, Clone, Copy)]
pub struct NameClaimRule;

impl OperationRule for NameClaimRule {
    type Body = NameClaim;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &NameClaim) -> Result<(), TxError> {
        check_claim(
            env.ctx.height,
            env.nonce,
            ledger.names(),
            ledger.accounts(),
            &ClaimTerms::from(body),
        )
    }

    fn verify_embedded(env: &TxEnv<'_>, ledger: &Ledger, body: &NameClaim) -> Result<(), TxError> {
        verify_authorization(
            ledger.account(&Address::from_bytes(body.holder)),
            &env.sender,
            body,
            env.ctx.scope,
            env.ctx.policy,
        )
    }

    fn effects(env: &TxEnv<'_>, ledger: &mut Ledger, body: &NameClaim) -> Result<(), TxError> {
        claim_effects(ledger, env.sender, env.ctx.height, &ClaimTerms::from(body))
    }
}

/// The effects of a claim by `sender` in the block of `height`: the holder's nonce grows by 1 (any
/// transaction by the holder voids every other open authorization of it, this one included), and
/// the name moves to `sender`, whose transfer count and last claim follow.
pub fn claim_effects<S: NameStore>(
    store: &mut S,
    sender: Address,
    height: u32,
    claim: &ClaimTerms<'_>,
) -> Result<(), TxError> {
    let name = well_formed(claim.name)?;
    authorization::advance_holder_nonce(store, Address::from_bytes(claim.holder))?;
    store.transfer_name(&name, sender, height)?;
    Ok(())
}

/// What the state rules read of a claim's body: everything but the authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimTerms<'a> {
    /// The claimed name.
    pub name: &'a str,
    /// The account that holds the name now.
    pub holder: AddressBytes,
    /// The holder's nonce the authorization is bound to.
    pub holder_nonce: u64,
    /// The block height from which the authorization is void.
    pub expiry: u32,
}

impl<'a> From<&'a NameClaim> for ClaimTerms<'a> {
    fn from(body: &'a NameClaim) -> ClaimTerms<'a> {
        ClaimTerms {
            name: &body.name,
            holder: body.holder,
            holder_nonce: body.holder_nonce,
            expiry: body.expiry,
        }
    }
}

/// The state rules NC-1 to NC-5, in that order, for a claim in the block of `height` whose
/// transaction has `nonce`. A pure function of the records, so it is tested without a ledger.
pub fn check_claim(
    height: u32,
    nonce: u64,
    names: &NameRegistry,
    accounts: &AccountRepository,
    claim: &ClaimTerms<'_>,
) -> Result<(), TxError> {
    // NC-1.
    if nonce != 1 {
        return Err(Refusal::ClaimNotFirst.into());
    }
    // NC-2.
    let name = well_formed(claim.name)?;
    let holder = Address::from_bytes(claim.holder);
    if names
        .get(&name)
        .is_none_or(|record| record.holder != holder)
    {
        return Err(Refusal::NotHolder.into());
    }
    // NC-3: an account that does not exist has nonce 0.
    let holder_account = accounts.get(&holder);
    if holder_account.map_or(0, Account::nonce) != claim.holder_nonce {
        return Err(Refusal::StaleAuthorization.into());
    }
    // NC-4.
    if height >= claim.expiry {
        return Err(Refusal::AuthorizationExpired.into());
    }
    // NC-5.
    if holder_account.is_some_and(Account::ever_validator) {
        return Err(Refusal::HolderWasValidator.into());
    }
    Ok(())
}

/// Whether the signers `members` are those `record` asks for: member 0 for an account key, members
/// 0 and 1 for an account key with a second key, at least the threshold of members for a multisig
/// account (every index below the member count). An account with no record asks for nothing that
/// can be given.
pub fn authorization_members_ok(record: &AuthRecord, members: &[u8]) -> bool {
    match record {
        AuthRecord::None => false,
        AuthRecord::Key(_) => members == [0],
        AuthRecord::KeyAndSecond { .. } => members == [0, 1],
        AuthRecord::Multisig {
            threshold,
            members: keys,
        } => {
            members.len() >= usize::from(*threshold)
                && members.iter().all(|m| usize::from(*m) < keys.len())
        }
    }
}

/// NC-6, first part: the signers (`members`, the entries' member indexes) are those the holder's record asks
/// for (`bad_authorization` otherwise). No signature is looked at.
pub fn check_authorization_members(
    holder: Option<&Account>,
    members: &[u8],
) -> Result<(), TxError> {
    match holder {
        Some(account) if authorization_members_ok(account.auth(), members) => Ok(()),
        _ => Err(Refusal::BadAuthorization.into()),
    }
}

/// NC-6 (stage 5): the authorization satisfies the holder's record over the name-transfer message
/// of the claim, whose recipient is `sender`: the signers are those the record asks for, then every
/// signature verifies in entry order, each under the key of its member. The first failure is
/// `bad_authorization`. A verifier that cannot judge is [`TxError::Unjudged`].
pub fn verify_authorization(
    holder: Option<&Account>,
    sender: &Address,
    body: &NameClaim,
    scope: &SigningScope,
    policy: &CrossCheckPolicy,
) -> Result<(), TxError> {
    let present: Vec<u8> = body
        .authorization
        .iter()
        .map(|entry| entry.member)
        .collect();
    check_authorization_members(holder, &present)?;
    // The members check passed, so the holder has a record.
    let record = holder
        .map(Account::auth)
        .ok_or(StateError::Invariant("the holder of a claim is missing"))?;
    let name = well_formed(&body.name)?;
    let message = signing::name_transfer_message(
        &name,
        &Address::from_bytes(body.holder),
        sender,
        body.holder_nonce,
        body.expiry,
        &scope.chain,
        scope.context,
    );
    let entries: Vec<Witness> = body
        .authorization
        .iter()
        .map(|entry| Witness {
            scheme: SchemeId::MlDsa65,
            member: entry.member,
            public_key: None,
            signature: entry.signature.clone(),
        })
        .collect();
    // The signers are those the record asks for and every signature verifies, by the function that
    // checks a transaction's witness; either failure is `bad_authorization`.
    authorization::verify_object_witness(
        record,
        &entries,
        &message,
        policy,
        Refusal::BadAuthorization,
    )
}
