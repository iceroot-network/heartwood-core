//! Building and signing the transaction of an action against the ledger it will be applied to.
//!
//! The sender's nonce and the keys it signs with are read from the ledger (its authentication
//! record), so a rotation or a conversion earlier in a path is followed by transactions signed with
//! the new record. Every signature and proof is made by the key's holder for the right role, sender
//! and nonce. Signed transactions are kept by (action, nonce, signers, authorization): in a small
//! universe the same transaction is built from many states.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::{
    AuthorizationEntry, Operation, ResignKind, RotateTarget,
};
use heartwood_crypto::transactions::{MemberKey, Transaction};
use heartwood_primitives::{Address, Amount, KeyRole};
use heartwood_state::Ledger;
use heartwood_state::accounts::AuthRecord;

use super::action::{Action, MEMBER_SETS, Role};
use super::universe::{C0, FEE, KeyIx, N0, NAMES, NS, Universe};

/// An off-chain authorization a holder signed for one claimant at one nonce.
#[derive(Clone)]
pub struct IssuedAuth {
    /// The holder.
    pub holder: u8,
    /// The name.
    pub name: u8,
    /// The claimant.
    pub claimant: u8,
    /// The holder's nonce when it signed.
    pub holder_nonce: u64,
    /// The height from which the authorization no longer holds.
    pub expiry: u32,
    /// The members that signed, as (member, pool index).
    pub signers: Vec<(u8, usize)>,
    /// The holder's signatures.
    pub entries: Arc<Vec<AuthorizationEntry>>,
}

impl std::fmt::Debug for IssuedAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "auth({} {} {} nonce {})",
            self.holder, self.name, self.claimant, self.holder_nonce
        )
    }
}

/// The least burn of the test milestone.
pub const BURN_MINIMUM: u128 = 20_000_000_000_000_000;
/// The expiry of every authorization: past the deepest path.
pub const EXPIRY: u32 = 1_000;

/// Builds the transactions of the actions.
pub struct Factory<'u> {
    universe: &'u Universe,
    cache: RefCell<HashMap<String, Transaction<Operation>>>,
}

fn text<E: std::fmt::Debug>(what: &str) -> impl FnOnce(E) -> String + '_ {
    move |e| format!("{what}: {e:?}")
}

impl<'u> Factory<'u> {
    /// A factory for `universe`.
    pub fn new(universe: &'u Universe) -> Factory<'u> {
        Factory {
            universe,
            cache: RefCell::new(HashMap::new()),
        }
    }

    /// The members that sign for account `who` under the ledger's record: (member number, pool
    /// index). An account with no record signs with its own first key.
    pub fn signers(&self, ledger: &Ledger, who: u8) -> Result<Vec<(u8, usize)>, String> {
        let u = self.universe;
        let address = *u
            .accounts
            .get(usize::from(who))
            .ok_or_else(|| format!("no account {who}"))?;
        let record = ledger.account(&address).map(|a| a.auth().clone());
        let find = |key: &heartwood_primitives::AnyPublicKey| {
            u.index_of(&key.key_id())
                .ok_or_else(|| "a record names a key outside the pool".to_string())
        };
        match record.unwrap_or_default() {
            AuthRecord::None => Ok(vec![(0, usize::from(who))]),
            AuthRecord::Key(key) | AuthRecord::KeyAndSecond { account: key, .. } => {
                Ok(vec![(0, find(&key)?)])
            }
            AuthRecord::Multisig { threshold, members } => members
                .iter()
                .take(usize::from(threshold))
                .enumerate()
                .map(|(i, key)| Ok((u8::try_from(i).map_err(|_| "member")?, find(key)?)))
                .collect(),
        }
    }

    /// The authorization `holder` signs for `claimant` and `name` at the holder's current nonce.
    pub fn authorize(
        &self,
        ledger: &Ledger,
        holder: u8,
        name: u8,
        claimant: u8,
    ) -> Result<IssuedAuth, String> {
        let u = self.universe;
        let holder_address = self.address(holder)?;
        let claimant_address = self.address(claimant)?;
        let holder_nonce = ledger.account(&holder_address).map_or(0, |a| a.nonce());
        let signers = self.signers(ledger, holder)?;
        let keys = self.member_keys(&signers)?;
        let builder = Builder::new(claimant_address, 1, Amount::new(FEE), &u.scope, &u.rules);
        let entries = builder
            .authorize_name_claim(
                name_text(name)?,
                holder_address,
                holder_nonce,
                EXPIRY,
                &keys,
            )
            .map_err(text("authorize"))?;
        Ok(IssuedAuth {
            holder,
            name,
            claimant,
            holder_nonce,
            expiry: EXPIRY,
            signers,
            entries: Arc::new(entries),
        })
    }

    /// The address of account `who`.
    pub fn address(&self, who: u8) -> Result<Address, String> {
        self.universe
            .accounts
            .get(usize::from(who))
            .copied()
            .ok_or_else(|| format!("no account {who}"))
    }

    fn member_keys(&self, signers: &[(u8, usize)]) -> Result<Vec<MemberKey<'u>>, String> {
        signers
            .iter()
            .map(|(member, index)| {
                let key = self
                    .universe
                    .pool
                    .get(*index)
                    .ok_or_else(|| "a signer outside the pool".to_string())?;
                Ok(MemberKey {
                    member: *member,
                    secret: &key.secret,
                })
            })
            .collect()
    }

    /// The signed transaction of `action` for the ledger, or `None` when the action cannot be made
    /// (a claim with no authorization).
    pub fn build(
        &self,
        action: &Action,
        ledger: &Ledger,
        auth: Option<&IssuedAuth>,
    ) -> Result<Option<Transaction<Operation>>, String> {
        let who = match action {
            Action::NameRegister { who, .. }
            | Action::ValidatorRegister { who, .. }
            | Action::ValidatorUpdate { who, .. }
            | Action::KeyRotate { who, .. }
            | Action::Multisig { who, .. }
            | Action::Resign { who, .. }
            | Action::Vote { who, .. }
            | Action::Burn { who }
            | Action::ShareDeclare { who } => *who,
            Action::Claim { claimant, .. } => *claimant,
            Action::Authorize { .. } => {
                return Err("not a transaction action".to_string());
            }
        };
        if matches!(action, Action::Claim { .. }) && auth.is_none() {
            return Ok(None);
        }
        let sender = self.address(who)?;
        let nonce = ledger
            .account(&sender)
            .map_or(0, |a| a.nonce())
            .checked_add(1)
            .ok_or("nonce")?;
        let signers = self.signers(ledger, who)?;
        let key = format!(
            "{action:?}|{nonce}|{signers:?}|{:?}",
            auth.map(|a| (a.holder_nonce, a.expiry, &a.signers))
        );
        if let Some(found) = self.cache.borrow().get(&key) {
            return Ok(Some(found.clone()));
        }
        let transaction = self.make(action, sender, nonce, &signers, auth)?;
        self.cache.borrow_mut().insert(key, transaction.clone());
        Ok(Some(transaction))
    }

    fn make(
        &self,
        action: &Action,
        sender: Address,
        nonce: u64,
        signers: &[(u8, usize)],
        auth: Option<&IssuedAuth>,
    ) -> Result<Transaction<Operation>, String> {
        let u = self.universe;
        let builder = Builder::new(sender, nonce, Amount::new(FEE), &u.scope, &u.rules);
        let secret = |ix: KeyIx| u.key(ix).map(|k| &k.secret);
        let unsigned = match *action {
            Action::NameRegister { name, .. } => builder.name_register(name_text(name)?),
            Action::Claim {
                name,
                holder,
                claimant: _,
            } => {
                let auth = auth.ok_or("a claim without its authorization")?;
                builder.name_claim(
                    name_text(name)?,
                    self.address(holder)?,
                    auth.holder_nonce,
                    auth.expiry,
                    auth.entries.to_vec(),
                )
            }
            Action::ValidatorRegister { who, name, keys } => {
                let own = who;
                let other = 1u8.saturating_sub(who);
                let (consensus, node) = match keys {
                    0 => (C0 + own, N0 + own),
                    1 => (C0 + own, NS),
                    2 => (C0 + other, N0 + own),
                    _ => (N0 + other, NS),
                };
                let consensus = builder
                    .prove(KeyRole::Consensus, secret(consensus)?)
                    .map_err(text("prove"))?;
                let node = builder
                    .prove(KeyRole::Node, secret(node)?)
                    .map_err(text("prove"))?;
                let name = name.map(name_text).transpose()?;
                builder.validator_register(name, consensus, node)
            }
            Action::ValidatorUpdate { role, key, .. } => {
                let role = match role {
                    Role::Consensus => KeyRole::Consensus,
                    Role::Node => KeyRole::Node,
                };
                let proven = builder.prove(role, secret(key)?).map_err(text("prove"))?;
                builder.validator_update(role, proven)
            }
            Action::KeyRotate { key, .. } => {
                let proven = builder
                    .prove(RotateTarget::Account.proof_role(), secret(key)?)
                    .map_err(text("prove"))?;
                builder.key_rotate(RotateTarget::Account, proven)
            }
            Action::Multisig { set, .. } => {
                let members = MEMBER_SETS
                    .get(usize::from(set))
                    .ok_or("a member set")?
                    .iter()
                    .map(|ix| u.key(*ix).map(|k| k.public.clone()))
                    .collect::<Result<Vec<_>, _>>()?;
                builder.multisig_register(1, &members)
            }
            Action::Resign { kind, .. } => builder.validator_resign(match kind {
                0 => ResignKind::Temporary,
                1 => ResignKind::Permanent,
                _ => ResignKind::Revoke,
            }),
            Action::Vote { choice, .. } => match choice {
                0 | 1 => builder.vote(&[(name_text(choice)?, 10_000)]),
                _ => builder.vote(&[]),
            },
            Action::Burn { .. } => builder.burn(Amount::new(BURN_MINIMUM)),
            Action::ShareDeclare { .. } => builder.share_declare(500, 1, self.address(3)?),
            Action::Authorize { .. } => {
                return Err("not a transaction action".to_string());
            }
        }
        .map_err(text("build"))?;
        let keys = self.member_keys(signers)?;
        builder.sign(&unsigned, &keys).map_err(text("sign"))
    }
}

fn name_text(index: u8) -> Result<&'static str, String> {
    NAMES
        .get(usize::from(index))
        .copied()
        .ok_or_else(|| format!("no name {index}"))
}
