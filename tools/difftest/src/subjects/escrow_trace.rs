//! `escrow_trace`: the hash time-locked handlers judged under the contexts of the escrow model.
//!
//! The model of `tools/models/escrow` abstracts the claim and the refund of a hash-locked escrow
//! to a tree of blocks, each with the finalized height of its parent (`fin`), a pause flag and at
//! most one action on one of a few locks that are open at the genesis. This module gives that
//! abstraction to the production rules: a `Rig` is a ledger with the asset layer, the escrow and
//! accounts with real keys; a lock of the model becomes a `HTLC_LOCK` of ROOT made at height
//! `OFFSET`, and an action of a block becomes an `HTLC_CLAIM` or `HTLC_REFUND` built by the
//! production builders, signed normally, decoded from its stored bytes and judged by the staged
//! production judgement under the context of the block (its height, the parent's finalized height
//! and the pause), all shifted by `OFFSET`. Nothing is altered after signing and no verdict is
//! copied: `spec_code` restates the rules of the specification (section 11) from the model's
//! own predicates, and the handlers are compared with it.
//!
//! The same `Rig` serves the 900-bound chains and the twins of the pause and fork drills
//! (`levels/trace.rs`), which need transfers and time locks beside the hash locks.

use std::collections::BTreeMap;
use std::sync::Arc;

use heartwood_crypto::assets::{EscrowId, hash_lock};
use heartwood_crypto::transactions::builders::{BuildError, Builder};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{
    MemberKey, Transaction, TransactionId, UnsignedTransaction, public_key_of,
};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling};
use heartwood_primitives::{Address, Amount, AnySecretKey, AssetId};
use heartwood_state::milestone_values::params_of_round;
use heartwood_state::{ApplyContext, Ledger};
use heartwood_transactions::handlers::transaction::fee_floor;
use heartwood_transactions::pool_query::tx_rules;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::assets_apply::{BlockAt, Judged, Rules, judge, rules_of, scope};
use super::{Outcome, failed};

/// What the model's height 0 is on the chain under test: every height, finalized height and
/// expiry of the model is shifted by this, so that the locks of the genesis are made at a real
/// height and the first block of the model is the block after it.
pub const OFFSET: u32 = 1_000;

/// One ROOT in base units: the amount of every lock.
pub const ONE_ROOT: u128 = 1_000_000_000_000_000_000;

/// What each account holds at the start: enough for every fee and every lock of a run.
pub const FUNDS: u128 = 1_000 * ONE_ROOT;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

/// A lock of the model: its sender, its recipient and the expiry height (in model heights).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockSpec {
    /// The account that locks and may refund.
    pub sender: String,
    /// The account a claim credits.
    pub recipient: String,
    /// The expiry height.
    pub expiry: u32,
}

/// An action of a block of the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Act {
    /// A claim of a lock by an account, with the right secret or a wrong one.
    Claim {
        /// The lock's index.
        lock: usize,
        /// The submitter.
        submitter: String,
        /// Whether the secret is the lock's.
        secret_ok: bool,
    },
    /// A refund of a lock by an account.
    Refund {
        /// The lock's index.
        lock: usize,
        /// The submitter.
        submitter: String,
    },
}

impl Act {
    /// The lock the action is on.
    pub fn lock(&self) -> usize {
        match self {
            Act::Claim { lock, .. } | Act::Refund { lock, .. } => *lock,
        }
    }

    /// The account that submits the action.
    pub fn submitter(&self) -> &str {
        match self {
            Act::Claim { submitter, .. } | Act::Refund { submitter, .. } => submitter,
        }
    }

    /// The kind as the model's calls name it.
    pub fn kind(&self) -> &'static str {
        match self {
            Act::Claim { .. } => "htlc_claim",
            Act::Refund { .. } => "htlc_refund",
        }
    }
}

/// The refusal code the specification gives an action, `None` when it admits it. This restates the
/// rules of section 11 in the order the model's predicates check them: the lock is open, then for a
/// claim the secret and the expiry not being final, for a refund the submitter being the lock's
/// sender and the expiry being final. `open` and `fin` are the model's own values of the chain.
pub fn spec_code(lock: &LockSpec, open: bool, act: &Act, fin: u32) -> Option<&'static str> {
    if !open {
        return Some("escrow_entry_not_found");
    }
    match act {
        Act::Claim { secret_ok, .. } => {
            if !secret_ok {
                Some("htlc_secret_mismatch")
            } else if fin >= lock.expiry {
                Some("htlc_expired")
            } else {
                None
            }
        }
        Act::Refund { submitter, .. } => {
            if *submitter != lock.sender {
                Some("not_lock_sender")
            } else if fin < lock.expiry {
                Some("htlc_not_expired")
            } else {
                None
            }
        }
    }
}

/// The model's constants: its locks and its accounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Model {
    /// The locks, open at the genesis.
    pub locks: Vec<LockSpec>,
    /// The accounts the actions name.
    pub accounts: Vec<String>,
}

impl Model {
    /// The constants of `escrow.qnt`: the `LOCKS` and `ACCOUNTS` definitions of its text.
    pub fn parse(text: &str) -> Result<Model, String> {
        let line = |name: &str| {
            text.lines()
                .find(|l| l.trim_start().starts_with(&format!("pure val {name}:")))
                .ok_or_else(|| format!("the model text has no `pure val {name}`"))
        };
        let quoted = |s: &str, key: &str| -> Option<String> {
            let at = s.find(&format!("{key}:"))? + key.len() + 1;
            let rest = s[at..].trim_start().strip_prefix('"')?;
            Some(rest[..rest.find('"')?].to_owned())
        };
        let number = |s: &str, key: &str| -> Option<u32> {
            let at = s.find(&format!("{key}:"))? + key.len() + 1;
            let rest = s[at..].trim_start();
            let end = rest
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len());
            rest[..end].parse().ok()
        };
        let mut locks = Vec::new();
        for part in line("LOCKS")?.split('{').skip(1) {
            let part = part.split('}').next().unwrap_or_default();
            locks.push(LockSpec {
                sender: quoted(part, "sender").ok_or("a lock has no sender")?,
                recipient: quoted(part, "recipient").ok_or("a lock has no recipient")?,
                expiry: number(part, "expiry").ok_or("a lock has no expiry")?,
            });
        }
        let accounts: Vec<String> = line("ACCOUNTS")?
            .split('"')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect();
        if locks.is_empty() || accounts.is_empty() {
            return Err("the model text has no lock or no account".to_owned());
        }
        Ok(Model { locks, accounts })
    }

    /// The locks written `SENDER:RECIPIENT:EXPIRY`, separated by commas, with the accounts that
    /// appear in them and the account `C` that is neither sender nor recipient.
    pub fn from_text(spec: &str) -> Result<Model, String> {
        let mut locks = Vec::new();
        for item in spec.split(',').filter(|s| !s.trim().is_empty()) {
            let parts: Vec<&str> = item.trim().split(':').collect();
            let [sender, recipient, expiry] = parts.as_slice() else {
                return Err(format!("{item:?} is not SENDER:RECIPIENT:EXPIRY"));
            };
            locks.push(LockSpec {
                sender: (*sender).to_owned(),
                recipient: (*recipient).to_owned(),
                expiry: expiry
                    .parse()
                    .map_err(|_| format!("{expiry:?} is no height"))?,
            });
        }
        if locks.is_empty() {
            return Err("no lock".to_owned());
        }
        let mut accounts: Vec<String> = ["A", "B", "C"].iter().map(|s| (*s).to_owned()).collect();
        for lock in &locks {
            for name in [&lock.sender, &lock.recipient] {
                if !accounts.contains(name) {
                    accounts.push(name.clone());
                }
            }
        }
        Ok(Model { locks, accounts })
    }

    /// Every action of the model on every lock, as its `allActions` lists them and beyond: a
    /// refund by each account, a claim with the right secret by each account, a claim with a wrong
    /// one by each account.
    pub fn alternatives(&self) -> Vec<Act> {
        let mut acts = Vec::new();
        for lock in 0..self.locks.len() {
            for submitter in &self.accounts {
                acts.push(Act::Refund {
                    lock,
                    submitter: submitter.clone(),
                });
                for secret_ok in [true, false] {
                    acts.push(Act::Claim {
                        lock,
                        submitter: submitter.clone(),
                        secret_ok,
                    });
                }
            }
        }
        acts
    }

    /// The least expiry of the locks: the least lock the chain's rule must allow.
    pub fn least_expiry(&self) -> u32 {
        self.locks
            .iter()
            .map(|l| l.expiry)
            .min()
            .unwrap_or(1)
            .max(1)
    }
}

/// The context a transaction is judged in, in the chain's heights.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ctx {
    /// The block's height.
    pub height: u32,
    /// The block's slot.
    pub slot: u32,
    /// The finalized height as of the parent.
    pub finalized: u32,
    /// Whether the block is paused.
    pub paused: bool,
}

impl Ctx {
    /// The context of a block of the model: its height and its parent's finalized height, shifted
    /// by [`OFFSET`].
    pub fn of_model(height: u32, fin: u32, paused: bool) -> Ctx {
        Ctx {
            height: OFFSET + height,
            slot: OFFSET + height,
            finalized: OFFSET + fin,
            paused,
        }
    }

    fn at(self) -> BlockAt {
        BlockAt {
            height: self.height,
            slot: self.slot,
            finalized_height: self.finalized,
            paused: self.paused,
            reward: Amount::ZERO,
            producer: Address::from_bytes([0xfe; 32]),
        }
    }
}

/// An account of a run: its key, derived from its name.
struct Actor {
    secret: AnySecretKey,
    address: Address,
}

impl Actor {
    fn of(name: &str) -> Actor {
        let mut hasher = Sha256::new();
        hasher.update(b"heartwood ac trace actor/");
        hasher.update(name.as_bytes());
        let bytes: [u8; 32] = hasher.finalize().into();
        let secret = AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(bytes)));
        Actor {
            address: Address::from_public_key(&public_key_of(&secret)),
            secret,
        }
    }
}

/// A ledger with the asset layer and the escrow, the production rules and the accounts of a run.
#[derive(Clone)]
pub struct Rig {
    /// The state.
    pub ledger: Ledger,
    rules: Arc<Rules>,
    actors: Arc<BTreeMap<String, Actor>>,
}

/// What a built, signed and judged transaction came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    /// The production judgement of the stored bytes.
    pub judged: Judged,
    /// The transaction's id.
    pub id: TransactionId,
}

impl Sent {
    /// The refusal code, `None` for an accepted transaction.
    pub fn code(&self) -> Option<&str> {
        match &self.judged {
            Judged::Accepted { .. } => None,
            Judged::Refused { code, .. } => Some(code),
        }
    }

    /// The fee an accepted transaction paid, 0 for a refused one.
    pub fn fee(&self) -> u128 {
        match &self.judged {
            Judged::Accepted { fee, .. } => fee.units(),
            Judged::Refused { .. } => 0,
        }
    }
}

impl Rig {
    /// A rig with accounts named `names`, each funded with [`FUNDS`], on the network of the
    /// vectors with every switch of the asset release on and `min_lock_blocks` as the least lock.
    pub fn new(names: &[String], min_lock_blocks: u32) -> Outcome<Rig> {
        let overrides = serde_json::json!({ "min_lock_blocks": min_lock_blocks });
        let rules = rules_of(Some(&overrides))?;
        let mut ledger = Ledger::new();
        ledger
            .activate_assets(1)
            .map_err(|e| failed(format!("the asset layer: {e}")))?;
        ledger
            .activate_escrow(1)
            .map_err(|e| failed(format!("the escrow: {e}")))?;
        let actors: BTreeMap<String, Actor> = names
            .iter()
            .map(|name| (name.clone(), Actor::of(name)))
            .collect();
        let mut rig = Rig {
            ledger,
            rules: Arc::new(rules),
            actors: Arc::new(actors),
        };
        for name in names {
            rig.fund(name, FUNDS)?;
        }
        Ok(rig)
    }

    fn actor(&self, name: &str) -> Outcome<&Actor> {
        self.actors
            .get(name)
            .ok_or_else(|| failed(format!("no account {name}")))
    }

    /// The address of the account `name`.
    pub fn address(&self, name: &str) -> Outcome<Address> {
        Ok(self.actor(name)?.address)
    }

    /// Credit `units` of ROOT to `name` out of nothing, as a genesis would.
    pub fn fund(&mut self, name: &str, units: u128) -> Outcome<()> {
        let address = self.address(name)?;
        let amount = Amount::new(units);
        (self.ledger.credit(address, AssetId::ROOT, amount))
            .map_err(|e| failed(format!("a credit: {e}")))?;
        (self.ledger.record_issued(AssetId::ROOT, amount))
            .map_err(|e| failed(format!("an issue: {e}")))
    }

    /// The ROOT `name` holds.
    pub fn balance(&self, name: &str) -> Outcome<u128> {
        let address = self.address(name)?;
        Ok(self
            .ledger
            .account(&address)
            .map_or(0, |account| account.balance(AssetId::ROOT).units()))
    }

    /// The names of the accounts, in order.
    pub fn names(&self) -> Vec<String> {
        self.actors.keys().cloned().collect()
    }

    /// How many escrow entries are open.
    pub fn open_entries(&self) -> usize {
        self.ledger.escrow().map_or(0, |escrow| escrow.len())
    }

    /// Whether the entry `id` is open.
    pub fn is_open(&self, id: &EscrowId) -> bool {
        self.ledger
            .escrow()
            .is_some_and(|escrow| escrow.get(id).is_some())
    }

    /// Build the transaction `body` makes for `who` with the next nonce and the floor fee, sign it
    /// with the account's key, decode its stored bytes and judge it by the production rules under
    /// `ctx`. A transaction that is accepted changes the ledger; a refused one leaves it as it was.
    pub fn send(
        &mut self,
        who: &str,
        ctx: &Ctx,
        body: &dyn Fn(&Builder<'_>) -> Result<UnsignedTransaction<Operation>, BuildError>,
    ) -> Outcome<Sent> {
        let rules = Arc::clone(&self.rules);
        let actors = Arc::clone(&self.actors);
        let actor = actors
            .get(who)
            .ok_or_else(|| failed(format!("no account {who}")))?;
        let params = params_of_round(&rules.milestones, 1);
        let tx_rules = tx_rules(params);
        let scope = scope();
        let nonce = self
            .ledger
            .account(&actor.address)
            .map_or(0, |account| account.nonce())
            .checked_add(1)
            .ok_or_else(|| failed("a nonce overflows"))?;
        let keys = [MemberKey {
            member: 0,
            secret: &actor.secret,
        }];
        let sign = |fee: u128| -> Outcome<Transaction<Operation>> {
            let builder = Builder::new(actor.address, nonce, Amount::new(fee), &scope, &tx_rules);
            let unsigned = body(&builder).map_err(|e| failed(format!("a body: {e:?}")))?;
            builder
                .sign(&unsigned, &keys)
                .map_err(|e| failed(format!("a signature: {e:?}")))
        };
        let apply = ApplyContext {
            height: ctx.height,
            params,
            scope: &scope,
            policy: &POLICY,
            slot: ctx.slot,
            finalized_height: Some(ctx.finalized),
        };
        let floor =
            fee_floor(&apply, &sign(0)?).map_err(|e| failed(format!("the fee floor: {e:?}")))?;
        let tx = sign(floor)?;
        let judged = judge(&mut self.ledger, params, None, &ctx.at(), tx.bytes())?;
        Ok(Sent {
            judged,
            id: tx.id(),
        })
    }

    /// `who` locks `amount` of ROOT for `recipient` under the hash of `secret` until `expiry`
    /// (a chain height). The id of the entry an accepted lock opens comes with it.
    pub fn lock(
        &mut self,
        who: &str,
        recipient: &str,
        amount: u128,
        secret: &[u8; 32],
        expiry: u32,
        ctx: &Ctx,
    ) -> Outcome<(Sent, EscrowId)> {
        let to = self.address(recipient)?;
        let lock = hash_lock(secret);
        let sent = self.send(who, ctx, &|b| {
            b.htlc_lock(AssetId::ROOT, to, amount, lock, expiry)
        })?;
        let id = EscrowId::htlc(&sent.id);
        Ok((sent, id))
    }

    /// `who` claims the entry `id` with `secret`.
    pub fn claim(&mut self, who: &str, id: EscrowId, secret: [u8; 32], ctx: &Ctx) -> Outcome<Sent> {
        self.send(who, ctx, &|b| b.htlc_claim(AssetId::ROOT, id, secret))
    }

    /// `who` refunds the entry `id`.
    pub fn refund(&mut self, who: &str, id: EscrowId, ctx: &Ctx) -> Outcome<Sent> {
        self.send(who, ctx, &|b| b.htlc_refund(AssetId::ROOT, id))
    }

    /// `who` pays `amount` of ROOT to `to`.
    pub fn transfer(&mut self, who: &str, to: &str, amount: u128, ctx: &Ctx) -> Outcome<Sent> {
        let to = self.address(to)?;
        self.send(who, ctx, &|b| b.transfer(&[(to, Amount::new(amount))]))
    }

    /// `who` time-locks `amount` of ROOT for `to` until the slot `slot`.
    pub fn time_lock(
        &mut self,
        who: &str,
        to: &str,
        amount: u128,
        slot: u32,
        ctx: &Ctx,
    ) -> Outcome<(Sent, EscrowId)> {
        let to = self.address(to)?;
        let sent = self.send(who, ctx, &|b| {
            b.time_lock_transfer(AssetId::ROOT, &[(to, amount, slot)])
        })?;
        let id = EscrowId::time_lock(&sent.id, 0);
        Ok((sent, id))
    }

    /// `who` claims the time-locked entry `id`.
    pub fn time_claim(&mut self, who: &str, id: EscrowId, ctx: &Ctx) -> Outcome<Sent> {
        self.send(who, ctx, &|b| b.time_lock_claim(AssetId::ROOT, &[id]))
    }
}

/// The secret of lock `index` of a run: 32 bytes derived from the index.
pub fn secret_of(index: usize) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"heartwood ac trace secret/");
    hasher.update(u64::try_from(index).unwrap_or(u64::MAX).to_le_bytes());
    hasher.finalize().into()
}

/// A secret that is none of the locks': the first byte flipped.
pub fn wrong_secret_of(index: usize) -> [u8; 32] {
    let mut secret = secret_of(index);
    secret[0] ^= 0xff;
    secret
}

/// The model's locks as open entries on a [`Rig`]: the rig, the ids of the entries and their
/// secrets, with the locks made at height [`OFFSET`] by their senders.
pub struct Fixture {
    /// The rig with every lock open.
    pub rig: Rig,
    /// The entry of each lock.
    pub ids: Vec<EscrowId>,
}

impl Fixture {
    /// The fixture of `model`. The least lock of the rig is the model's least expiry, so every
    /// lock is made at [`OFFSET`] with its expiry shifted by [`OFFSET`].
    pub fn new(model: &Model) -> Outcome<Fixture> {
        let mut rig = Rig::new(&model.accounts, model.least_expiry())?;
        let ctx = Ctx::of_model(0, 0, false);
        let mut ids = Vec::new();
        for (index, lock) in model.locks.iter().enumerate() {
            let (sent, id) = rig.lock(
                &lock.sender,
                &lock.recipient,
                ONE_ROOT,
                &secret_of(index),
                OFFSET + lock.expiry,
                &ctx,
            )?;
            if let Some(code) = sent.code() {
                return Err(failed(format!(
                    "the lock {index} of the model is refused: {code}"
                )));
            }
            ids.push(id);
        }
        Ok(Fixture { rig, ids })
    }

    /// The transaction of `act`, made and judged by `rig` (a clone of the fixture's rig or of a
    /// state after some blocks) under `ctx`.
    pub fn send_act(&self, rig: &mut Rig, act: &Act, ctx: &Ctx) -> Outcome<Sent> {
        let id = *self
            .ids
            .get(act.lock())
            .ok_or_else(|| failed("an action names a lock the model has not"))?;
        match act {
            Act::Claim {
                lock,
                submitter,
                secret_ok,
            } => {
                let secret = if *secret_ok {
                    secret_of(*lock)
                } else {
                    wrong_secret_of(*lock)
                };
                rig.claim(submitter, id, secret, ctx)
            }
            Act::Refund { submitter, .. } => rig.refund(submitter, id, ctx),
        }
    }
}

/// The ROOT each account is owed after an action that was accepted: the lock's recipient
/// for a claim, its sender for a refund, and minus the fee for the submitter. Returned as signed
/// changes by account name.
pub fn expected_changes(
    model: &Model,
    act: &Act,
    fee: u128,
) -> Result<BTreeMap<String, i128>, String> {
    let lock = model
        .locks
        .get(act.lock())
        .ok_or("an action names a lock the model has not")?;
    let credited = match act {
        Act::Claim { .. } => &lock.recipient,
        Act::Refund { .. } => &lock.sender,
    };
    let mut changes: BTreeMap<String, i128> = BTreeMap::new();
    let amount = i128::try_from(ONE_ROOT).map_err(|_| "the amount")?;
    let fee = i128::try_from(fee).map_err(|_| "the fee")?;
    *changes.entry(credited.clone()).or_default() += amount;
    *changes.entry(act.submitter().to_owned()).or_default() -= fee;
    Ok(changes)
}

/// The changes of the balances of `names` between two rigs.
pub fn balance_changes(
    before: &Rig,
    after: &Rig,
    names: &[String],
) -> Outcome<BTreeMap<String, i128>> {
    let mut changes = BTreeMap::new();
    for name in names {
        let (a, b) = (before.balance(name)?, after.balance(name)?);
        let change = i128::try_from(b).map_err(|_| failed("a balance"))?
            - i128::try_from(a).map_err(|_| failed("a balance"))?;
        if change != 0 {
            changes.insert(name.clone(), change);
        }
    }
    Ok(changes)
}
