//! What the pool tests share: a chain to build transactions for, a ledger that advances by
//! confirming transactions with the real rules, and a pool in a directory of its own. Every
//! transaction is made with the builders and signed honestly by the key its account asks for;
//! where a test needs a signature that does not satisfy the account it is made by a valid key the
//! account does not hold.

#![allow(dead_code)] // each test file uses some of it

pub mod assets;

use std::path::PathBuf;
use std::sync::OnceLock;

use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{
    MemberKey, Transaction, TransactionId, TxRules, UnsignedTransaction, VoteLimits, public_key_of,
};
use heartwood_crypto::{Milestones, Params};
use heartwood_pool::{Entry, Options, Pool, PoolContext, PoolFinality, ValidatorVersions};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    Address, Amount, AnySecretKey, AssetId, ChainIdentity, Hrp, KeyRole, SigningContext,
    SigningScope,
};
use heartwood_state::finality::penalties::{PenaltyBook, PenaltyDelta};
use heartwood_state::finality::stall::Pause;
use heartwood_state::slot_rounds::RoundRules;
use heartwood_state::{ApplyContext, BlockScope, Ledger, TransactionHandlers};
use heartwood_transactions::Handlers;
use heartwood_transactions::errors::TxError;
use heartwood_transactions::handlers::transaction::fee_floor;

pub const ROOT: AssetId = AssetId::ROOT;
pub const ONE_ROOT: u128 = 1_000_000_000_000_000_000;

pub const MILESTONES: &str = r#"{"milestones": [
    {"height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1],
     "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
     "block.maxPayload": 4194304, "block.maxTransactionBytes": 32768,
     "validator.revokeDelay": 5, "names.listVersion": 1, "burn.minimumAmount": "20000000000000000",
     "vote": {"minEntries": 1, "maxEntries": 53, "maxBasisPointsPerValidator": 10000,
              "maxContentBytes": 1280},
     "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
     "dynamicFees.addonBytes": {"transfer": 85, "secondKeyRegister": 99, "keyRotate": 99,
       "multiSignature": 16, "vote": 98, "validatorUpdate": 0, "validatorRegistration": 8000000,
       "nameRegister": 4000000, "nameClaim": 4000000, "shareDeclare": 800000}}
]}"#;

pub const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

pub fn milestones() -> &'static Milestones {
    static M: OnceLock<Milestones> = OnceLock::new();
    M.get_or_init(|| Milestones::load(MILESTONES, Hrp::Tice).expect("milestones"))
}

pub fn scope() -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: [0x5c; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    }
}

/// The rules the builders check bodies by: the milestone's, as the pool reads them.
pub fn rules() -> TxRules {
    TxRules {
        votes: VoteLimits {
            min_entries: 1,
            max_entries: 53,
            max_basis_points: 10_000,
            max_content_bytes: 1_280,
        },
        ..TxRules::default()
    }
}

/// An account with one key.
pub struct Actor {
    pub secret: AnySecretKey,
    pub address: Address,
}

impl Actor {
    pub fn new() -> Actor {
        selftest::run().expect("the verifier's self-test");
        let secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
        Actor {
            address: Address::from_public_key(&public_key_of(&secret)),
            secret,
        }
    }

    pub fn bytes(&self) -> [u8; 32] {
        *self.address.as_bytes()
    }
}

/// A fresh key that holds no account.
pub fn key() -> AnySecretKey {
    Actor::new().secret
}

/// The ledger, the chain's identity, the node-local online record and the height of the tip.
pub struct World {
    pub milestones: &'static Milestones,
    pub ledger: Ledger,
    pub scope: SigningScope,
    pub rules: TxRules,
    pub online: ValidatorVersions,
    pub tip: u32,
    /// The pause of the block after the tip that the pool is told.
    pub pause: Pause,
    /// On a chain that enforces finality: the book of the penalties, the rounds and the round of
    /// the next block the pool judges an `EVIDENCE` with.
    pub enforced: Option<Enforced>,
}

/// What the pool of a chain that enforces finality reads besides the ledger.
pub struct Enforced {
    pub book: PenaltyBook,
    /// What the round start of the next block records in the book (empty: it opens no round).
    pub opening: PenaltyDelta,
    pub rounds: RoundRules,
    pub round: u32,
}

impl World {
    pub fn new() -> World {
        World {
            milestones: milestones(),
            ledger: Ledger::new(),
            scope: scope(),
            rules: rules(),
            online: ValidatorVersions::new(),
            tip: 10,
            pause: Pause::Free,
            enforced: None,
        }
    }

    pub fn fund(&mut self, address: Address, amount: u128) {
        self.ledger
            .credit(address, ROOT, Amount::new(amount))
            .expect("credit");
        self.ledger
            .record_issued(ROOT, Amount::new(amount))
            .expect("issued");
    }

    /// The rules of the block after the tip.
    pub fn apply_ctx(&self) -> ApplyContext<'_> {
        let params: &Params = self.milestones.at(self.tip + 1);
        ApplyContext {
            height: self.tip + 1,
            params,
            scope: &self.scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }

    pub fn pool_ctx(&mut self) -> PoolContext<'_> {
        let params: &Params = self.milestones.at(self.tip + 1);
        PoolContext {
            apply: ApplyContext {
                height: self.tip + 1,
                params,
                scope: &self.scope,
                policy: &POLICY,
                slot: 0,
                finalized_height: None,
            },
            slots: heartwood_transactions::pool_query::SlotBounds::for_admission(0, 0),
            ledger: &mut self.ledger,
            online: &self.online,
            pause: self.pause,
            finality: self.enforced.as_ref().map(|e| PoolFinality {
                book: &e.book,
                opening: &e.opening,
                round: e.round,
                rounds: &e.rounds,
                block_time: 8,
            }),
        }
    }

    /// Make the transaction of `sender` with `nonce`, signed by `signers` (member, secret), paying
    /// `fee` or, when `None`, exactly the floor.
    pub fn make(
        &self,
        sender: Address,
        nonce: u64,
        signers: &[(u8, &AnySecretKey)],
        fee: Option<u128>,
        body: &dyn Fn(&Builder<'_>) -> UnsignedTransaction<Operation>,
    ) -> Transaction<Operation> {
        let keys: Vec<MemberKey<'_>> = signers
            .iter()
            .map(|(member, secret)| MemberKey {
                member: *member,
                secret,
            })
            .collect();
        let sign = |fee: u128| {
            let builder = Builder::new(sender, nonce, Amount::new(fee), &self.scope, &self.rules);
            builder.sign(&body(&builder), &keys).expect("signed")
        };
        let fee = match fee {
            Some(fee) => fee,
            None => fee_floor(&self.apply_ctx(), &sign(0)).expect("a floor"),
        };
        sign(fee)
    }

    /// A transaction of `actor` signed with its own key, paying the floor.
    pub fn tx(
        &self,
        actor: &Actor,
        nonce: u64,
        body: &dyn Fn(&Builder<'_>) -> UnsignedTransaction<Operation>,
    ) -> Transaction<Operation> {
        self.make(actor.address, nonce, &[(0, &actor.secret)], None, body)
    }

    /// A transfer of `amount` from `actor` to `to`.
    pub fn transfer(
        &self,
        actor: &Actor,
        nonce: u64,
        to: Address,
        amount: u128,
    ) -> Transaction<Operation> {
        self.tx(actor, nonce, &|b| {
            b.transfer(&[(to, Amount::new(amount))])
                .expect("a transfer")
        })
    }

    /// A transfer paying exactly `fee`.
    pub fn transfer_with_fee(
        &self,
        actor: &Actor,
        nonce: u64,
        to: Address,
        fee: u128,
    ) -> Transaction<Operation> {
        self.make(
            actor.address,
            nonce,
            &[(0, &actor.secret)],
            Some(fee),
            &|b| b.transfer(&[(to, Amount::new(7))]).expect("a transfer"),
        )
    }

    /// Apply a transaction to the confirmed ledger with the full rules, as a block at the next
    /// height would, and move the tip.
    pub fn confirm(&mut self, transaction: &Transaction<Operation>) -> Result<(), TxError> {
        let params: &Params = self.milestones.at(self.tip + 1);
        let ctx = ApplyContext {
            height: self.tip + 1,
            params,
            scope: &self.scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        };
        Handlers.apply(
            &ctx,
            &mut self.ledger,
            transaction,
            &mut BlockScope::plain(Pause::Free),
        )?;
        self.tip += 1;
        Ok(())
    }

    /// Fund `actor` and confirm its first transaction, so that its key is on record at nonce 1.
    pub fn activate(&mut self, actor: &Actor, amount: u128) {
        self.fund(actor.address, amount);
        let sink = Address::from_bytes([0xee; 32]);
        let first = self.transfer(actor, 1, sink, 1);
        self.confirm(&first).expect("a first transaction");
    }

    /// Register `actor` as a validator named `name` (its first transaction), keys `consensus` and
    /// `node`, and confirm it.
    pub fn register_validator(
        &mut self,
        actor: &Actor,
        name: &str,
        consensus: &AnySecretKey,
        node: &AnySecretKey,
    ) {
        self.fund(actor.address, 400 * ONE_ROOT);
        let registration = self.tx(actor, 1, &|b| {
            b.validator_register(
                Some(name),
                b.prove(KeyRole::Consensus, consensus).expect("proof"),
                b.prove(KeyRole::Node, node).expect("proof"),
            )
            .expect("registration")
        });
        self.confirm(&registration).expect("a registration");
    }

    /// The tip moves without a block carrying anything of the pool's.
    pub fn advance(&mut self, blocks: u32) {
        self.tip += blocks;
    }

    pub fn nonce(&self, address: Address) -> u64 {
        self.ledger
            .account(&address)
            .map_or(0, |account| account.nonce())
    }
}

/// A directory of its own, removed at the end.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(name: &str) -> TempDir {
        let dir =
            std::env::temp_dir().join(format!("heartwood-pool-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a directory");
        TempDir(dir)
    }

    pub fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A pool in `dir` with the default settings, changed by `tune`.
pub fn pool_in(dir: &TempDir, tune: impl FnOnce(&mut Options)) -> Pool {
    let mut options = Options::defaults(dir.path(), 2);
    tune(&mut options);
    Pool::open(options, None).expect("a pool")
}

pub fn entry(transaction: &Transaction<Operation>) -> Entry {
    Entry {
        bytes: transaction.bytes().to_vec(),
    }
}

/// Post one transaction and say how it went: the id when it was admitted, else the refusal.
pub fn post(
    pool: &mut Pool,
    world: &mut World,
    transaction: &Transaction<Operation>,
) -> Result<TransactionId, heartwood_pool::Refused> {
    let result = pool
        .add_batch(&[entry(transaction)], &mut world.pool_ctx())
        .expect("a batch");
    match result.accepted.first() {
        Some(id) => Ok(*id),
        None => Err(result.refused.into_iter().next().expect("a refusal")),
    }
}

/// [`post`] for a batch that came from `source`.
pub fn post_from(
    pool: &mut Pool,
    world: &mut World,
    source: heartwood_pool::Source,
    transaction: &Transaction<Operation>,
) -> Result<TransactionId, heartwood_pool::Refused> {
    let result = pool
        .add_batch_from(source, &[entry(transaction)], &mut world.pool_ctx())
        .expect("a batch");
    match result.accepted.first() {
        Some(id) => Ok(*id),
        None => Err(result.refused.into_iter().next().expect("a refusal")),
    }
}

/// The reason of a refused post.
pub fn reason(result: &Result<TransactionId, heartwood_pool::Refused>) -> Option<&'static str> {
    result.as_ref().err().map(|refused| refused.refusal.reason)
}

pub fn consensus_key(role: KeyRole) -> AnySecretKey {
    let _ = role;
    key()
}
