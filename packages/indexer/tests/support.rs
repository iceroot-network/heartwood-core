//! A small chain in a real index file for the tests of the routes: every transaction is built by
//! the production builders and signed with real keys, and every record is derived by the same
//! functions the follower uses ([`heartwood_indexer::effects`]). The blocks are placed by hand,
//! with no relay and no state, so a test sees exactly the data it asks about.

#![allow(
    dead_code,
    unused_imports,
    clippy::missing_panics_doc,
    clippy::too_many_arguments
)]

use std::sync::Arc;

use heartwood_crypto::transactions::builders::{Builder, assemble_genesis, genesis_issue};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction, TxRules, public_key_of};
use heartwood_crypto::{Milestones, Network};
use heartwood_indexer::effects::{
    Carried, RegistrationRow, RoundRow, block_credits, block_operations, carried_by, credits_of,
    keys_of, operations_of,
};
use heartwood_indexer::reader::Reader;
use heartwood_indexer::routes::{Context, Reply, Request, respond};
use heartwood_indexer::{BlockRecord, ChainPin, Index, TxRecord};
use heartwood_primitives::mldsa::{MlDsaSeed, selftest};
use heartwood_primitives::{
    Address, Amount, AnySecretKey, ChainIdentity, Hrp, KeyRole, SigningContext, SigningScope,
};
use serde_json::{Value, json};

pub use heartwood_crypto::transactions::types::RotateTarget;

use heartwood_crypto::assets::TimeLockBounds;
use heartwood_crypto::managers::SeedbedFeatures;

mod scratch {
    use std::path::PathBuf;

    pub struct Scratch(pub PathBuf);

    impl Scratch {
        pub fn new(name: &str) -> Scratch {
            let dir = std::env::temp_dir().join(format!(
                "heartwood-indexer-routes-{name}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            Scratch(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

/// The network's name.
pub const NETWORK: &str = "iceroot-devnet";
/// The network epoch in seconds since 1970 (2026-01-01T00:00:00Z).
pub const EPOCH: u64 = 1_767_225_600;
/// The seconds between two slots.
pub const BLOCK_TIME: u32 = 8;

/// An account with a key.
pub struct Actor {
    pub secret: AnySecretKey,
    pub address: Address,
}

pub fn actor() -> Actor {
    selftest::run().expect("the verifier's self-test");
    let secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    Actor {
        address: Address::from_public_key(&public_key_of(&secret)),
        secret,
    }
}

pub fn scope() -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: [0x44; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    }
}

/// A transaction of `sender` with `nonce`, `fee` and `memo`, built by `build` and signed by
/// `signer` (the sender's key at the time).
pub fn sign(
    sender: &Actor,
    signer: &AnySecretKey,
    nonce: u64,
    fee: u128,
    memo: &str,
    build: impl Fn(&Builder<'_>) -> heartwood_crypto::transactions::UnsignedTransaction<Operation>,
) -> Transaction<Operation> {
    let (scope, rules) = (scope(), TxRules::default());
    let builder = Builder::new(sender.address, nonce, Amount::new(fee), &scope, &rules)
        .with_memo(memo)
        .expect("a memo");
    let unsigned = build(&builder);
    builder
        .sign(
            &unsigned,
            &[MemberKey {
                member: 0,
                secret: signer,
            }],
        )
        .expect("a signed transaction")
}

/// The rules of a network where every feature of the asset release is in force.
pub fn asset_rules() -> TxRules {
    TxRules {
        seedbed: SeedbedFeatures {
            assets: true,
            time_locks: true,
            htlc: true,
            swaps: true,
        },
        time_locks: Some(TimeLockBounds {
            max_entries: 8,
            last_slot: u32::MAX / 8,
        }),
        ..TxRules::default()
    }
}

/// [`sign`] under [`asset_rules`]: a transaction of the asset group.
pub fn sign_assets(
    sender: &Actor,
    nonce: u64,
    fee: u128,
    build: impl Fn(&Builder<'_>) -> heartwood_crypto::transactions::UnsignedTransaction<Operation>,
) -> Transaction<Operation> {
    let (scope, rules) = (scope(), asset_rules());
    let builder = Builder::new(sender.address, nonce, Amount::new(fee), &scope, &rules);
    let unsigned = build(&builder);
    builder
        .sign(
            &unsigned,
            &[MemberKey {
                member: 0,
                secret: &sender.secret,
            }],
        )
        .expect("a signed transaction")
}

/// The maker's witness for `offer`, made in the scope of `builder`.
pub fn witness_of(
    builder: &Builder<'_>,
    offer: &heartwood_crypto::assets::SwapOffer,
    maker: &Actor,
) -> Vec<heartwood_crypto::transactions::Witness> {
    builder
        .sign_offer(
            offer,
            &[MemberKey {
                member: 0,
                secret: &maker.secret,
            }],
            true,
        )
        .expect("a witness")
}

/// A key with its proof for `role`, made in the scope of `sender`'s transaction `nonce`.
pub fn proven(
    sender: &Actor,
    nonce: u64,
    role: KeyRole,
    secret: &AnySecretKey,
) -> heartwood_crypto::transactions::types::ProvenKey {
    let (scope, rules) = (scope(), TxRules::default());
    Builder::new(sender.address, nonce, Amount::new(0), &scope, &rules)
        .prove(role, secret)
        .expect("a proof")
}

/// The genesis block's issuance.
pub fn genesis_transaction(lines: &[(&Actor, u128)]) -> Transaction<Operation> {
    let rules = TxRules::default();
    let lines: Vec<(Address, Amount)> = lines
        .iter()
        .map(|(actor, amount)| (actor.address, Amount::new(*amount)))
        .collect();
    let unsigned = genesis_issue(&lines, &rules).expect("an issuance");
    assemble_genesis(&unsigned, &rules).expect("a genesis transaction")
}

/// Everything a block of the fixture varies.
pub struct BlockSpec {
    pub height: u32,
    pub producer: [u8; 32],
    pub transactions: Vec<Transaction<Operation>>,
    pub donations: Vec<([u8; 32], u128)>,
    pub payout: u128,
    pub missed: Vec<(u32, [u8; 32])>,
    pub registrations: Vec<RegistrationRow>,
    pub rounds: Vec<RoundRow>,
    pub timestamp: Option<u32>,
}

impl BlockSpec {
    pub fn new(height: u32, producer: [u8; 32], transactions: Vec<Transaction<Operation>>) -> Self {
        BlockSpec {
            height,
            producer,
            transactions,
            donations: Vec::new(),
            payout: 0,
            missed: Vec::new(),
            registrations: Vec::new(),
            rounds: Vec::new(),
            timestamp: None,
        }
    }
}

/// The id of the block at `height` in the fixture.
pub fn block_id(height: u32) -> [u8; 32] {
    let mut id = [0xb0; 32];
    id[..4].copy_from_slice(&height.to_be_bytes());
    id
}

/// The record of `spec`, derived the way the follower derives it.
pub fn record(spec: &BlockSpec) -> BlockRecord {
    let previous = spec.height.checked_sub(1).expect("a block height");
    let genesis = spec.height == 1;
    let mut transactions = Vec::new();
    let (mut credits, mut votes, mut terms, mut keys) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut nonces = Vec::new();
    let mut registrations = spec.registrations.clone();
    let mut total_fee = 0_u128;
    for (at, transaction) in spec.transactions.iter().enumerate() {
        let at = u32::try_from(at).unwrap();
        let unsigned = transaction.unsigned();
        let (type_group, type_id) = unsigned.operation.type_pair();
        total_fee = total_fee
            .checked_add(unsigned.fee)
            .expect("bounded test fees");
        credits.extend(credits_of(at, transaction));
        keys.extend(keys_of(at, transaction));
        nonces.extend(heartwood_indexer::effects::nonces_of(at, transaction));
        match carried_by(at, transaction) {
            Some(Carried::Vote(vote)) => votes.push(vote),
            Some(Carried::Terms(row)) => terms.push(row),
            Some(Carried::Registration { .. } | Carried::Name { .. }) | None => {}
        }
        transactions.push(TxRecord {
            id: transaction.id().0,
            type_group,
            type_id,
            type_name: unsigned.operation.type_name(),
            sender: unsigned.sender,
            nonce: unsigned.nonce,
            fee: unsigned.fee,
            memo: unsigned.memo.as_str().to_owned(),
            size: transaction.len(),
            bytes: transaction.bytes().to_vec(),
            operations: operations_of(transaction),
        });
    }
    let count = u32::try_from(spec.transactions.len()).unwrap();
    let (donations, payout) = if genesis {
        (Vec::new(), 0)
    } else {
        (spec.donations.clone(), spec.payout)
    };
    credits.extend(block_credits(count, &donations, spec.producer, payout));
    registrations.sort_by_key(|row| row.position);
    BlockRecord {
        height: spec.height,
        id: block_id(spec.height),
        previous: if genesis {
            [0x33; 32]
        } else {
            block_id(previous)
        },
        timestamp: spec
            .timestamp
            .unwrap_or_else(|| BLOCK_TIME.checked_mul(previous).expect("bounded test time")),
        version: 1,
        producer: spec.producer,
        round: 1,
        payload_length: 100,
        size: 400,
        total_fee,
        reward: if genesis { 0 } else { 100 },
        burned_fees: 0,
        forger_payout: payout,
        payload_root: [1; 32],
        witness_root: [2; 32],
        economics_hash: [3; 32],
        missed: spec.missed.clone(),
        transactions,
        block_operations: block_operations(&donations, spec.producer, payout),
        credits,
        votes,
        terms,
        registrations,
        keys,
        nonces,
        rounds: spec.rounds.clone(),
        statuses: Vec::new(),
        weights: Vec::new(),
        finality: None,
        assets: Default::default(),
    }
}

/// The milestone entry of a network with every feature of the asset release in force.
pub fn seedbed_entry() -> Value {
    json!({
        "height": 1, "activeValidators": 1, "blockTime": BLOCK_TIME,
        "dynamicFees.minFee": "31250000000000",
        "dynamicFees.witnessAllowance": { "ml-dsa-65": 3000 },
        "dynamicFees.addonBytes": {
            "transfer": 85, "assetCreate": 2_400_000, "assetMetadataUpdate": 32_000,
            "authorityPropose": 32_000, "authorityAccept": 32_000, "authorityCancel": 32_000,
            "authorityRenounce": 32_000, "timeLockTransfer": 32_000, "timeLockClaim": 0,
            "htlcLock": 32_000, "htlcClaim": 0, "htlcRefund": 0, "swap": 0, "assetExit": 0,
        },
        "feeBasisPoints": 9000,
        "burn.minimumAmount": "20000000000000000",
        "block.maxTransactionBytes": 32768,
        "seedbed.assets": true,
        "seedbed.timeLocks": true,
        "seedbed.htlc": true,
        "seedbed.swaps": true,
        "timeLocks.maxEntries": 256,
        "timeLocks.minEntryWholeUnits": 1,
        "htlc.minLockBlocks": 10,
        "finality.rulesFrom": true,
        "finality.fieldsFrom": true,
        "finality.roundsBySlot": true,
    })
}

/// The record of `spec` on a network where the asset layer is in force, derived by the follower's
/// own function; a claim reads the locks `index` holds.
pub fn record_assets(spec: &BlockSpec, index: &Index) -> BlockRecord {
    use heartwood_indexer::assets::LockFact;
    use heartwood_indexer::follower::{Lookups, derive_transactions};
    let name_of = |_: &[u8; 32]| None;
    let lock_of = |id: &[u8; 32]| -> Option<LockFact> { index.lock_fact(id).expect("a lock read") };
    let lookups = Lookups {
        name_of: &name_of,
        lock_of: &lock_of,
    };
    let derived = derive_transactions(
        Some((27_668, [0x44; 32])),
        true,
        &spec.transactions,
        &lookups,
    )
    .expect("a derivation");
    let mut record = record(&BlockSpec::new(spec.height, spec.producer, Vec::new()));
    let count = u32::try_from(spec.transactions.len()).unwrap();
    let mut credits = derived.credits;
    credits.extend(block_credits(
        count,
        &spec.donations,
        spec.producer,
        spec.payout,
    ));
    record.total_fee = derived.records.iter().map(|each| each.fee).sum();
    record.transactions = derived.records;
    record.credits = credits;
    record.votes = derived.votes;
    record.terms = derived.terms;
    record.registrations = derived.registrations;
    record.keys = derived.keys;
    record.nonces = derived.nonces;
    record.statuses = derived.statuses;
    record.assets = derived.assets;
    record.block_operations = block_operations(&spec.donations, spec.producer, spec.payout);
    record.forger_payout = spec.payout;
    record
}

/// An index file with a reader and the context the routes read.
pub struct Fixture {
    _scratch: scratch::Scratch,
    pub index: Index,
    pub context: Context,
    /// The index file.
    pub path: std::path::PathBuf,
}

impl Fixture {
    pub fn new(name: &str) -> Fixture {
        let milestones = json!({"milestones": [{
            "height": 1, "activeValidators": 1, "blockTime": BLOCK_TIME }]});
        Fixture::over(name, &milestones.to_string(), false)
    }

    /// A fixture of a network where every feature of the asset release is in force.
    pub fn seedbed(name: &str) -> Fixture {
        let milestones = json!({ "milestones": [seedbed_entry()] });
        Fixture::over(name, &milestones.to_string(), true)
    }

    /// A fixture of a network whose milestone entries are `entries`, the asset release in force.
    pub fn seedbed_over(name: &str, entries: &[Value]) -> Fixture {
        let milestones = json!({ "milestones": entries });
        Fixture::over(name, &milestones.to_string(), true)
    }

    fn over(name: &str, milestones: &str, seedbed: bool) -> Fixture {
        let scratch = scratch::Scratch::new(name);
        let path = scratch.0.join("index.sqlite");
        let mut index = Index::open(&path).expect("an index");
        index
            .pin(&ChainPin {
                chain_id: 27_668,
                genesis_hash: [0x44; 32],
                ceremony_id: [0x55; 32],
            })
            .expect("a pin");
        let network = Network::load(
            &json!({
                "name": NETWORK, "chainId": 27_668, "hrp": "tice",
                "genesisHash": "44".repeat(32), "epoch": "2026-01-01T00:00:00Z",
            })
            .to_string(),
        )
        .expect("a network");
        let milestones = match seedbed {
            true => Milestones::load_seedbed(milestones, network.hrp, 27_668),
            false => Milestones::load(milestones, network.hrp),
        }
        .expect("milestones");
        let context = Context {
            network: Arc::new(network),
            milestones: Arc::new(milestones),
            software_version: env!("CARGO_PKG_VERSION").into(),
            release: None,
            reader: Reader::open(&path, 2).expect("a reader"),
            wake: Some(index.subscribe()),
        };
        Fixture {
            _scratch: scratch,
            index,
            context,
            path,
        }
    }

    /// A second context over the same file (its own readers), for a server to own while the
    /// fixture goes on saving blocks.
    pub fn serving_context(&self) -> Context {
        Context {
            network: Arc::clone(&self.context.network),
            milestones: Arc::clone(&self.context.milestones),
            software_version: self.context.software_version.clone(),
            release: self.context.release,
            reader: Reader::open(&self.path, 2).expect("a reader"),
            wake: Some(self.index.subscribe()),
        }
    }

    /// Save the block `spec` describes, derived as the follower derives a block of a network where
    /// the asset layer is in force (a lock a claim names is read from the index).
    pub fn push_assets(&mut self, spec: &BlockSpec) {
        let record = record_assets(spec, &self.index);
        self.index.apply(&record, |_| Ok(())).expect("a block");
    }

    /// Save the block `spec` describes.
    pub fn push(&mut self, spec: &BlockSpec) {
        self.index
            .apply(&record(spec), |_| Ok(()))
            .expect("a block");
    }

    /// `POST /api<path>` with `body`.
    pub fn call(&self, path: &str, body: &Value) -> Reply {
        let bytes = serde_json::to_vec(body).expect("a body");
        respond(
            &self.context,
            Request {
                path,
                method: "POST",
                content_type: Some("application/json"),
                body: &bytes,
            },
        )
    }

    /// `POST /api<path>` with the network named and `extra` fields.
    pub fn ask(&self, path: &str, extra: Value) -> Reply {
        let mut body = json!({
            "network_identifier": { "blockchain": "iceroot", "network": NETWORK }
        });
        if let (Some(object), Some(more)) = (body.as_object_mut(), extra.as_object()) {
            object.extend(more.clone());
        }
        self.call(path, &body)
    }
}

pub fn text(address: &Address) -> String {
    address.to_text(Hrp::Tice)
}

pub fn hex(bytes: &[u8]) -> String {
    heartwood_indexer::writer::hex(bytes)
}

/// The answer's list `name` as hashes of `key` (a path of object keys).
pub fn listed(reply: &Reply, name: &str) -> Vec<Value> {
    reply.body[name].as_array().cloned().unwrap_or_default()
}
