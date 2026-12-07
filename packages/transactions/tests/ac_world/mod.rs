//! What the tests of the asset rules share: a chain whose milestone turns `seedbed.assets` on, a
//! ledger with the asset layer, accounts with real keys, and transactions made with the production
//! builders, signed honestly and judged by the production staged judgement
//! ([`heartwood_transactions::handlers::transaction::apply_transaction`]): the witness, the pause
//! filter, the operation's own checks, the base checks and the effects, in that order. No
//! signature is altered and no body is built by hand.

#![allow(dead_code)] // each test file uses some of it

use std::sync::OnceLock;

use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{
    MemberKey, Transaction, TxRules, UnsignedTransaction, public_key_of,
};
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    Address, Amount, AnySecretKey, AssetId, ChainIdentity, Hrp, SigningContext, SigningScope,
};
use heartwood_state::finality::stall::Pause;
use heartwood_state::supply::check_supply;
use heartwood_state::{ApplyContext, Ledger};
use heartwood_transactions::errors::TxError;
use heartwood_transactions::handlers::transaction::{apply_transaction, fee_floor};

pub const ROOT: AssetId = AssetId::ROOT;
pub const ONE_ROOT: u128 = 1_000_000_000_000_000_000;
pub const BURN_MINIMUM: u128 = 20_000_000_000_000_000;
pub const MIN_FEE: u128 = 31_250_000_000_000;

/// The milestone: `seedbed.assets` on from height 1 and the release's surcharges at the base rate
/// of 3.125 x 10^13 (1 ROOT is 32,000 `addonBytes`).
const MILESTONES: &str = r#"{"milestones": [
    {"height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1],
     "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
     "block.maxPayload": 4194304, "block.maxTransactionBytes": 32768,
     "validator.revokeDelay": 5, "names.listVersion": 1, "burn.minimumAmount": "20000000000000000",
     "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
     "dynamicFees.addonBytes": {"transfer": 85, "assetCreate": 2400000, "assetMetadataUpdate": 32000,
       "authorityPropose": 32000, "authorityAccept": 32000, "authorityCancel": 32000,
       "authorityRenounce": 32000, "assetExit": 0},
     "seedbed.assets": true}
]}"#;

/// Every switch of the asset release on, with the parameters of the AC devnets: 256 entries, a
/// whole unit as the entry minimum, 10 blocks as the least lock; time locks and swaps cost nothing
/// beyond the size, a lock and a transfer's entries 1 ROOT each.
const FULL: &str = r#"{"milestones": [
    {"height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1],
     "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
     "block.maxPayload": 4194304, "block.maxTransactionBytes": 32768,
     "validator.revokeDelay": 5, "names.listVersion": 1, "burn.minimumAmount": "20000000000000000",
     "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
     "dynamicFees.addonBytes": {"transfer": 85, "assetCreate": 2400000, "assetMetadataUpdate": 32000,
       "authorityPropose": 32000, "authorityAccept": 32000, "authorityCancel": 32000,
       "authorityRenounce": 32000, "assetExit": 0, "timeLockTransfer": 32000, "timeLockClaim": 0,
       "htlcLock": 32000, "htlcClaim": 0, "htlcRefund": 0, "swap": 0},
     "seedbed.assets": true, "seedbed.timeLocks": true, "seedbed.htlc": true, "seedbed.swaps": true,
     "timeLocks.maxEntries": 256, "timeLocks.minEntryWholeUnits": 1, "htlc.minLockBlocks": 10}
]}"#;

const OFF: &str = r#"{"milestones": [
    {"height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1],
     "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
     "block.maxPayload": 4194304, "block.maxTransactionBytes": 32768,
     "validator.revokeDelay": 5, "names.listVersion": 1, "burn.minimumAmount": "20000000000000000",
     "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
     "dynamicFees.addonBytes": {"transfer": 85}}
]}"#;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

pub fn milestones() -> &'static Milestones {
    static M: OnceLock<Milestones> = OnceLock::new();
    M.get_or_init(|| Milestones::load(MILESTONES, Hrp::Tice).expect("milestones"))
}

/// The chain with every switch of the asset release on.
pub fn milestones_full() -> &'static Milestones {
    static M: OnceLock<Milestones> = OnceLock::new();
    M.get_or_init(|| Milestones::load(FULL, Hrp::Tice).expect("milestones"))
}

/// The same chain with every switch off.
pub fn milestones_off() -> &'static Milestones {
    static M: OnceLock<Milestones> = OnceLock::new();
    M.get_or_init(|| Milestones::load(OFF, Hrp::Tice).expect("milestones"))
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

/// The decoder's rules with `seedbed.assets` on.
pub fn rules_on() -> TxRules {
    let mut rules = TxRules::default();
    rules.seedbed.assets = true;
    rules
}

/// The decoder's rules with every switch of the asset release on and the time-lock bounds.
pub fn rules_full() -> TxRules {
    heartwood_transactions::pool_query::tx_rules(milestones_full().at(2))
}

/// An account: its key and the nonce of its next transaction.
pub struct Actor {
    pub secret: AnySecretKey,
    pub address: Address,
    pub next_nonce: u64,
}

impl Actor {
    pub fn new() -> Actor {
        selftest::run().expect("the verifier's self-test");
        let secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
        Actor {
            address: Address::from_public_key(&public_key_of(&secret)),
            secret,
            next_nonce: 1,
        }
    }
}

/// One ledger with the asset layer, judged at the heights the tests name.
pub struct World {
    pub ledger: Ledger,
    pub scope: SigningScope,
    pub rules: TxRules,
    pub params: &'static Milestones,
    /// The slot of the block judged (`ApplyContext::slot`).
    pub slot: u32,
    /// The finalized height as of the parent block (`ApplyContext::finalized_height`).
    pub finalized: Option<u32>,
    /// The fees taken from senders so far: they leave the balances and are paid out by the block.
    pub fees_paid: u128,
}

impl World {
    pub fn new() -> World {
        let mut ledger = Ledger::new();
        ledger.activate_assets(1).expect("the asset layer");
        World {
            ledger,
            scope: scope(),
            rules: rules_on(),
            params: milestones(),
            slot: 0,
            finalized: None,
            fees_paid: 0,
        }
    }

    /// A world whose milestone and decoding rules have every switch of the release on.
    pub fn full() -> World {
        let mut world = World {
            rules: rules_full(),
            params: milestones_full(),
            ..World::new()
        };
        world.ledger.activate_escrow(1).expect("the escrow");
        world
    }

    /// A world whose milestone and decoding rules have every switch off (the layer exists, so the
    /// guard and not the missing layer answers).
    pub fn switched_off() -> World {
        World {
            rules: TxRules::default(),
            params: milestones_off(),
            ..World::new()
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

    pub fn balance(&self, address: Address, asset: AssetId) -> u128 {
        self.ledger
            .account(&address)
            .map_or(0, |account| account.balance(asset).units())
    }

    pub fn ctx(&self, height: u32) -> ApplyContext<'_> {
        let params: &Params = self.params.at(height);
        ApplyContext {
            height,
            params,
            scope: &self.scope,
            policy: &POLICY,
            slot: self.slot,
            finalized_height: self.finalized,
        }
    }

    /// The transaction of `who` with `nonce` paying `fee` (or its floor), the body from `body`.
    pub fn make(
        &self,
        height: u32,
        who: &Actor,
        nonce: u64,
        fee: Option<u128>,
        body: &dyn Fn(&Builder<'_>) -> UnsignedTransaction<Operation>,
    ) -> Transaction<Operation> {
        let key = [MemberKey {
            member: 0,
            secret: &who.secret,
        }];
        let sign = |fee: u128| {
            let builder = Builder::new(
                who.address,
                nonce,
                Amount::new(fee),
                &self.scope,
                &self.rules,
            );
            builder.sign(&body(&builder), &key).expect("signed")
        };
        let fee = match fee {
            Some(fee) => fee,
            None => fee_floor(&self.ctx(height), &sign(0)).expect("a floor"),
        };
        sign(fee)
    }

    pub fn apply(&mut self, height: u32, tx: &Transaction<Operation>) -> Result<(), TxError> {
        self.apply_paused(height, tx, Pause::Free)
    }

    pub fn apply_paused(
        &mut self,
        height: u32,
        tx: &Transaction<Operation>,
        pause: Pause,
    ) -> Result<(), TxError> {
        let params: &Params = self.params.at(height);
        let context = ApplyContext {
            height,
            params,
            scope: &self.scope,
            policy: &POLICY,
            slot: self.slot,
            finalized_height: self.finalized,
        };
        let verdict = apply_transaction(&context, &mut self.ledger, tx, pause);
        if verdict.is_ok() {
            self.pay_out(tx.unsigned().fee);
        }
        verdict
    }

    /// `who` sends the transaction the body builds, paying its floor; on success the next nonce
    /// advances.
    pub fn send(
        &mut self,
        height: u32,
        who: &mut Actor,
        body: &dyn Fn(&Builder<'_>) -> UnsignedTransaction<Operation>,
    ) -> Result<(), TxError> {
        let tx = self.make(height, who, who.next_nonce, None, body);
        let verdict = self.apply(height, &tx);
        if verdict.is_ok() {
            who.next_nonce += 1;
        }
        verdict
    }

    /// The code of a refusal, `None` for an acceptance or an error that has no code.
    pub fn code(verdict: Result<(), TxError>) -> Option<&'static str> {
        verdict.err().and_then(|error| error.code())
    }

    /// What a block does with a fee: the burned part (9,000 basis points, rounded down) leaves the
    /// supply, the rest goes to the producer's account.
    fn pay_out(&mut self, fee: u128) {
        let burned = fee / 10_000 * 9_000 + fee % 10_000 * 9_000 / 10_000;
        self.fees_paid += fee;
        self.ledger
            .record_burned(ROOT, Amount::new(burned))
            .expect("burned");
        let producer = Address::from_bytes([0xfe; 32]);
        self.ledger
            .credit(producer, ROOT, Amount::new(fee - burned))
            .expect("the producer's share");
    }

    /// The supply invariant of every asset after each block's payout: the units in balances and in
    /// the escrow are `hosted`, and `hosted = issued - burned - migrated_out`.
    pub fn check(&self, height: u32) {
        check_supply(&self.ledger, height).expect("the supply invariant holds");
    }
}

/// The AssetID of the creation `who` sends with `nonce` on this chain.
pub fn asset_of(who: &Address, nonce: u64) -> AssetId {
    let chain = scope().chain;
    heartwood_crypto::assets::native_asset_id(chain.chain_id, &chain.genesis_hash, who, nonce)
}

/// A signed ROOT burn, made once per process: the carrier of a rule environment in the tests that
/// run a rule without the staged judgement (the rules read the sender and the nonce the test names).
pub fn carrier() -> Transaction<Operation> {
    static CARRIER: OnceLock<Transaction<Operation>> = OnceLock::new();
    CARRIER
        .get_or_init(|| {
            let who = Actor::new();
            let world = World::new();
            world.make(2, &who, 2, Some(0), &|b| {
                b.burn(Amount::new(BURN_MINIMUM)).expect("a burn")
            })
        })
        .clone()
}

/// Signed ROOT burns that differ by their fee, made once per process: carriers whose transaction ids
/// differ, for the tests that run a rule without the staged judgement and need distinct ids (the
/// entries a time-locked transfer or a lock opens are named by the transaction's id).
pub fn carriers(count: usize) -> &'static [Transaction<Operation>] {
    static CARRIERS: OnceLock<Vec<Transaction<Operation>>> = OnceLock::new();
    let all = CARRIERS.get_or_init(|| {
        let who = Actor::new();
        let world = World::new();
        (0..64_u128)
            .map(|index| {
                world.make(2, &who, 2, Some(index), &|b| {
                    b.burn(Amount::new(BURN_MINIMUM)).expect("a burn")
                })
            })
            .collect()
    });
    &all[..count.min(all.len())]
}
