//! The pool and the block processor answer alike to the types the asset release adds, from the
//! height an entry names up to the block that takes it (`docs/spec/assets.md` section 7: an entry
//! takes effect at the first block, at or after its height, that opens a round). The thirteen
//! operations of the asset group are `reserved_type` for a block in that window, so they are
//! `reserved_type` for the pool: the node's pool context reads the same round-aware values as the
//! processor (`next_params` and `params_for_next`), never `Milestones::at(tip + 1)`.
//!
//! The chains are real: blocks made by the production builders and signed with test keys, handed to
//! a real node thread with a pool and a manual clock. Every transaction is made by a production
//! builder and signed by a test key; nothing is altered after signing, and no block that carries a
//! refused transaction is made. The block path is the processor's decode of the same bytes under
//! the values the node's reader gives for the block (the slot the next block is in).

mod common;
mod lifted;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::{Net, Scratch};
use heartwood_blockchain::chain_state::{params_for_next, round_rules};
use heartwood_blockchain::{
    BlockProcessor, ChainRules, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts, QueueLimits,
};
use heartwood_crypto::Milestones;
use heartwood_crypto::assets::{EscrowId, SwapOffer};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction};
use heartwood_kernel::ManualClock;
use heartwood_pool::{Entry, Options, Pool};
use heartwood_primitives::{Amount, AssetId, Hrp};
use heartwood_state::State;
use heartwood_transactions::pool_query::tx_rules;
use lifted::{BLOCK_TIME, Lifted, Rules, SEATS, SetHash};
use proptest::prelude::*;

/// The election check every 24 rounds: none in the rounds these chains run.
const CADENCE: u32 = 24;
/// The accounts besides the validators (two are used).
const OTHERS: usize = 4;
/// The kinds of the asset group, in the order of their type ids (3/0 to 3/12).
const KINDS: [&str; 13] = [
    "asset_create",
    "asset_metadata_update",
    "authority_propose",
    "authority_accept",
    "authority_cancel",
    "authority_renounce",
    "asset_exit",
    "time_lock_transfer",
    "time_lock_claim",
    "htlc_lock",
    "htlc_claim",
    "htlc_refund",
    "swap",
];

/// The entry at `height` that turns on the four switches of the asset release, with the
/// parameters and the surcharges they need.
fn entry_text(height: u32) -> String {
    format!(
        r#", {{"height": {height}, "seedbed.assets": true, "seedbed.timeLocks": true,
        "seedbed.htlc": true, "seedbed.swaps": true, "timeLocks.maxEntries": 256,
        "timeLocks.minEntryWholeUnits": 1, "htlc.minLockBlocks": 10,
        "dynamicFees.addonBytes": {{"transfer": 85, "validatorUpdate": 98,
        "validatorRegistration": 98, "vote": 98, "assetCreate": 2400000,
        "assetMetadataUpdate": 32000, "authorityPropose": 32000, "authorityAccept": 32000,
        "authorityCancel": 32000, "authorityRenounce": 32000, "assetExit": 0,
        "timeLockTransfer": 32000, "timeLockClaim": 0, "htlcLock": 32000, "htlcClaim": 0,
        "htlcRefund": 0, "swap": 0}}}}"#
    )
}

fn milestones(entry: u32) -> Milestones {
    let extra =
        format!(r#""finality.rulesFrom": true, "finality.electionCheckRounds": {CADENCE},"#);
    let text = lifted::milestones_text(&extra, &entry_text(entry));
    Milestones::load_seedbed(&text, Hrp::Tice, common::CHAIN_ID).expect("the release's milestones")
}

/// The round a block in `slot` is in, on a chain of four seats by slot.
fn round_of(slot: u32) -> u32 {
    1 + slot / SEATS
}

/// The slots of the blocks of a chain (the block of height `h` is in `slots[h - 2]`; the genesis
/// block is in slot 0) and the height of the entry.
#[derive(Debug, Clone)]
struct Plan {
    slots: Vec<u32>,
    entry: u32,
}

impl Plan {
    fn slot_of(&self, height: u32) -> u32 {
        match height {
            0 | 1 => 0,
            _ => self.slots[usize::try_from(height - 2).expect("an index")],
        }
    }

    /// The first block at or above the entry that opens a round: the block that takes the entry.
    fn effective(&self) -> u32 {
        (self.entry..)
            .find(|h| round_of(self.slot_of(*h)) > round_of(self.slot_of(h - 1)))
            .expect("a block opens a round after the entry")
    }
}

/// A chain of `plan` built to the block before the effective one, and the transactions of the
/// thirteen kinds.
struct World {
    net: Arc<Net>,
    plan: Plan,
    effective: u32,
    /// `states[h]` is the state after the block of height `h` (index 0 is unused).
    states: Vec<State>,
    /// The blocks of the heights 2 to `effective - 1`.
    blocks: Vec<Vec<u8>>,
    kinds: Vec<(&'static str, Vec<u8>)>,
}

impl World {
    fn new(plan: Plan) -> World {
        let effective = plan.effective();
        let net = Arc::new(Net::with_milestones(
            u8::try_from(SEATS).expect("seats"),
            OTHERS,
            milestones(plan.entry),
        ));
        let mut chain = Lifted::new(&net);
        let mut states = vec![chain.state.clone(), chain.state.clone()];
        for height in 2..effective {
            chain.accept(plan.slot_of(height), &[]);
            states.push(chain.state.clone());
        }
        let blocks = chain.blocks.clone();
        drop(chain);
        let kinds = thirteen(&net);
        World {
            net,
            plan,
            effective,
            states,
            blocks,
            kinds,
        }
    }

    /// What the processor's decode answers to `bytes` for the block of `height` after the state
    /// before it: the values in force for the block's own slot.
    fn block_code(&self, height: u32, bytes: &[u8]) -> Option<&'static str> {
        let state = &self.states[usize::try_from(height - 1).expect("an index")];
        let rules = round_rules(&self.net.milestones, height).expect("round rules");
        let params = params_for_next(
            &self.net.milestones,
            &rules,
            state,
            self.plan.slot_of(height) * BLOCK_TIME,
        )
        .expect("the values in force");
        Transaction::<Operation>::decode(bytes, &tx_rules(params))
            .err()
            .map(|e| e.code())
    }
}

/// One transaction of each of the thirteen kinds, made by the production builders under the rules
/// of the entry's values and signed with test keys (a first transaction of the sender carries the
/// account key). They are legal in form and refer to an asset and escrows that do not exist: the
/// pool's judgement of a state that is not there is not what is measured.
fn thirteen(net: &Net) -> Vec<(&'static str, Vec<u8>)> {
    let rules = tx_rules(net.milestones.at(u32::MAX));
    assert!(rules.seedbed.assets && rules.seedbed.swaps, "the switches");
    let (sender, maker) = (&net.others[0], &net.others[1]);
    let builder = Builder::new(sender.address, 1, Amount::new(0), &net.chain_scope, &rules);
    let maker_builder = Builder::new(maker.address, 1, Amount::new(0), &net.chain_scope, &rules);
    let keys = [MemberKey {
        member: 0,
        secret: &sender.secret,
    }];
    let asset = AssetId::from_bytes([0x55; 32]);
    let escrow = EscrowId::from_bytes([0x66; 32]);
    let bounds = rules.time_locks.expect("the time-lock bounds");
    let offer =
        SwapOffer::new(maker.address, asset, 10, AssetId::ROOT, 10, 100_000, 1).expect("an offer");
    let witness = maker_builder
        .sign_offer(
            &offer,
            &[MemberKey {
                member: 0,
                secret: &maker.secret,
            }],
            true,
        )
        .expect("the maker's witness");
    let unsigned = [
        builder.asset_create("Test asset", "TST", 6, 1_000_000, None, &[]),
        builder.asset_metadata_update(asset, None),
        builder.authority_propose(asset, maker.address),
        builder.authority_accept(asset),
        builder.authority_cancel(asset),
        builder.authority_renounce(asset),
        builder.asset_exit(asset, 5),
        builder.time_lock_transfer(asset, &[(maker.address, 1_000_000, bounds.last_slot / 2)]),
        builder.time_lock_claim(asset, &[escrow]),
        builder.htlc_lock(asset, maker.address, 1_000_000, [7; 32], 100_000),
        builder.htlc_claim(asset, escrow, [9; 32]),
        builder.htlc_refund(asset, escrow),
        builder.swap(offer, witness),
    ];
    KINDS
        .into_iter()
        .zip(unsigned)
        .map(|(kind, unsigned)| {
            let unsigned = unsigned.unwrap_or_else(|e| panic!("{kind}: {e}"));
            let made = builder
                .sign(&unsigned, &keys)
                .unwrap_or_else(|e| panic!("{kind}: {e}"));
            (kind, made.bytes().to_vec())
        })
        .collect()
}

/// An `ASSET_CREATE` by `others[0]` for the block after `state`, at the fee floor of the values
/// `params`.
fn creation_at(
    net: &Net,
    state: &State,
    params: &heartwood_crypto::Params,
) -> Transaction<Operation> {
    let rules = tx_rules(params);
    let ctx = ChainRules::block_context_in(net, state.height() + 1, params);
    let sender = &net.others[0];
    let nonce = state
        .ledger()
        .account(&sender.address)
        .map_or(0, |a| a.nonce())
        + 1;
    let mut fee = 0u128;
    for _ in 0..4 {
        let builder = Builder::new(
            sender.address,
            nonce,
            Amount::new(fee),
            &net.chain_scope,
            &rules,
        );
        let unsigned = builder
            .asset_create("Test asset", "TST", 6, 1_000_000, None, &[])
            .expect("a creation");
        let transaction = builder
            .sign(
                &unsigned,
                &[MemberKey {
                    member: 0,
                    secret: &sender.secret,
                }],
            )
            .expect("signed");
        let floor = heartwood_transactions::handlers::transaction::fee_floor(&ctx, &transaction)
            .expect("a fee floor");
        if fee >= floor {
            return transaction;
        }
        fee = floor;
    }
    panic!("the fee did not settle");
}

/// `offset_ms` milliseconds into `slot`, in milliseconds after the epoch.
fn at_slot(slot: u32, offset_ms: i64) -> i64 {
    i64::from(slot * BLOCK_TIME) * 1000 + offset_ms
}

/// A scratch directory of its own: the tests of this file run in parallel in one process.
fn scratch(name: &str) -> Scratch {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    Scratch::new(&format!("{name}-{}", COUNT.fetch_add(1, Ordering::SeqCst)))
}

/// A node of `net` with a pool, whose clock is `clock`.
fn spawn(net: &Arc<Net>, scratch: &Scratch, clock: &Arc<ManualClock>) -> Node {
    let config = NodeConfig {
        rules: Rules(Arc::clone(net)),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: 256 * 1024 * 1024,
    };
    let mut parts = NodeParts::new(Arc::clone(clock) as Arc<dyn heartwood_kernel::Clock>);
    let pool = Pool::open(Options::defaults(&scratch.dir.join("pool"), 2), None).expect("a pool");
    parts.pool = Some(Box::new(pool));
    Node::spawn(config, parts, BlockProcessor).expect("the node starts")
}

/// Hand `block` to the node and wait until it judged it.
fn hand(handle: &NodeHandle, block: &[u8], height: u32) {
    handle
        .handle_incoming_block(
            IncomingBlock {
                bytes: block.to_vec(),
            },
            false,
        )
        .expect("queued");
    // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
    for _ in 0..6_000 {
        if handle.status().expect("a status").height >= height {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("the node did not reach height {height}");
}

/// What the pool answered to a kind at a height and what the block path answers.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    height: u32,
    kind: &'static str,
    pool: String,
    block: Option<&'static str>,
}

/// The node's pool and the processor's decode, asked about every kind with the tip at each height
/// from 1 up to the block before the effective one and then at the effective block: the clock is
/// `offset(height)` milliseconds into the slot of the next block.
fn walk(world: &World, offset: &dyn Fn(u32) -> i64) -> Vec<Row> {
    let scratch = scratch("ac-pool-window");
    let clock = Arc::new(ManualClock::new(0));
    let node = spawn(&world.net, &scratch, &clock);
    let handle = node.handle();
    let mut rows = Vec::new();
    for height in 2..=world.effective {
        clock.set(at_slot(world.plan.slot_of(height), offset(height)));
        for (kind, bytes) in &world.kinds {
            let posted = handle
                .post_transactions_blocking(vec![Entry {
                    bytes: bytes.clone(),
                }])
                .expect("a batch");
            let pool = posted.refused.first().map_or_else(
                || "ok".to_owned(),
                |refused| refused.refusal.reason.to_owned(),
            );
            rows.push(Row {
                height,
                kind,
                pool,
                block: world.block_code(height, bytes),
            });
        }
        if height < world.effective {
            let block = &world.blocks[usize::try_from(height - 2).expect("an index")];
            hand(&handle, block, height);
        }
    }
    node.stop().expect("a clean stop");
    rows
}

/// What the rows must show: below the effective block both answer `reserved_type` for every kind;
/// at it neither does.
fn judge(world: &World, rows: &[Row]) {
    assert_eq!(
        rows.len(),
        KINDS.len() * usize::try_from(world.effective - 1).expect("a count"),
        "every kind at every height"
    );
    for row in rows {
        if row.height < world.effective {
            assert_eq!(row.pool, "reserved_type", "{row:?}");
            assert_eq!(row.block, Some("reserved_type"), "{row:?}");
        } else {
            assert_ne!(row.pool, "reserved_type", "{row:?}");
            assert_eq!(row.block, None, "{row:?}");
        }
    }
}

fn contiguous(entry: u32) -> Plan {
    Plan {
        slots: (1..40).collect(),
        entry,
    }
}

#[test]
fn an_entry_inside_a_round_leaves_the_new_types_reserved_for_the_pool_until_the_round_opens() {
    // Heights 2 to 40 in slots 1 to 39: rounds of four slots, round 2 opens at height 5 (slot 4),
    // round 3 at height 9. The entry at height 6 is inside round 2; the window is 6, 7 and 8.
    let world = World::new(contiguous(6));
    assert_eq!(world.effective, 9);
    let rows = walk(&world, &|_| 500);
    judge(&world, &rows);
    let window: Vec<u32> = rows
        .iter()
        .filter(|row| row.kind == "swap" && row.height >= 6 && row.height < 9)
        .map(|row| row.height)
        .collect();
    assert_eq!(window, [6, 7, 8]);
}

#[test]
fn a_silent_slot_moves_the_effective_block_and_the_pool_follows_the_block() {
    // Slots 4 and 5 are silent: height 5 is in slot 6 and opens round 2, height 6 is in slot 7,
    // height 7 in slot 8 opens round 3. The entry at 6 takes effect at 7: the window is {6}.
    let plan = Plan {
        slots: [1, 2, 3, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18].to_vec(),
        entry: 6,
    };
    let world = World::new(plan);
    assert_eq!(world.effective, 7);
    judge(&world, &walk(&world, &|_| 7_500));
}

#[test]
fn an_entry_on_a_block_that_opens_a_round_has_no_window_and_both_take_the_types_at_once() {
    let world = World::new(contiguous(5));
    assert_eq!(world.effective, 5);
    judge(&world, &walk(&world, &|_| 0));
}

#[test]
fn at_the_effective_block_the_pool_and_the_block_accept_a_valid_creation() {
    let world = World::new(contiguous(6));
    let height = world.effective;
    let slot = world.plan.slot_of(height);
    let tip_state = &world.states[usize::try_from(height - 1).expect("an index")];
    let rules = round_rules(&world.net.milestones, height).expect("round rules");
    let params = params_for_next(&world.net.milestones, &rules, tip_state, slot * BLOCK_TIME)
        .expect("the values in force");
    assert!(params.seedbed_features().assets, "the entry is in force");
    let creation = creation_at(&world.net, tip_state, params);

    // The node, with its clock in the slot of the block that opens the round.
    let scratch = scratch("ac-pool-window-accept");
    let clock = Arc::new(ManualClock::new(at_slot(slot, 500)));
    let node = spawn(&world.net, &scratch, &clock);
    let handle = node.handle();
    for (index, block) in world.blocks.iter().enumerate() {
        hand(&handle, block, u32::try_from(index).expect("a height") + 2);
    }
    let posted = handle
        .post_transactions_blocking(vec![Entry {
            bytes: creation.bytes().to_vec(),
        }])
        .expect("a batch");
    assert_eq!(posted.accepted, [creation.id()], "{:?}", posted.refused);
    let candidates = handle
        .collate_blocking(false, Vec::new())
        .expect("candidates");
    assert_eq!(candidates, [creation.bytes().to_vec()]);

    // The block that opens the round, with the creation in it, is accepted and makes the layer.
    let mut chain = Lifted::new(&world.net);
    for block in &world.blocks {
        chain.apply(block.clone()).expect("a block of the chain");
    }
    let bytes = chain.forge(slot, std::slice::from_ref(&creation), SetHash::Round);
    chain.apply(bytes).expect("the block with the creation");
    assert_eq!(chain.state.ledger().assets().expect("the layer").len(), 1);
    node.stop().expect("a clean stop");
}

/// A plan from draws: the gap (0 to 2 silent slots) before each block, and the entry's height.
fn plan_from(gaps: &[u32], entry_pick: u32) -> Plan {
    let mut slots = Vec::new();
    let mut slot = 0;
    for gap in gaps {
        slot += 1 + gap;
        slots.push(slot);
    }
    let entry = 2 + entry_pick % 11;
    Plan { slots, entry }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 12, ..ProptestConfig::default() })]

    /// On a chain with silent slots, an entry at any height and a clock anywhere in the slot of the
    /// next block, the pool answers every kind as the block path does: `reserved_type` at every
    /// height below the effective block, and the type as taken at it.
    #[test]
    fn the_pool_answers_as_the_block_path_does_across_the_window(
        gaps in proptest::collection::vec(0u32..3, 30),
        entry_pick in 0u32..11,
        offsets in proptest::collection::vec(0i64..8_000, 8),
    ) {
        let world = World::new(plan_from(&gaps, entry_pick));
        let rows = walk(&world, &|height| {
            offsets[usize::try_from(height).expect("an index") % offsets.len()]
        });
        judge(&world, &rows);
        for row in &rows {
            // The two paths give the same answer wherever the block path answers a refusal.
            if let Some(code) = row.block {
                prop_assert_eq!(&row.pool, code);
            }
        }
    }
}
