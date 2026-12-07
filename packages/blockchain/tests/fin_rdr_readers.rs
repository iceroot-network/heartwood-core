//! The readers of the node thread on a chain by slot with a milestone entry above height 1 and
//! missed slots: the pool's context, the collation's limits and the pool restored at start read the
//! entry from the block that opens a round at or after its height, as the processor does, and not
//! from the entry's position by height.
//!
//! The chain is the late chain of `fin_rdr_values.rs`: four seats; round 2 holds heights 5 to 7
//! (slot 7 is missed), round 3 holds heights 8 to 11 and round 4 opens at height 12. An entry at
//! height 9 changes the first tier; by height it would take effect at height 9, by slot at
//! height 12. Every block is built with the production builders and signed by the validator whose
//! slot it is; the pool is a double that records the values it was handed.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{BURN_MINIMUM, Net, SECONDARY, Scratch, TIERS};
use heartwood_blockchain::chain_state::params_for_next;
use heartwood_blockchain::{
    BlockProcessor, ChainRules, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts, PoolSteps,
    QueueLimits,
};
use heartwood_crypto::blocks::{
    BlockHeader, BlockWitness, BodyEntry, economics_hash, encode_block, header_id, summarise_body,
};
use heartwood_crypto::transactions::TransactionId;
use heartwood_crypto::{Milestones, Params};
use heartwood_kernel::ManualClock;
use heartwood_pool::{AddError, BatchResult, Changes, Collated, Entry, PoolContext};
use heartwood_primitives::signing::sign;
use heartwood_primitives::{Address, Amount, Hrp, SigningTag};
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::round_state::{RewardRules, plan_round};
use heartwood_state::{ApplyContext, State};

const SEATS: u32 = 4;
const BLOCK_TIME: u32 = 8;
const NEW_TIER: u128 = 1_500_000_000_000_000_000;

/// The slots of the late chain's blocks, heights 2 to 12.
const LATE_SLOTS: [u32; 11] = [1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12];

/// A file by slot with an entry at height 9 that changes the first tier.
fn milestones() -> Milestones {
    let text = format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {SEATS}, "blockTime": {BLOCK_TIME},
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85, "validatorUpdate": 98}}, "names.listVersion": 1,
        "burn.minimumAmount": "{BURN_MINIMUM}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500, "finality.roundsBySlot": true,
        "donations": [{{"address": "{}", "basisPoints": 500}}, {{"address": "{}", "basisPoints": 250}}]}},
        {{"height": 9, "reward.tiers": ["{NEW_TIER}", "{}", "{}", "{}", "{}"]}}]}}"#,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
        Address::from_bytes([0x61; 32]).to_text(Hrp::Tice),
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
    );
    Milestones::load(&text, Hrp::Tice).expect("the milestones by slot")
}

fn net() -> Arc<Net> {
    Arc::new(Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        2,
        milestones(),
    ))
}

fn is_new(params: &Params) -> bool {
    params.reward_tiers.expect("tiers")[0] == NEW_TIER
}

/// The bytes of the block in `slot` over the state `state`, signed by the producer of the slot.
fn forge(net: &Net, state: &State, slot: u32) -> Vec<u8> {
    let tip = *state.tip();
    let height = tip.height + 1;
    let timestamp = slot * BLOCK_TIME;
    let rules =
        heartwood_blockchain::chain_state::round_rules(&net.milestones, height).expect("rules");
    let params = params_for_next(&net.milestones, &rules, state, timestamp).expect("the values");
    let number = 1 + slot / SEATS;
    let round = if number > state.round().number() {
        plan_round(state.ledger(), number, params).expect("a planned round")
    } else {
        state.round().clone()
    };
    let producer = round.order()[usize::try_from(slot % SEATS).expect("index")];
    let rewards = RewardRules::from_params_in(&rules, params).expect("reward rules");
    let rank = round.rank_of(&producer).expect("a seated producer");
    let reward = rewards.tier_amount(rank).expect("a tier").units();
    let economics = block_economics(
        &EconomicsRules::from_params(params).expect("economics rules"),
        producer,
        Amount::new(reward),
        &[],
    )
    .expect("economic results");
    let entries: Vec<BodyEntry<'_>> = Vec::new();
    let summary = summarise_body(&entries).expect("a summary");
    let header = BlockHeader {
        version: 1,
        timestamp,
        height,
        previous_block: *tip.id.as_bytes(),
        number_of_transactions: summary.count,
        total_fee: 0,
        reward,
        payload_length: summary.payload_length,
        payload_root: summary.payload_root,
        witness_root: summary.witness_root,
        economics_hash: economics_hash(&economics.results()).expect("a hash"),
        producer: *producer.as_bytes(),
        max_height_previously_forged: 0,
        max_height_prevoted: 0,
        validator_set_hash: [0; 32],
    };
    let id = header_id(&header).expect("an id");
    let signature = sign(
        &net.validator_of(&producer).consensus,
        &net.chain_scope.message(SigningTag::Block, id.as_bytes()),
    )
    .expect("a signature");
    encode_block::<&[u8]>(&header, &BlockWitness::Signature(signature), &[]).expect("a block")
}

/// The blocks of `slots` in order, built on a mirror state.
fn blocks(net: &Net, slots: &[u32]) -> Vec<Vec<u8>> {
    let mut state = net.genesis_state();
    slots
        .iter()
        .map(|slot| {
            let bytes = forge(net, &state, *slot);
            net.process(&mut state, bytes.clone(), u32::MAX)
                .unwrap_or_else(|error| panic!("the block in slot {slot}: {error}"));
            bytes
        })
        .collect()
}

/// What the pool double was handed: whether the entry was in the values of each call.
#[derive(Default)]
struct Seen {
    collated: Vec<bool>,
    unconfirmed: Vec<bool>,
    restored: Vec<bool>,
}

struct Recording(Arc<Mutex<Seen>>);

impl PoolSteps for Recording {
    fn restore(&mut self, ctx: &mut PoolContext<'_>) -> Result<Changes, AddError> {
        self.0
            .lock()
            .unwrap()
            .restored
            .push(is_new(ctx.apply.params));
        Ok(Changes::default())
    }

    fn add_batch(
        &mut self,
        _entries: &[Entry],
        _ctx: &mut PoolContext<'_>,
    ) -> Result<BatchResult, AddError> {
        Ok(BatchResult::default())
    }

    fn collate(
        &mut self,
        ctx: &mut PoolContext<'_>,
        _exclude: &[TransactionId],
    ) -> Result<Collated, AddError> {
        self.0
            .lock()
            .unwrap()
            .collated
            .push(is_new(ctx.apply.params));
        Ok(Collated::default())
    }

    fn unconfirmed(&self, _exclude: &[TransactionId], params: &Params) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().unconfirmed.push(is_new(params));
        Vec::new()
    }

    fn remove_forged(
        &mut self,
        _forged: &[TransactionId],
        _ctx: &mut PoolContext<'_>,
    ) -> Result<Changes, AddError> {
        Ok(Changes::default())
    }

    fn readd(
        &mut self,
        _entries: &[Entry],
        _ctx: &mut PoolContext<'_>,
    ) -> Result<Changes, AddError> {
        Ok(Changes::default())
    }

    fn size(&self) -> usize {
        0
    }

    fn by_arrival(&self, _offset: usize, _limit: usize) -> Vec<TransactionId> {
        Vec::new()
    }

    fn get(&self, _id: &TransactionId) -> Option<Vec<u8>> {
        None
    }

    fn highest_nonce(&self, _sender: &[u8; 32]) -> Option<u64> {
        None
    }
}

/// The rules of the network, shared with the test.
struct Rules(Arc<Net>);

impl ChainRules for Rules {
    fn milestones(&self) -> &Milestones {
        self.0.milestones()
    }

    fn genesis_context(&self) -> ApplyContext<'_> {
        self.0.genesis_context()
    }

    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        self.0.block_context(height)
    }
}

/// The clock reading, in milliseconds, at the start of `slot`.
fn at_slot_ms(slot: u32) -> i64 {
    i64::from(slot * BLOCK_TIME) * 1_000
}

fn spawn(
    net: &Arc<Net>,
    scratch: &Scratch,
    clock: &Arc<ManualClock>,
    seen: &Arc<Mutex<Seen>>,
) -> Node {
    let mut parts = NodeParts::new(clock.clone());
    parts.pool = Some(Box::new(Recording(Arc::clone(seen))));
    Node::spawn(
        NodeConfig {
            rules: Rules(Arc::clone(net)),
            pinned: net.pinned.clone(),
            genesis_bytes: net.genesis.bytes.clone(),
            settings: scratch.settings(),
            epoch_seconds: 0,
            limits: QueueLimits::default(),
            journal_budget: 256 * 1024 * 1024,
        },
        parts,
        BlockProcessor,
    )
    .expect("the node starts")
}

fn wait_height(handle: &NodeHandle, height: u32) {
    for _ in 0..6_000 {
        if handle.status().expect("a status").height >= height {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for height {height}");
}

fn feed(handle: &NodeHandle, blocks: &[Vec<u8>]) {
    for bytes in blocks {
        handle
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            )
            .expect("queued");
    }
}

#[test]
fn the_pool_and_the_collation_read_the_entry_from_the_block_that_opens_a_round_at_or_after_it() {
    let net = net();
    // By height the entry is in force from height 9, the first block after the tip below.
    assert!(!is_new(net.milestones.at(8)));
    assert!(is_new(net.milestones.at(9)));
    let all = blocks(&net, &LATE_SLOTS);
    let scratch = Scratch::new("rdr-pool");
    let clock = Arc::new(ManualClock::new(at_slot_ms(9)));
    let seen = Arc::new(Mutex::new(Seen::default()));
    let node = spawn(&net, &scratch, &clock, &seen);
    let handle = node.handle();

    // The tip is height 8 (slot 8, the opener of round 3) and the clock is in slot 9: the next
    // block is in round 3, which the entry does not reach.
    feed(&handle, &all[..7]);
    wait_height(&handle, 8);
    handle
        .collate_blocking(true, Vec::new())
        .expect("a collation");
    handle
        .collate_blocking(false, Vec::new())
        .expect("the held ones");
    // The tip is height 11, the last block of round 3; the clock is in slot 11, still round 3.
    feed(&handle, &all[7..10]);
    clock.set(at_slot_ms(11));
    wait_height(&handle, 11);
    handle
        .collate_blocking(true, Vec::new())
        .expect("a collation");
    handle
        .collate_blocking(false, Vec::new())
        .expect("the held ones");
    // The clock reaches slot 12, which opens round 4 at height 12: the entry takes effect.
    clock.set(at_slot_ms(12));
    handle
        .collate_blocking(true, Vec::new())
        .expect("a collation");
    handle
        .collate_blocking(false, Vec::new())
        .expect("the held ones");
    node.stop().expect("a clean stop");

    let seen = seen.lock().unwrap();
    assert_eq!(seen.collated, vec![false, false, true]);
    assert_eq!(seen.unconfirmed, vec![false, false, true]);
}

#[test]
fn the_pool_put_back_at_start_reads_the_entry_of_the_clock_s_round() {
    let net = net();
    let all = blocks(&net, &LATE_SLOTS);
    let scratch = Scratch::new("rdr-restore");
    let clock = Arc::new(ManualClock::new(at_slot_ms(11)));
    let seen = Arc::new(Mutex::new(Seen::default()));
    let node = spawn(&net, &scratch, &clock, &seen);
    let handle = node.handle();
    feed(&handle, &all[..10]);
    wait_height(&handle, 11);
    node.stop().expect("a clean stop");
    // A restart at height 11 with the clock in slot 11: round 3, the old values; by height the
    // block at height 12 would be under the entry.
    let node = spawn(&net, &scratch, &clock, &seen);
    node.stop().expect("a clean stop");
    // A restart with the clock in slot 12 foresees the opener of round 4.
    clock.set(at_slot_ms(12));
    let node = spawn(&net, &scratch, &clock, &seen);
    node.stop().expect("a clean stop");
    assert_eq!(seen.lock().unwrap().restored, vec![false, false, true]);
}

#[test]
fn the_height_that_opened_the_round_of_the_tip_is_what_the_version_floor_reads() {
    use heartwood_blockchain::chain_state::tip_opened_at;
    use heartwood_kernel::config::floor::check;

    let net = net();
    let mut state = net.genesis_state();
    let mut opened = Vec::new();
    for slot in LATE_SLOTS {
        let bytes = forge(&net, &state, slot);
        net.process(&mut state, bytes, u32::MAX)
            .unwrap_or_else(|error| panic!("the block in slot {slot}: {error}"));
        opened.push((state.height(), tip_opened_at(&net.milestones, &state)));
    }
    // Round 2 opened at height 5, round 3 at height 8, round 4 at height 12.
    let want: Vec<(u32, Option<u32>)> = vec![
        (2, Some(1)),
        (3, Some(1)),
        (4, Some(1)),
        (5, Some(5)),
        (6, Some(5)),
        (7, Some(5)),
        (8, Some(8)),
        (9, Some(8)),
        (10, Some(8)),
        (11, Some(8)),
        (12, Some(12)),
    ];
    assert_eq!(opened, want);
    // The entry at height 9 sets a first tier only; the floor reads which entry is in force from
    // the height the tip's round opened at: not at height 10 (opened at 8), yes at height 12.
    let gate = |_: &str, params: &Params, _: &str| !is_new(params);
    let at = |height: u32, opened: Option<u32>| {
        check(&net.milestones, "1.0.0", "devnet", height, opened, &gate)
    };
    assert!(at(10, Some(8)).is_ok_and(|later| later.len() == 1));
    assert!(at(10, None).is_err());
    assert!(at(12, Some(12)).is_err());
}
