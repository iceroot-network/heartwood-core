//! When a stake counts: the order of events of the 5 % rule on a 53-seat chain, at the tip the
//! node's committed view serves to the API (`votes.md` sections 2 to 4, `blocks.md` Round start).
//!
//! The chain is the production one in process: a genesis block with 53 registered validators, real
//! signed transactions and blocks by the scheduled producers, run through the block processor and
//! the committed view exactly as the node thread does it (the ranking table is taken from the
//! state the moment a block starts a round). No node set, no clock, no crafted input.
//!
//! The sequence is that of scenario S-ID-L05, at the heights of the first `id-b` run: an account
//! with a vote is paid over the supply threshold in block 9 (round 1), is paid under it again in
//! block 69 (round 2, the devnet's `below` step), and the reading of the first validator's
//! `ranking.vote_weight` and `ranking.voters` is taken at the tips the scenario records at: 7
//! (base), 53 (end of round 1), 58, and 106 (end of round 2), 111, with every height between
//! kept in the log. A second chain funds the account in block 106 itself, the block that ends
//! round 2.
//!
//! The same blocks are then fed through the node thread's queue, one at a time, and the ranking
//! the node's committed view serves (what the API reads) is compared with the table taken above
//! at every tip: the tip that ends round 2 serves round 3's table and the tip before it round 2's.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use common::{Knobs, LATE, Limits, Net, Scratch, validator_name};
use heartwood_blockchain::{
    BlockProcessor, ChainRules, Committed, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts,
    QueueLimits,
};
use heartwood_crypto::Milestones;
use heartwood_kernel::ManualClock;
use heartwood_primitives::{Address, AssetId, Name};
use heartwood_state::ApplyContext;
use heartwood_state::accounts::VoteWeightRules;
use heartwood_state::accounts::vote_weights::vote_weights_at_snapshot;
use heartwood_state::dpos::{RankTable, rank_table, take_snapshot};

const SEATS: u8 = 53;
const OTHERS: usize = 5;
/// The account that votes.
const VOTER: usize = 0;
/// The accounts that pay the voter over the threshold, and the account that takes it away again.
const PAYERS: [usize; 2] = [1, 2];
const SINK: usize = 3;
/// The block that carries the payments over the threshold (the devnet's `above` step fired at
/// tip 8).
const ABOVE: u32 = 9;
/// The last height of the chain read.
const LAST: u32 = 112;

/// What the API reads for the validator at one tip: the latest ranking, and the account's balance
/// and the threshold at the tip itself.
struct Reading {
    height: u32,
    /// The round of the ranking table the view holds at this tip.
    round: u32,
    weight: u128,
    voters: u32,
    over_threshold: usize,
    /// The voter's ROOT balance and the supply threshold, in the state at this tip.
    balance: u128,
    threshold: u128,
    /// The weight of the validator by the pure function of the specification over the state at
    /// this tip (what a snapshot taken right now would give).
    live_weight: u128,
}

struct Run {
    readings: BTreeMap<u32, Reading>,
    net: Arc<Net>,
    /// The blocks of the chain, the block of height `n` at index `n - 2`.
    blocks: Vec<Vec<u8>>,
}

impl Run {
    fn at(&self, height: u32) -> &Reading {
        self.readings
            .get(&height)
            .unwrap_or_else(|| panic!("no reading at {height}"))
    }
}

fn reading(
    height: u32,
    committed: &Committed,
    state: &heartwood_state::State,
    net: &Net,
    voter: &Address,
    name: &Name,
) -> Reading {
    let table: &Arc<RankTable> = committed.ranking().expect("a ranking table");
    let row = table
        .rows
        .iter()
        .find(|row| &row.name == name)
        .expect("a row for the validator");
    let params = net.params(height);
    let rules = VoteWeightRules::from_params(params).expect("rules");
    let ledger = state.ledger();
    let snapshot = take_snapshot(ledger, &rules).expect("a snapshot");
    let live = vote_weights_at_snapshot(ledger, &rules).expect("the pure function");
    Reading {
        height,
        round: table.round,
        weight: row.weight,
        voters: row.voters,
        over_threshold: table.over_threshold.len(),
        balance: ledger
            .account(voter)
            .map_or(0, |a| a.balance(AssetId::ROOT).units()),
        threshold: snapshot.threshold.units(),
        live_weight: live.get(name).map_or(0, |w| w.units()),
    }
}

/// Run the chain to height `LAST`: the voter votes for the first 20 validators and is paid over
/// the threshold in block `ABOVE`, and pays it away again in block `below_in`.
fn run(below_in: u32) -> Run {
    run_with(below_in, None)
}

/// As `run`, and when `back_in` is given the account that took the stake pays the same amount back
/// to the voter in that block, which puts the voter over the threshold again.
fn run_with(below_in: u32, back_in: Option<u32>) -> Run {
    let net = Arc::new(Net::new(SEATS, OTHERS, Limits::default()));
    let mut blocks = Vec::new();
    let mut state = net.genesis_state();
    let mut committed = Committed::from_state(&state, &net.milestones, Vec::new()).expect("a view");
    let voter = &net.others[VOTER];
    let name = Name::from_bytes(validator_name(0).as_bytes()).expect("a name");
    let names: Vec<String> = (0..20).map(validator_name).collect();
    let entries: Vec<(&str, u16)> = names.iter().map(|n| (n.as_str(), 500)).collect();
    let mut readings = BTreeMap::new();
    readings.insert(
        1,
        reading(1, &committed, &state, &net, &voter.address, &name),
    );
    let mut paid = 0u128;
    for height in 2..=LAST {
        let mut txs = Vec::new();
        if height == ABOVE {
            // Each payer sends nearly all it holds: the voter ends at about 5.2 % of the supply.
            for payer in PAYERS {
                let held = state
                    .ledger()
                    .account(&net.others[payer].address)
                    .expect("a payer")
                    .balance(AssetId::ROOT)
                    .units();
                let amount = held - held / 100;
                paid += amount;
                txs.push(net.transfer(&state, payer, voter.address, amount));
            }
            txs.push(net.signed(&state, voter, &|b| b.vote(&entries).expect("a vote")));
        }
        if height == below_in {
            txs.push(net.transfer(&state, VOTER, net.others[SINK].address, paid));
        }
        if Some(height) == back_in {
            txs.push(net.transfer(&state, SINK, voter.address, paid));
        }
        let bytes = net.forge(&state, &txs, &Knobs::default());
        blocks.push(bytes.clone());
        let processed = net
            .process(&mut state, bytes, LATE)
            .unwrap_or_else(|e| panic!("block {height}: {e:?}"));
        // As the node thread does: at a block that starts a round the table is taken from the
        // state right then.
        let taken: Vec<RankTable> = processed
            .applied
            .round_started
            .iter()
            .map(|started| {
                rank_table(state.ledger(), started.number(), net.params(height)).expect("a table")
            })
            .collect();
        committed = committed
            .advance_with(
                &state,
                &net.milestones,
                vec![Arc::new(processed.block)],
                false,
                taken,
            )
            .expect("a view");
        assert_eq!(state.height(), height);
        readings.insert(
            height,
            reading(height, &committed, &state, &net, &voter.address, &name),
        );
    }
    let run = Run {
        readings,
        net,
        blocks,
    };
    log(&run, below_in);
    run
}

/// The log of the reproduction: the heights the scenario records at, and every height at which
/// anything changes.
fn log(run: &Run, below_in: u32) {
    println!(
        "L05 sequence, voter paid over the threshold in block {ABOVE}, under it in block {below_in}"
    );
    println!("height round weight voters over balance_vs_threshold live_weight");
    let mut previous: Option<(u32, u128, u32, bool)> = None;
    for r in run.readings.values() {
        let over = r.balance > r.threshold;
        let key = (r.round, r.weight, r.voters, over);
        let recorded = matches!(r.height, 7 | 53 | 58 | 105 | 106 | 107 | 111);
        if recorded || previous != Some(key) {
            println!(
                "{:>5} {:>5} {:>22} {:>6} {:>4} {} {:>22}{}",
                r.height,
                r.round,
                r.weight,
                r.voters,
                r.over_threshold,
                if over { "above" } else { "below" },
                r.live_weight,
                if recorded {
                    "   <- recorded height"
                } else {
                    ""
                },
            );
        }
        previous = Some(key);
    }
}

#[test]
fn a_stake_funded_in_round_two_counts_at_the_snapshot_taken_after_the_block_that_ends_round_two() {
    let run = run(69);

    // base (tip 7): round 1's snapshot, taken after the genesis block, where no account has voted.
    let base = run.at(7);
    assert_eq!((base.round, base.weight, base.voters), (1, 0, 0));
    assert!(base.balance < base.threshold, "the voter holds under 5 %");

    // The payments of block 9 put the voter over the threshold at the tip itself.
    assert!(run.at(ABOVE).balance > run.at(ABOVE).threshold);
    // Round 1's snapshot, taken after the genesis block, does not change inside the round: up to
    // block 52 the table is round 1's (block 53 ends the round and the table is round 2's).
    for h in 1..=52 {
        let r = run.at(h);
        assert_eq!((r.round, r.weight, r.voters), (1, 0, 0), "tip {h}");
    }

    // r1 (tip 53, the block that ends round 1): the table is round 2's snapshot, taken from the
    // state right after block 53, where the voter is over the threshold: no weight, no voter, one
    // account listed over the threshold. r1 and r2 read this one table.
    for h in [53, 58] {
        let r = run.at(h);
        assert_eq!(
            (r.round, r.weight, r.voters, r.over_threshold),
            (2, 0, 0, 1),
            "tip {h}"
        );
    }

    // The voter goes under the threshold in block 69. From that tip the pure function of the
    // specification over the state gives the validator a weight, but the round's snapshot, and so
    // the ranking, is the one taken after block 53: nothing changes inside round 2, up to and
    // including block 105.
    assert!(run.at(68).balance > run.at(68).threshold);
    assert!(run.at(69).balance <= run.at(69).threshold);
    for h in 69..=105 {
        let r = run.at(h);
        assert!(
            r.live_weight > 0,
            "tip {h}: the live function counts the stake"
        );
        assert_eq!(
            (r.round, r.weight, r.voters, r.over_threshold),
            (2, 0, 0, 1),
            "tip {h}"
        );
    }

    // r2b (tip 106, the block that ends round 2): the table is round 3's snapshot, taken from
    // the state right after block 106. The stake counts there: the weight is the voter's share
    // of the first of twenty equal entries, and the voter is counted.
    let end = run.at(106);
    assert_eq!((end.round, end.voters, end.over_threshold), (3, 1, 0));
    assert_eq!(end.weight, end.live_weight);
    let share = end.balance / 20;
    assert!(
        (share..=share + 1).contains(&end.weight),
        "weight {} is not a twentieth of {}",
        end.weight,
        end.balance
    );
    // The same table at the first block of round 3 and for the rest of the round (r3 at 111).
    for h in 106..=LAST {
        let r = run.at(h);
        assert_eq!(
            (r.round, r.weight, r.voters, r.over_threshold),
            (3, end.weight, 1, 0),
            "tip {h}"
        );
    }
}

#[test]
fn a_stake_funded_in_the_block_that_ends_a_round_counts_in_the_next_rounds_snapshot() {
    let run = run(106);
    // Block 105 is still inside round 2: its table is round 2's, with the voter over the threshold.
    for h in 54..=105 {
        let r = run.at(h);
        assert_eq!((r.round, r.weight, r.voters), (2, 0, 0), "tip {h}");
        assert!(r.balance > r.threshold, "tip {h}");
    }
    // Block 106 carries the payment away and ends the round; the snapshot of round 3 is taken from
    // the state after it, so it counts at once at tip 106.
    let end = run.at(106);
    assert!(end.balance <= end.threshold);
    assert_eq!((end.round, end.voters), (3, 1));
    assert!(end.weight > 0);
    assert_eq!(end.weight, end.live_weight);
}

/// The rules of the network, for the node thread (which owns what it is given).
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

/// A clock reading, in milliseconds, past every slot of the chain.
const LATE_MS: i64 = 10_000_000;

fn wait_tip(handle: &NodeHandle, height: u32) {
    // Sixty seconds, in steps of ten milliseconds.
    for _ in 0..6_000 {
        if handle.committed().tip.height == height {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for the view at height {height}");
}

/// Feed the blocks of `run` to a node thread one at a time, waiting for its view to show each, and
/// answer what the view serves as the validator's ranking at every tip: the round of the table,
/// the weight and the number of voters.
fn through_the_node(run: &Run, scratch_name: &str) -> BTreeMap<u32, (u32, u128, u32)> {
    let scratch = Scratch::new(scratch_name);
    let net = &run.net;
    let name = Name::from_bytes(validator_name(0).as_bytes()).expect("a name");
    let node = Node::spawn(
        NodeConfig {
            rules: Rules(Arc::clone(net)),
            pinned: net.pinned.clone(),
            genesis_bytes: net.genesis.bytes.clone(),
            settings: scratch.settings(),
            epoch_seconds: 0,
            limits: QueueLimits::default(),
            journal_budget: 256 * 1024 * 1024,
        },
        NodeParts::new(Arc::new(ManualClock::new(LATE_MS))),
        BlockProcessor,
    )
    .expect("the node starts");
    let handle = node.handle();
    let mut served = BTreeMap::new();
    for (index, bytes) in run.blocks.iter().enumerate() {
        let height = u32::try_from(index).expect("a height") + 2;
        handle
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            )
            .expect("queued");
        wait_tip(&handle, height);
        let committed = handle.committed();
        let table = committed.ranking().expect("a ranking table");
        let row = table
            .rows
            .iter()
            .find(|row| row.name == name)
            .expect("a row for the validator");
        served.insert(height, (table.round, row.weight, row.voters));
    }
    node.stop().expect("a clean stop");
    served
}

#[test]
fn the_node_thread_serves_round_two_s_table_at_the_tip_before_the_round_ends_and_round_three_s_at_the_tip_that_ends_it()
 {
    let run = run(69);
    let served = through_the_node(&run, "id7y-weight-69");
    // What the node serves is the table taken above at every tip it was fed.
    for (height, (round, weight, voters)) in &served {
        let model = run.at(*height);
        assert_eq!(
            (*round, *weight, *voters),
            (model.round, model.weight, model.voters),
            "tip {height}"
        );
    }
    assert_eq!(served.len(), usize::try_from(LAST - 1).expect("a count"));
    // The boundary: 105 is the last tip of round 2 and serves round 2's table (the stake funded
    // at block 69 counts for nothing in it); 106 ends the round and serves round 3's, in which
    // it counts.
    assert_eq!(served[&105], (2, 0, 0));
    let (round, weight, voters) = served[&106];
    assert_eq!((round, voters), (3, 1));
    assert!(weight > 0);
    assert_eq!(served[&107], served[&106]);
    // The table of round 2 was already served at 53, the tip that ends round 1.
    assert_eq!(served[&53], (2, 0, 0));
    assert_eq!(served[&52], (1, 0, 0));
}

#[test]
fn the_node_thread_serves_a_stake_funded_in_the_block_that_ends_round_two_at_that_tip() {
    let run = run(106);
    let served = through_the_node(&run, "id7y-weight-106");
    for (height, (round, weight, voters)) in &served {
        let model = run.at(*height);
        assert_eq!(
            (*round, *weight, *voters),
            (model.round, model.weight, model.voters),
            "tip {height}"
        );
    }
    assert_eq!(served[&105], (2, 0, 0));
    let (round, weight, voters) = served[&106];
    assert_eq!((round, voters), (3, 1));
    assert!(weight > 0);
}

#[test]
fn the_node_thread_keeps_round_three_s_table_when_the_voter_is_over_the_threshold_again_in_its_first_block()
 {
    // The stake counts in the table taken after block 106 (the block that ends round 2). Block 107,
    // the first of round 3, pays it back to the voter, so the live weight at 107 is nil: the
    // table served at 107 must still be the one taken after block 106.
    let run = run_with(106, Some(107));
    let served = through_the_node(&run, "id7y-weight-back-107");
    for (height, (round, weight, voters)) in &served {
        let model = run.at(*height);
        assert_eq!(
            (*round, *weight, *voters),
            (model.round, model.weight, model.voters),
            "tip {height}"
        );
    }
    assert_eq!(served[&105], (2, 0, 0));
    let (round, weight, voters) = served[&106];
    assert_eq!((round, voters), (3, 1));
    assert!(weight > 0);
    assert_eq!(
        run.at(107).live_weight,
        0,
        "the stake is back over the threshold at 107"
    );
    assert_eq!(served[&107], served[&106]);
}
