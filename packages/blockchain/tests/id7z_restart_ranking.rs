//! The ranking a node serves for the round it is in, after it has been restarted in the middle
//! of the round (`votes.md` section 4, `blocks.md` Round start, `api.md` validator `ranking`).
//!
//! A round's snapshot is taken from the state after the block that ends the previous round and
//! does not change inside the round, so the table a node serves for the round is the same one
//! whether the node stayed up or was stopped and started again. The chain is the one of scenario
//! S-ID-L05 on a 53-seat network, in process: an account with a vote is paid over the supply
//! threshold in block 9 and pays it away in block 69, in round 2, whose snapshot (taken after
//! block 53) has the account over the threshold. One node is fed the blocks and never stopped;
//! another is fed the same blocks and stopped and started again at the given tips, from the state
//! the first one wrote (the real start path: the records of the store are read back and the
//! committed view is built from the restored state). Both are read at every tip.
//!
//! No node set, no clock but a manual one, no crafted input: the blocks are forged by the
//! scheduled producers with signed transactions and fed to the node thread's queue one at a time.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use common::{Knobs, LATE, Limits, Net, Scratch, validator_name};
use heartwood_blockchain::{
    BlockProcessor, ChainRules, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts,
    QueueLimits, RestorePath,
};
use heartwood_crypto::Milestones;
use heartwood_kernel::ManualClock;
use heartwood_primitives::{AssetId, Name};
use heartwood_state::ApplyContext;
use heartwood_state::dpos::RankTable;

/// The byte budget of the journal of a node that keeps its default.
const JOURNAL_BUDGET: usize = 256 * 1024 * 1024;
const SEATS: u8 = 53;
const OTHERS: usize = 5;
/// The account that votes.
const VOTER: usize = 0;
/// The accounts that pay the voter over the threshold, and the account that takes it away again.
const PAYERS: [usize; 2] = [1, 2];
const SINK: usize = 3;
/// The block that carries the payments over the threshold.
const ABOVE: u32 = 9;
/// The block that pays the stake away again (the devnet's `below` step).
const BELOW: u32 = 69;
/// The last height of the chain read.
const LAST: u32 = 112;
/// A clock reading, in milliseconds, past every slot of the chain.
const LATE_MS: i64 = 10_000_000;

/// The tips the first validator's ranking is printed at, in the log.
const LOGGED: [u32; 12] = [53, 66, 69, 70, 84, 86, 100, 105, 106, 107, 108, 111];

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

/// The blocks of the chain: the voter votes for the first 20 validators and is paid over the
/// threshold in block `ABOVE`, pays it away in block `BELOW`, and when `back_in` is given the
/// account that took the stake pays the same amount back in that block.
fn chain(back_in: Option<u32>) -> (Arc<Net>, Vec<Vec<u8>>) {
    let net = Arc::new(Net::new(SEATS, OTHERS, Limits::default()));
    let mut state = net.genesis_state();
    let voter = &net.others[VOTER];
    let names: Vec<String> = (0..20).map(validator_name).collect();
    let entries: Vec<(&str, u16)> = names.iter().map(|n| (n.as_str(), 500)).collect();
    let mut blocks = Vec::new();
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
        if height == BELOW {
            txs.push(net.transfer(&state, VOTER, net.others[SINK].address, paid));
        }
        if Some(height) == back_in {
            txs.push(net.transfer(&state, SINK, voter.address, paid));
        }
        let bytes = net.forge(&state, &txs, &Knobs::default());
        blocks.push(bytes.clone());
        net.process(&mut state, bytes, LATE)
            .unwrap_or_else(|e| panic!("block {height}: {e:?}"));
        assert_eq!(state.height(), height);
    }
    (net, blocks)
}

/// What a node serves at one tip.
#[derive(Clone)]
struct Served {
    /// The ranking table of the round the state is in (what the API reads), when the view holds
    /// one.
    table: Option<Arc<RankTable>>,
    /// The round the state is in, and the forging order of that round and of the round the next
    /// block opens (what the forger and the relays read).
    round: u32,
    order: Vec<[u8; 32]>,
    next_order: Option<Vec<[u8; 32]>>,
    /// The order the view answers for the state's round.
    answered_order: Option<Vec<[u8; 32]>>,
    /// The seated validators of the round, in rank order.
    seated: Vec<[u8; 32]>,
}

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

fn start(net: &Arc<Net>, scratch: &Scratch, journal_budget: usize) -> Node {
    Node::spawn(
        NodeConfig {
            rules: Rules(Arc::clone(net)),
            pinned: net.pinned.clone(),
            genesis_bytes: net.genesis.bytes.clone(),
            settings: scratch.settings(),
            epoch_seconds: 0,
            limits: QueueLimits::default(),
            journal_budget,
        },
        NodeParts::new(Arc::new(ManualClock::new(LATE_MS))),
        BlockProcessor,
    )
    .expect("the node starts")
}

fn serving(handle: &NodeHandle) -> Served {
    let committed = handle.committed();
    Served {
        table: committed.ranking().map(Arc::clone),
        round: committed.round.number(),
        order: committed
            .round
            .order()
            .iter()
            .map(|a| *a.as_bytes())
            .collect(),
        next_order: committed
            .next_round
            .as_ref()
            .map(|r| r.order().iter().map(|a| *a.as_bytes()).collect()),
        answered_order: committed.round_order(committed.round.number()),
        seated: committed
            .round
            .seated()
            .iter()
            .map(|a| *a.as_bytes())
            .collect(),
    }
}

/// Feed `blocks` to a node thread one at a time and read what it serves at every tip. At each
/// height in `restarts` the node is stopped once the block is committed and started again from
/// the store it wrote; the reading of that tip is taken after the start (the first, from before
/// the stop, is kept apart as the second value).
fn serve(
    net: &Arc<Net>,
    blocks: &[Vec<u8>],
    restarts: &[u32],
    scratch_name: &str,
) -> (BTreeMap<u32, Served>, BTreeMap<u32, Served>) {
    serve_with(net, blocks, restarts, scratch_name, JOURNAL_BUDGET)
}

/// As [`serve`], with the byte budget of the node's journal of undo records.
fn serve_with(
    net: &Arc<Net>,
    blocks: &[Vec<u8>],
    restarts: &[u32],
    scratch_name: &str,
    journal_budget: usize,
) -> (BTreeMap<u32, Served>, BTreeMap<u32, Served>) {
    let scratch = Scratch::new(scratch_name);
    let mut node = start(net, &scratch, journal_budget);
    let mut served = BTreeMap::new();
    let mut before_stop = BTreeMap::new();
    for (index, bytes) in blocks.iter().enumerate() {
        let height = u32::try_from(index).expect("a height") + 2;
        node.handle()
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            )
            .expect("queued");
        wait_tip(&node.handle(), height);
        if restarts.contains(&height) {
            before_stop.insert(height, serving(&node.handle()));
            node.stop().expect("a clean stop");
            node = start(net, &scratch, journal_budget);
            assert_eq!(
                node.restore_path(),
                RestorePath::FromRecords,
                "the start reads the records back"
            );
            assert_eq!(node.handle().committed().tip.height, height);
        }
        served.insert(height, serving(&node.handle()));
    }
    node.stop().expect("a clean stop");
    (served, before_stop)
}

/// The first validator's row of a table: its rank, weight and voters.
fn first_row(table: Option<&Arc<RankTable>>, name: &Name) -> String {
    match table {
        None => "no table".to_owned(),
        Some(table) => {
            let row = table.rows.iter().find(|row| &row.name == name);
            row.map_or_else(
                || format!("round {} no row", table.round),
                |row| {
                    format!(
                        "round {} rank {:>2} seated {:<5} weight {:>22} voters {} over {}",
                        table.round,
                        row.rank,
                        row.seated,
                        row.weight,
                        row.voters,
                        table.over_threshold.len()
                    )
                },
            )
        }
    }
}

/// Print the readings of the two nodes and return the tips from `from` on at which the restarted
/// node's table differs from the plain node's.
fn compare(
    label: &str,
    plain: &BTreeMap<u32, Served>,
    restarted: &BTreeMap<u32, Served>,
    restarts: &[u32],
    from: u32,
) -> Vec<u32> {
    let name = Name::from_bytes(validator_name(0).as_bytes()).expect("a name");
    println!("{label}: node 1 restarted after the blocks {restarts:?}");
    println!("tip  node       first validator's row in the table the node serves");
    let mut differing = Vec::new();
    for height in from..=LAST {
        let (p, r) = (&plain[&height], &restarted[&height]);
        let same = p.table == r.table;
        if !same {
            differing.push(height);
        }
        if LOGGED.contains(&height) || restarts.contains(&height) {
            println!(
                "{height:>3}  plain      {}",
                first_row(p.table.as_ref(), &name)
            );
            println!(
                "{height:>3}  restarted  {}{}",
                first_row(r.table.as_ref(), &name),
                if same { "" } else { "   <- DIFFERS" }
            );
        }
    }
    println!(
        "{label}: tips whose table differs: {}",
        if differing.is_empty() {
            "none".to_owned()
        } else {
            format!(
                "{} ({:?} ...)",
                differing.len(),
                &differing[..differing.len().min(6)]
            )
        }
    );
    differing
}

#[test]
fn a_node_restarted_after_the_stake_went_under_the_threshold_serves_the_table_of_the_round_s_snapshot()
 {
    let (net, blocks) = chain(None);
    let (plain, _) = serve(&net, &blocks, &[], "id7z-plain");
    let restarts = [BELOW];
    let (restarted, _) = serve(&net, &blocks, &restarts, "id7z-restart-69");

    // The node that stayed up serves round 2's snapshot for the whole round: the voter was over
    // the threshold when it was taken (after block 53), so no weight, no voter, one account over.
    let name = Name::from_bytes(validator_name(0).as_bytes()).expect("a name");
    for height in 54..=105 {
        let table = plain[&height].table.as_ref().expect("a table");
        let row = table
            .rows
            .iter()
            .find(|row| row.name == name)
            .expect("a row");
        assert_eq!(
            (
                table.round,
                row.weight,
                row.voters,
                table.over_threshold.len()
            ),
            (2, 0, 0, 1),
            "the node that stayed up, tip {height}"
        );
    }

    let differing = compare("one restart", &plain, &restarted, &restarts, BELOW);
    assert!(
        differing.is_empty(),
        "the restarted node serves another table than the node that stayed up at tips {differing:?}"
    );
}

#[test]
fn a_node_restarted_twice_in_the_round_serves_the_table_of_the_round_s_snapshot() {
    // As the devnet run did: once before the stake goes under the threshold, once after.
    let (net, blocks) = chain(None);
    let (plain, _) = serve(&net, &blocks, &[], "id7z-plain-twice");
    let restarts = [66, 86];
    let (restarted, _) = serve(&net, &blocks, &restarts, "id7z-restart-66-86");
    let differing = compare("two restarts", &plain, &restarted, &restarts, 66);
    assert!(
        differing.is_empty(),
        "the restarted node serves another table than the node that stayed up at tips {differing:?}"
    );
}

#[test]
fn a_node_restarted_in_round_three_serves_the_table_of_round_three_s_snapshot() {
    // The stake counts in the table taken after block 106 (the block that ends round 2). Block
    // 107, the first of round 3, pays it back to the voter, so the state at 108 has the voter over
    // the threshold again, but the table of the round is the one taken after block 106.
    let (net, blocks) = chain(Some(107));
    let (plain, _) = serve(&net, &blocks, &[], "id7z-plain-back");
    let restarts = [108];
    let (restarted, _) = serve(&net, &blocks, &restarts, "id7z-restart-108");
    let differing = compare("restart in round 3", &plain, &restarted, &restarts, 108);
    assert!(
        differing.is_empty(),
        "the restarted node serves another table than the node that stayed up at tips {differing:?}"
    );
}

#[test]
fn a_node_whose_undo_records_do_not_reach_the_round_s_first_block_serves_no_table_for_the_rest_of_the_round()
 {
    // A journal that keeps only the newest record cannot take the state back to the block that
    // started round 2: the node serves no table (never the table of a later state) until round
    // 3's snapshot, and forges as the node that stayed up does.
    let (net, blocks) = chain(None);
    let (plain, _) = serve(&net, &blocks, &[], "id7z-short-plain");
    let (short, _) = serve_with(&net, &blocks, &[BELOW], "id7z-short-restart", 0);
    for height in BELOW..=105 {
        assert!(
            short[&height].table.is_none(),
            "tip {height}: the node holds no table for the round"
        );
        assert_eq!(short[&height].order, plain[&height].order, "tip {height}");
    }
    for height in 106..=LAST {
        assert_eq!(
            short[&height].table.as_deref(),
            plain[&height].table.as_deref(),
            "tip {height}"
        );
    }
}

#[test]
fn a_restarted_node_has_the_forging_order_and_the_seats_of_the_node_that_stayed_up() {
    // The forging order, the seated list and the orders the view answers come from the round
    // state the store keeps, not from the ranking table: they are the same on both nodes at every
    // tip, whatever the table says.
    let (net, blocks) = chain(None);
    let (plain, _) = serve(&net, &blocks, &[], "id7z-order-plain");
    let restarts = [66, BELOW, 86];
    let (restarted, _) = serve(&net, &blocks, &restarts, "id7z-order-restart");
    let mut differing = Vec::new();
    for height in 66..=LAST {
        let (p, r) = (&plain[&height], &restarted[&height]);
        if (
            p.round,
            &p.order,
            &p.next_order,
            &p.answered_order,
            &p.seated,
        ) != (
            r.round,
            &r.order,
            &r.next_order,
            &r.answered_order,
            &r.seated,
        ) {
            differing.push(height);
        }
        assert_eq!(p.order.len(), usize::from(SEATS), "tip {height}");
        assert_eq!(p.answered_order.as_ref(), Some(&p.order), "tip {height}");
    }
    println!(
        "forging order and seats: tips that differ after restarts {restarts:?}: {differing:?}"
    );
    assert!(
        differing.is_empty(),
        "the restarted node forges in another order at tips {differing:?}"
    );
}

#[test]
fn a_view_taken_back_into_an_earlier_round_serves_the_table_of_that_round_s_snapshot() {
    // A view that never held round 2's table (it started in round 3) is advanced over a state
    // taken back to a tip inside round 2: the table it serves is round 2's snapshot, the one a
    // node that stayed up through round 2 held.
    use heartwood_blockchain::Committed;
    use heartwood_state::dpos::rank_table;
    let (net, blocks) = chain(None);
    let mut state = net.genesis_state();
    let mut expected = None;
    for (index, bytes) in blocks.iter().enumerate() {
        let height = u32::try_from(index).expect("a height") + 2;
        if height > 108 {
            break;
        }
        net.process(&mut state, bytes.clone(), LATE)
            .unwrap_or_else(|e| panic!("block {height}: {e:?}"));
        if height == 53 {
            expected = Some(
                rank_table(state.ledger(), state.round().number(), net.params(53))
                    .expect("a table"),
            );
        }
    }
    let expected = expected.expect("round 2's snapshot");
    assert_eq!(expected.round, 2);
    let view = Committed::from_state(&state, &net.milestones, Vec::new()).expect("a view");
    assert_eq!(view.ranking().map(|table| table.round), Some(3));
    while state.height() > 100 {
        state.revert_last_block().expect("a revert");
    }
    assert_eq!(state.round().number(), 2);
    let after = view
        .advance(&state, &net.milestones, Vec::new(), true)
        .expect("a view");
    let served = after.ranking().map(|table| table.as_ref().clone());
    assert!(
        served.as_ref() == Some(&expected),
        "the view serves another table than round 2's snapshot"
    );
}
