//! The node's choice among the tips its peers name (docs/finality.md section 7, Candidates): on a
//! network that enforces finality the larger `MHP` first, then the greater height; on any other
//! network the height; a full tie keeps the tip whatever the block ids; a claim whose common block
//! lies below the local finalized height conflicts with local finality. On a lifted network that
//! does not enforce finality the shadow recorder counts each comparison whose verdict with step 2
//! would differ, once per pair of tips.
//!
//! The node holds an honest chain by slot, forged by the production builders and signed with valid
//! keys. The claims are plain values (a height, an `MHP`, a common height, an id): a claim is a
//! reason to fetch and nothing here fetches.

mod common;

use std::net::IpAddr;
use std::sync::Arc;

use common::lifted::{honest_chain, milestones, spawn_node, thirteen_slots, wait_height};
use common::{Net, Scratch};
use heartwood_blockchain::fork_choice::{Choice, TipClaim};
use heartwood_blockchain::{IncomingBlock, Node, NodeHandle, ShadowCounters};
use heartwood_crypto::blocks::BlockId;
use heartwood_kernel::ManualClock;

/// The node and the store it runs on (removed when dropped).
struct Running(Node, #[allow(dead_code)] Scratch);

impl Running {
    fn handle(&self) -> NodeHandle {
        self.0.handle()
    }

    fn stop(self) -> Result<(), heartwood_blockchain::NodeFatal> {
        self.0.stop()
    }
}

/// A node on the honest chain of thirteen blocks; answers the node, its tip, the tip's `MHP` and
/// the finalized height the tally holds at the tip.
fn node_on(name: &str, enforced: bool) -> (Running, u32, u32, u32) {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(enforced)));
    let (blocks, state) = honest_chain(&net, thirteen_slots());
    let scratch = Scratch::new(name);
    let node = spawn_node(&net, &scratch, Arc::new(ManualClock::new(10_000_000)));
    for bytes in blocks {
        node.handle()
            .handle_incoming_block(IncomingBlock { bytes }, false)
            .expect("queued");
    }
    let tip = state.height();
    wait_height(&node.handle(), tip);
    let committed = node.handle().committed();
    let mhp = committed
        .last_blocks
        .last()
        .expect("the tip's row")
        .block
        .max_height_prevoted;
    let finalized = committed.finality.expect("a tally").finalized_height;
    assert!(
        1 < finalized && finalized < tip,
        "the chain finalizes part of itself"
    );
    (Running(node, scratch), tip, mhp, finalized)
}

fn claim(peer: u8, id: u8, height: u32, mhp: u32, common: u32) -> TipClaim {
    TipClaim {
        peer: IpAddr::from([127, 0, 0, peer]),
        id: BlockId::from_bytes([id; 32]),
        height,
        max_height_prevoted: mhp,
        timestamp: 0,
        common,
        received_at: None,
    }
}

fn choose(handle: &NodeHandle, claims: Vec<TipClaim>) -> Choice {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(handle.choose(claims))
        .expect("an answer")
}

fn counter_d(handle: &NodeHandle) -> u64 {
    handle
        .shadow_reader()
        .expect("a recorder on a lifted chain")
        .counters()
        .branch_verdict_differs
}

#[test]
fn the_node_chooses_the_claim_with_the_larger_prevoted_height_on_an_enforcing_chain() {
    let (node, tip, mhp, finalized) = node_on("fin31-choose-enforced", true);
    let higher = claim(1, 1, tip, mhp + 1, finalized);
    let longer = claim(2, 2, tip + 5, mhp, finalized);
    let choice = choose(&node.handle(), vec![longer, higher]);
    assert_eq!(choice.chosen, Some(higher));
    assert!(choice.conflicting.is_empty());
    assert_eq!(choice.held.height, tip);
    assert_eq!(choice.held.max_height_prevoted, mhp);
    node.stop().expect("a clean stop");
}

#[test]
fn the_node_chooses_by_height_where_finality_is_not_enforced() {
    let (node, tip, mhp, finalized) = node_on("fin31-choose-plain", false);
    let higher = claim(1, 1, tip, mhp + 1, finalized);
    let longer = claim(2, 2, tip + 5, mhp, finalized);
    let choice = choose(&node.handle(), vec![higher, longer]);
    assert_eq!(choice.chosen, Some(longer));
    node.stop().expect("a clean stop");
}

#[test]
fn a_full_tie_keeps_the_tip_whatever_the_block_ids() {
    for enforced in [true, false] {
        let (running, tip, mhp, finalized) =
            node_on(&format!("fin31-choose-tie-{enforced}"), enforced);
        let low = claim(1, 0x00, tip, mhp, finalized);
        let high = claim(2, 0xff, tip, mhp, finalized);
        let choice = choose(&running.handle(), vec![low, high]);
        assert_eq!(choice.chosen, None, "enforced: {enforced}");
        running.stop().expect("a clean stop");
    }
}

#[test]
fn a_claim_below_the_floor_conflicts_with_local_finality_only_where_finality_is_enforced() {
    let (node, tip, mhp, finalized) = node_on("fin31-choose-floor", true);
    let below = claim(3, 3, tip + 5, mhp + 1, finalized - 1);
    let choice = choose(&node.handle(), vec![below]);
    assert_eq!(choice.chosen, None);
    assert_eq!(choice.conflicting, vec![(below.peer, below.id)]);
    node.stop().expect("a clean stop");

    let (plain, tip, mhp, finalized) = node_on("fin31-choose-floor-plain", false);
    let node = plain;
    let below = claim(3, 3, tip + 5, mhp + 1, finalized - 1);
    let choice = choose(&node.handle(), vec![below]);
    assert_eq!(choice.chosen, Some(below));
    assert!(choice.conflicting.is_empty());
    node.stop().expect("a clean stop");
}

/// A claim whose id is the node's own block at its height is on the node's chain: it is no
/// candidate and no conflict, whatever common height its peer was last verified at (the status
/// claim of a peer that reorganised onto the node's chain since). Another block at that height is
/// still a conflict with local finality.
#[test]
fn a_claim_that_is_the_node_s_own_block_is_no_candidate_and_no_conflict() {
    let (node, _tip, mhp, finalized) = node_on("fin31-choose-own", true);
    let height = finalized - 1;
    let committed = node.handle().committed();
    let row = (committed.last_blocks.iter())
        .find(|row| row.block.height == height)
        .expect("the node holds the block below the finalized height");
    let mut own = claim(4, 4, height, mhp + 1, finalized - 2);
    own.id = BlockId::from_bytes(row.block.id);
    let choice = choose(&node.handle(), vec![own]);
    assert_eq!(choice.chosen, None);
    assert!(
        choice.conflicting.is_empty(),
        "the node's own block conflicts with nothing"
    );
    // The same claim naming another block at that height conflicts.
    let other = claim(4, 9, height, mhp + 1, finalized - 2);
    assert_ne!(other.id, own.id);
    let choice = choose(&node.handle(), vec![other]);
    assert_eq!(choice.chosen, None);
    assert_eq!(choice.conflicting, vec![(other.peer, other.id)]);
    node.stop().expect("a clean stop");
}

#[test]
fn counter_d_counts_a_claim_that_step_2_would_take_and_the_node_keeps_once_per_pair() {
    let (node, tip, mhp, finalized) = node_on("fin31-choose-counter", false);
    // The larger MHP on a branch no longer than the tip: step 2 would take it, the height keeps
    // the tip.
    let prevoted = claim(1, 1, tip, mhp + 1, finalized);
    assert_eq!(counter_d(&node.handle()), 0);
    assert_eq!(choose(&node.handle(), vec![prevoted]).chosen, None);
    assert_eq!(counter_d(&node.handle()), 1);
    assert_eq!(choose(&node.handle(), vec![prevoted]).chosen, None);
    assert_eq!(
        counter_d(&node.handle()),
        1,
        "the same pair is counted once"
    );
    let other = claim(2, 2, tip, mhp + 1, finalized);
    choose(&node.handle(), vec![other]);
    assert_eq!(
        node.handle()
            .shadow_reader()
            .expect("a recorder")
            .counters(),
        ShadowCounters {
            branch_verdict_differs: 2,
            ..ShadowCounters::default()
        }
    );
    node.stop().expect("a clean stop");
}

#[test]
fn counter_d_counts_nothing_on_an_enforcing_chain() {
    let (node, tip, mhp, finalized) = node_on("fin31-choose-counter-enforced", true);
    let prevoted = claim(1, 1, tip, mhp + 1, finalized);
    assert_eq!(
        choose(&node.handle(), vec![prevoted]).chosen,
        Some(prevoted)
    );
    let longer = claim(2, 2, tip + 1, mhp, finalized);
    assert_eq!(choose(&node.handle(), vec![longer]).chosen, Some(longer));
    // A network that enforces finality runs no recorder: there is no counter to read.
    assert!(node.handle().shadow_reader().is_none());
    node.stop().expect("a clean stop");
}
