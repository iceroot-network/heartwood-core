//! The pool of a node on a chain that enforces finality judges an `EVIDENCE` under the keys in force
//! for the next block (`docs/finality.md` 9.1, `docs/spec/api.md` section 3): when the clock is in a
//! round the tip has not opened, under the consensus keys that round's start enacts, with the keys
//! they replace kept for the rounds they were in force, as the block does before its transactions.
//!
//! A chain by slot of four seats with an election check every round: a validator double signs in
//! slot 1, it and another validator update their consensus key in slot 2 (both enacted at the start
//! of round 2), and the clock of the node is in round 2 before any block opens it. The other
//! validator makes two blocks for its slot of round 2, once signed with its new key and once with
//! its old one. Every block and header is made by the production builders and signed once by a
//! valid key of its producer; every evidence is the production builder's. Nothing here alters a
//! byte or a signature.

mod common;
mod lifted;

use std::sync::Arc;
use std::time::Duration;

use common::Scratch;
use heartwood_blockchain::{
    BlockProcessor, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts, QueueLimits,
};
use heartwood_crypto::blocks::decode_block;
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_kernel::ManualClock;
use heartwood_pool::{BatchResult, Entry, Options, Pool};
use heartwood_state::finality::penalties::{Evidence, SignedHeader};
use heartwood_transactions::pool_query::tx_rules;
use lifted::{BLOCK_TIME, Lifted, Rules, SEATS, SetHash};

/// The header and witness of a block's bytes as one signed header of an evidence object.
fn signed_header(bytes: &[u8]) -> SignedHeader {
    let block = decode_block(bytes, |version, _| version == 1, true).expect("a block");
    SignedHeader::new(&block.header, &block.witness).expect("a signed header")
}

/// The `EVIDENCE` of the headers of two blocks.
fn evidence(net: &common::Net, a: &[u8], b: &[u8]) -> Transaction<Operation> {
    let object = Evidence::new(signed_header(a), signed_header(b)).expect("an object");
    evidence_transaction(&object.encode(), &tx_rules(net.milestones.at(2))).expect("an evidence")
}

fn wait_height(handle: &NodeHandle, height: u32) {
    // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
    for _ in 0..6_000 {
        if handle.status().expect("a status").height >= height {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for height {height}");
}

/// A node with a pool whose clock is `clock`.
fn spawn(net: &Arc<common::Net>, scratch: &Scratch, clock: &Arc<ManualClock>) -> Node {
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

fn post(handle: &NodeHandle, tx: &Transaction<Operation>) -> BatchResult {
    handle
        .post_transactions_blocking(vec![Entry {
            bytes: tx.bytes().to_vec(),
        }])
        .expect("a batch")
}

/// Hand the blocks of `chain` to the node and wait until it holds them.
fn feed(handle: &NodeHandle, chain: &Lifted<'_>) {
    for bytes in &chain.blocks {
        let incoming = IncomingBlock {
            bytes: bytes.clone(),
        };
        handle
            .handle_incoming_block(incoming, false)
            .expect("queued");
    }
    wait_height(handle, chain.state.height());
}

/// Half a second into `slot`, in milliseconds after the epoch.
fn at_slot(slot: u32) -> i64 {
    i64::from(slot * BLOCK_TIME) * 1000 + 500
}

#[test]
fn the_pool_judges_evidence_under_the_keys_the_next_round_start_enacts() {
    let net = Arc::new(lifted::net_enforced(1));
    let mut chain = Lifted::new(&net);
    // Round 1: a double sign in slot 1, two key updates in slot 2, slot 3 forged.
    let signer = chain.scheduled(1);
    let first = chain.forge(1, &[], SetHash::Round);
    let second = chain.forge(1, &[chain.transfer(1, 2, 1)], SetHash::Round);
    chain.apply(first.clone()).expect("the first block");
    let rotated = *(chain.state.round().seated().iter())
        .find(|seat| **seat != signer)
        .expect("another seated validator");
    let updates = [chain.rotate(&signer), chain.rotate(&rotated)];
    chain.accept(2, &updates);
    chain.accept(3, &[]);
    assert_eq!(chain.state.round().number(), 1);
    // Round 2 (slots 4 to 7): the rotated validator's slot, and a slot of a third validator.
    let own = (SEATS..2 * SEATS)
        .find(|slot| chain.scheduled(*slot) == rotated)
        .expect("a slot of the rotated validator");
    let opener = (SEATS..2 * SEATS)
        .find(|slot| ![signer, rotated].contains(&chain.scheduled(*slot)))
        .expect("a slot of a third validator");
    let transfer = chain.transfer(1, 2, 1);
    let fresh = evidence(
        &net,
        &chain.forge(own, &[], SetHash::Round),
        &chain.forge(own, std::slice::from_ref(&transfer), SetHash::Round),
    );
    let stale = evidence(
        &net,
        &chain.forge_signed_in(own, &[], 1),
        &chain.forge_signed_in(own, std::slice::from_ref(&transfer), 1),
    );
    let early = evidence(&net, &first, &second);

    // The node holds the chain up to the last block of round 1; its clock is in round 2.
    let scratch = Scratch::new("fin35-evidence-pool");
    let clock = Arc::new(ManualClock::new(at_slot(SEATS)));
    let node = spawn(&net, &scratch, &clock);
    let handle = node.handle();
    feed(&handle, &chain);

    // Headers of round 2 signed with the key that round's start replaces: refused.
    let refused = post(&handle, &stale);
    assert!(refused.accepted.is_empty(), "the old key is not in force");
    assert_eq!(refused.refused[0].refusal.reason, "evidence_signature");
    // Headers of round 1 signed with the replaced key, in its rounds: admitted.
    let admitted = post(&handle, &early);
    assert_eq!(admitted.accepted, [early.id()], "{:?}", admitted.refused);
    // Headers of round 2 signed with the key it enacts: admitted.
    let admitted = post(&handle, &fresh);
    assert_eq!(admitted.accepted, [fresh.id()], "{:?}", admitted.refused);

    // The collation takes both, in ascending order of the accused, and not the refused one.
    let mut carried = [(signer, early), (rotated, fresh)];
    carried.sort_by_key(|(accused, _)| *accused.as_bytes());
    let carried: Vec<Transaction<Operation>> = carried.into_iter().map(|(_, tx)| tx).collect();
    let candidates = handle
        .collate_blocking(true, Vec::new())
        .expect("candidates");
    let expected: Vec<Vec<u8>> = carried.iter().map(|tx| tx.bytes().to_vec()).collect();
    assert_eq!(candidates, expected);

    // The block that opens round 2 carries them, and the block processor takes it.
    let block = chain.accept(opener, &carried);
    for accused in [signer, rotated] {
        let record = (chain.state.rules()).and_then(|rules| rules.penalty(&accused).copied());
        assert_eq!(record.expect("a record").last_round, 2);
    }
    handle
        .handle_incoming_block(IncomingBlock { bytes: block }, false)
        .expect("queued");
    wait_height(&handle, chain.state.height());
    assert_eq!(handle.pool_size(), 0, "the block took the pooled evidence");
    node.stop().expect("a clean stop");
}

/// The candidate list prebuilt for a block of one round is not served for a block of the next:
/// the same chain, the clock in round 2 with both evidence pooled and collated, then round 2
/// passes with no block. A block of round 3 opens round 3, whose start keeps the replaced key in
/// force up to round 2, so the round-2 headers signed with the new key are refused under it; the
/// forger's request in round 3 is collated again and holds only what round 3 takes.
#[test]
fn a_candidate_list_judged_for_one_round_is_not_served_after_a_round_with_no_block() {
    let net = Arc::new(lifted::net_enforced(1));
    let mut chain = Lifted::new(&net);
    let signer = chain.scheduled(1);
    let first = chain.forge(1, &[], SetHash::Round);
    let second = chain.forge(1, &[chain.transfer(1, 2, 1)], SetHash::Round);
    chain.apply(first.clone()).expect("the first block");
    let rotated = *(chain.state.round().seated().iter())
        .find(|seat| **seat != signer)
        .expect("another seated validator");
    let updates = [chain.rotate(&signer), chain.rotate(&rotated)];
    chain.accept(2, &updates);
    chain.accept(3, &[]);
    let own = (SEATS..2 * SEATS)
        .find(|slot| chain.scheduled(*slot) == rotated)
        .expect("a slot of the rotated validator");
    let transfer = chain.transfer(1, 2, 1);
    let fresh = evidence(
        &net,
        &chain.forge(own, &[], SetHash::Round),
        &chain.forge(own, std::slice::from_ref(&transfer), SetHash::Round),
    );
    let early = evidence(&net, &first, &second);

    let scratch = Scratch::new("fin35-prebuilt-round");
    let clock = Arc::new(ManualClock::new(at_slot(SEATS)));
    let node = spawn(&net, &scratch, &clock);
    let handle = node.handle();
    feed(&handle, &chain);
    let admitted = post(&handle, &early);
    assert_eq!(admitted.accepted, [early.id()], "{:?}", admitted.refused);
    let admitted = post(&handle, &fresh);
    assert_eq!(admitted.accepted, [fresh.id()], "{:?}", admitted.refused);
    let mut both = [(signer, early.clone()), (rotated, fresh)];
    both.sort_by_key(|(accused, _)| *accused.as_bytes());
    let both: Vec<Vec<u8>> = both.iter().map(|(_, tx)| tx.bytes().to_vec()).collect();
    let in_round_2 = handle
        .collate_blocking(true, Vec::new())
        .expect("candidates");
    assert_eq!(in_round_2, both, "a block of round 2 takes both");

    // Round 2 passes with no block: the clock is in round 3, the tip and the pool unchanged.
    clock.set(at_slot(2 * SEATS));
    let in_round_3 = handle
        .collate_blocking(true, Vec::new())
        .expect("candidates");
    let size = handle.pool_size();
    node.stop().expect("a clean stop");
    assert_eq!(
        in_round_3,
        vec![early.bytes().to_vec()],
        "the list judged for round 2 is not served in round 3"
    );
    assert_eq!(
        size, 1,
        "the collation in round 3 removed the evidence round 3 refuses"
    );
}

/// With the clock still in the tip's own round, no round start runs before the next block, so
/// the pool judges an `EVIDENCE` under the tip's keys, as the block of that round does, even when
/// key updates carried before the tip are due at the next round's start: two validators update
/// their consensus key in slot 1, the tip is slot 2 and the clock is in slot 3 (all round 1).
#[test]
fn in_the_tips_own_round_the_pool_judges_evidence_under_the_tips_keys() {
    let net = Arc::new(lifted::net_enforced(1));
    let mut chain = Lifted::new(&net);
    let (v1, v2, v3) = (chain.scheduled(1), chain.scheduled(2), chain.scheduled(3));
    assert!(v1 != v2 && v2 != v3 && v1 != v3);
    let updates = [chain.rotate(&v1), chain.rotate(&v2)];
    let a1 = chain.forge(1, &updates, SetHash::Round);
    let b1 = chain.forge(1, &[chain.transfer(1, 2, 1)], SetHash::Round);
    chain.apply(a1.clone()).expect("slot 1");
    // The producer of slot 2 signs two headers of round 1 with the key round 2's start enacts.
    let k2a = chain.forge_signed_in(2, &[], 2);
    let k2b = chain.forge_signed_in(2, &[chain.transfer(1, 2, 1)], 2);
    let a2 = chain.forge(2, &[], SetHash::Round);
    let b2 = chain.forge(2, &[chain.transfer(1, 2, 1)], SetHash::Round);
    chain.apply(a2.clone()).expect("slot 2");
    assert_eq!(chain.state.round().number(), 1);

    let early1 = evidence(&net, &a1, &b1);
    let early2 = evidence(&net, &a2, &b2);
    let new_key = evidence(&net, &k2a, &k2b);

    let scratch = Scratch::new("fin35-tips-own-round");
    let clock = Arc::new(ManualClock::new(at_slot(3)));
    let node = spawn(&net, &scratch, &clock);
    let handle = node.handle();
    feed(&handle, &chain);

    let refused = post(&handle, &new_key);
    assert!(refused.accepted.is_empty(), "round 1 holds the old keys");
    assert_eq!(refused.refused[0].refusal.reason, "evidence_signature");
    let admitted = post(&handle, &early1);
    assert_eq!(admitted.accepted, [early1.id()], "{:?}", admitted.refused);
    let admitted = post(&handle, &early2);
    assert_eq!(admitted.accepted, [early2.id()], "{:?}", admitted.refused);

    let mut carried = [(v1, early1), (v2, early2)];
    carried.sort_by_key(|(accused, _)| *accused.as_bytes());
    let carried: Vec<Transaction<Operation>> = carried.into_iter().map(|(_, tx)| tx).collect();
    let candidates = handle
        .collate_blocking(true, Vec::new())
        .expect("candidates");
    let expected: Vec<Vec<u8>> = carried.iter().map(|tx| tx.bytes().to_vec()).collect();
    assert_eq!(candidates, expected);
    // The block of slot 3 (round 1, no round start) carries them and the block processor takes it.
    let block = chain.accept(3, &carried);
    handle
        .handle_incoming_block(IncomingBlock { bytes: block }, false)
        .expect("queued");
    wait_height(&handle, chain.state.height());
    assert_eq!(handle.pool_size(), 0, "the block took the pooled evidence");
    node.stop().expect("a clean stop");
}
