//! The relay's evidence observer (`docs/finality.md` 9.2): a node on a chain that enforces finality
//! turns a pair it holds (two blocks of one producer for one slot, both validated) into an
//! `EVIDENCE` and offers it to its own pool, once; the next producer's block carries it and the
//! double signer is jailed. A pair recorded on the chain is not offered, and a node on a network
//! that does not enforce finality offers nothing.
//!
//! The observer works on a node that reads its undo records back from the store too (a journal
//! of one byte) and starts from its stored records: a pair found in a winning candidate page, and
//! a pair member that a removal leaves as the tip, are offered there as well.
//!
//! A chain by slot of four seats with an election check every round. A double sign is the
//! scheduled producer's two blocks for one slot on one parent, one empty and one holding a
//! transfer, each made by the production builders and signed once with the producer's key in
//! force. The evidence the tests compare with is the production builder's over the same two
//! blocks. Nothing here alters a byte or a signature.

mod common;
mod lifted;

use std::sync::Arc;
use std::time::Duration;

use common::Scratch;
use heartwood_blockchain::fork_choice::{BranchOffer, SwitchOutcome};
use heartwood_blockchain::{
    BlockProcessor, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts, QueueLimits,
    RestorePath, restore,
};
use heartwood_crypto::blocks::{BlockId, decode_block};
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_kernel::ManualClock;
use heartwood_pool::{Options, Pool};
use heartwood_state::State;
use heartwood_state::finality::penalties::{Evidence, SignedHeader};
use heartwood_transactions::pool_query::tx_rules;
use lifted::{BLOCK_TIME, Lifted, Rules, SetHash};

/// The header and witness of a block's bytes as one signed header of an evidence object.
fn signed_header(bytes: &[u8]) -> SignedHeader {
    let block = decode_block(bytes, |version, _| version == 1, true).expect("a block");
    SignedHeader::new(&block.header, &block.witness).expect("a signed header")
}

/// The production builder's `EVIDENCE` of the headers of two blocks.
fn evidence(net: &common::Net, a: &[u8], b: &[u8]) -> Transaction<Operation> {
    let object = Evidence::new(signed_header(a), signed_header(b)).expect("an object");
    evidence_transaction(&object.encode(), &tx_rules(net.milestones.at(2))).expect("an evidence")
}

/// Half a second into `slot`, in milliseconds after the epoch.
fn at_slot(slot: u32) -> i64 {
    i64::from(slot * BLOCK_TIME) * 1000 + 500
}

/// A node with a pool on the scratch store, whose clock is `clock`.
fn spawn(net: &Arc<common::Net>, scratch: &Scratch, clock: &Arc<ManualClock>) -> Node {
    spawn_with_journal(net, scratch, clock, 256 * 1024 * 1024)
}

/// A node as `spawn` makes it, with a journal of `journal_budget` bytes: with one byte, every undo
/// record it reverts through is read back from the store.
fn spawn_with_journal(
    net: &Arc<common::Net>,
    scratch: &Scratch,
    clock: &Arc<ManualClock>,
    journal_budget: usize,
) -> Node {
    let config = NodeConfig {
        rules: Rules(Arc::clone(net)),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget,
    };
    let mut parts = NodeParts::new(Arc::clone(clock) as Arc<dyn heartwood_kernel::Clock>);
    let pool = Pool::open(Options::defaults(&scratch.dir.join("pool"), 2), None).expect("a pool");
    parts.pool = Some(Box::new(pool));
    Node::spawn(config, parts, BlockProcessor).expect("the node starts")
}

/// Wait until the node has judged everything it was handed.
fn settle(handle: &NodeHandle) {
    let status = handle.queue_status();
    // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
    for _ in 0..6_000 {
        let queue = *status.borrow();
        if queue.queued == 0 && !queue.running {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("the node did not settle");
}

/// Hand the node `bytes` and wait until it judged them.
fn hand(handle: &NodeHandle, bytes: &[u8]) {
    handle
        .handle_incoming_block(
            IncomingBlock {
                bytes: bytes.to_vec(),
            },
            false,
        )
        .expect("queued");
    settle(handle);
}

fn height(handle: &NodeHandle) -> u32 {
    handle.status().expect("a status").height
}

fn tip(handle: &NodeHandle) -> BlockId {
    handle.status().expect("a status").id
}

fn id_of(bytes: &[u8]) -> BlockId {
    decode_block(bytes, |v, _| v == 1, true)
        .expect("a block")
        .id
}

/// Offer the node a candidate page of `blocks` above its block at height `common`, `parent`.
fn offer_page(
    handle: &NodeHandle,
    common: u32,
    parent: BlockId,
    blocks: &[&Vec<u8>],
) -> SwitchOutcome {
    let offer = BranchOffer {
        common,
        parent,
        ids: blocks.iter().map(|bytes| id_of(bytes)).collect(),
        blocks: (blocks.iter())
            .map(|bytes| IncomingBlock {
                bytes: (*bytes).clone(),
            })
            .collect(),
        received: None,
    };
    let handle = handle.clone();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(async move { handle.offer_branch(offer).await.expect("an answer") })
}

#[test]
fn a_demoted_pair_is_offered_to_the_pool_and_the_block_that_carries_it_jails_the_signer() {
    let net = Arc::new(lifted::net_enforced(1));
    let mut chain = Lifted::new(&net);
    // The double sign of slot 1 on the genesis block.
    let signer = chain.scheduled(1);
    let first = chain.forge(1, &[], SetHash::Round);
    let second = chain.forge(1, &[chain.transfer(1, 2, 1)], SetHash::Round);
    let expected = evidence(&net, &first, &second);

    let scratch = Scratch::new("fin35-observer-demoted");
    let clock = Arc::new(ManualClock::new(at_slot(2)));
    let node = spawn(&net, &scratch, &clock);
    let handle = node.handle();
    hand(&handle, &first);
    assert_eq!(height(&handle), 2);
    // The second block makes the pair: the tip is demoted, and the observer offers the evidence.
    hand(&handle, &second);
    assert_eq!(height(&handle), 1, "the tip was demoted");
    assert_eq!(handle.pool_size(), 1, "the observer offered one evidence");
    let candidates = handle
        .collate_blocking(true, Vec::new())
        .expect("candidates");
    assert_eq!(candidates, vec![expected.bytes().to_vec()]);
    let news = handle.committed().evidence_news.clone();
    assert_eq!(news.len(), 1, "the relay is to announce it");
    assert_eq!(news[0].1, expected.id().0);
    assert_eq!(news[0].2.as_slice(), expected.bytes());
    // The pool keeps it across a restart, and the restarted node offers nothing more.
    node.stop().expect("a clean stop");
    let node = spawn(&net, &scratch, &clock);
    let handle = node.handle();
    assert_eq!(
        handle.pool_size(),
        1,
        "the pooled evidence survives a restart"
    );
    assert!(handle.committed().evidence_news.is_empty());

    // The next producer's block on the genesis block carries the collated evidence.
    let candidates = handle
        .collate_blocking(true, Vec::new())
        .expect("candidates");
    assert_eq!(candidates, vec![expected.bytes().to_vec()]);
    assert_ne!(chain.scheduled(2), signer);
    let block = chain.accept(2, std::slice::from_ref(&expected));
    hand(&handle, &block);
    assert_eq!(height(&handle), 2);
    assert_eq!(handle.pool_size(), 0, "the block took the evidence");
    let record = (handle.committed().rules.as_ref())
        .and_then(|rules| rules.penalty(&signer).copied())
        .expect("the double signer is penalized");
    let built = (chain.state.rules())
        .and_then(|rules| rules.penalty(&signer).copied())
        .expect("a record on the builder's chain");
    assert_eq!(record, built);
    assert_eq!((record.last_round, record.evidence_height), (1, 2));
    assert!(record.jail_end > record.last_round, "jailed");
    node.stop().expect("a clean stop");
}

#[test]
fn a_pair_recorded_on_the_chain_is_not_offered() {
    let net = Arc::new(lifted::net_enforced(1));
    let mut chain = Lifted::new(&net);
    let first = chain.forge(1, &[], SetHash::Round);
    let second = chain.forge(1, &[chain.transfer(1, 2, 1)], SetHash::Round);
    chain.apply(first.clone()).expect("the first block");
    // Another submitter's evidence of the pair is carried by the next block.
    let carried = chain.accept(2, &[evidence(&net, &first, &second)]);

    let scratch = Scratch::new("fin35-observer-recorded");
    let clock = Arc::new(ManualClock::new(at_slot(3)));
    let node = spawn(&net, &scratch, &clock);
    let handle = node.handle();
    hand(&handle, &first);
    hand(&handle, &carried);
    assert_eq!(height(&handle), 3);
    // The second block makes the pair with a block that has a child: nothing is demoted, and the
    // pair, recorded on the chain, is not offered.
    hand(&handle, &second);
    let committed = handle.committed();
    let held: Vec<[u8; 32]> = (committed.pair_news.iter())
        .map(|(_, block)| block.block.id)
        .collect();
    let second_id = decode_block(&second, |v, _| v == 1, true)
        .expect("a block")
        .id;
    assert_eq!(held, vec![*second_id.as_bytes()], "the node holds the pair");
    assert_eq!(height(&handle), 3);
    assert_eq!(handle.pool_size(), 0);
    assert!(committed.evidence_news.is_empty());
    node.stop().expect("a clean stop");
}

#[test]
fn a_node_on_a_network_that_does_not_enforce_finality_offers_nothing() {
    let net = Arc::new(lifted::net());
    let chain = Lifted::new(&net);
    let first = chain.forge(1, &[], SetHash::Round);
    let second = chain.forge(1, &[chain.transfer(1, 2, 1)], SetHash::Round);

    let scratch = Scratch::new("fin35-observer-lifted");
    let clock = Arc::new(ManualClock::new(at_slot(2)));
    let node = spawn(&net, &scratch, &clock);
    let handle = node.handle();
    hand(&handle, &first);
    hand(&handle, &second);
    let committed = handle.committed();
    assert_eq!(committed.pair_news.len(), 2, "the node holds the pair");
    assert_eq!(handle.pool_size(), 0);
    assert!(committed.evidence_news.is_empty());
    node.stop().expect("a clean stop");
}

#[test]
fn a_pair_found_in_a_candidate_page_that_wins_is_offered_before_the_switch() {
    let net = Arc::new(lifted::net_enforced(1));
    let chain = Lifted::new(&net);
    let signer = chain.scheduled(1);
    let first = chain.forge(1, &[], SetHash::Round);
    let second = chain.forge(1, &[chain.transfer(1, 2, 1)], SetHash::Round);
    // The branch of the second block, with a child in slot 2.
    let mut other = Lifted::new(&net);
    other.apply(second.clone()).expect("the second block");
    let child = other.accept(2, &[]);
    let expected = evidence(&net, &first, &second);

    let scratch = Scratch::new("fin35-observer-page");
    let clock = Arc::new(ManualClock::new(at_slot(3)));
    let node = spawn(&net, &scratch, &clock);
    let handle = node.handle();
    let genesis = tip(&handle);
    hand(&handle, &first);
    assert_eq!(height(&handle), 2);
    // The second block reaches the node only in a page with its child, and the page wins: the
    // node switches from its own block of the pair, which it no longer holds afterwards.
    let outcome = offer_page(&handle, 1, genesis, &[&second, &child]);
    assert_eq!(
        outcome,
        SwitchOutcome::Applied {
            removed: 1,
            holds_last: true
        }
    );
    assert_eq!((height(&handle), tip(&handle)), (3, id_of(&child)));
    assert_eq!(handle.pool_size(), 1, "the observer offered one evidence");
    let pooled = handle
        .pool_transaction_blocking(expected.id().0)
        .expect("a pool answer");
    assert!(pooled.is_some(), "the pool holds the builder's evidence");
    let news = handle.committed().evidence_news.clone();
    assert_eq!(news.len(), 1, "the relay is to announce it");
    assert_eq!(news[0].1, expected.id().0);
    assert_eq!(news[0].2.as_slice(), expected.bytes());

    // The next producer's block on the branch carries it and the double signer is penalized.
    assert_ne!(other.scheduled(3), signer);
    let block = other.accept(3, std::slice::from_ref(&expected));
    hand(&handle, &block);
    assert_eq!(height(&handle), 4);
    assert_eq!(handle.pool_size(), 0, "the block took the evidence");
    let record = (handle.committed().rules.as_ref())
        .and_then(|rules| rules.penalty(&signer).copied())
        .expect("the double signer is penalized");
    let built = (other.state.rules())
        .and_then(|rules| rules.penalty(&signer).copied())
        .expect("a record on the builder's chain");
    assert_eq!(record, built);
    assert!(record.jail_end > record.last_round, "jailed");
    node.stop().expect("a clean stop");
}

#[test]
fn a_demotion_onto_a_held_branch_that_records_the_pair_offers_nothing() {
    let net = Arc::new(lifted::net_enforced(1));
    let chain = Lifted::new(&net);
    let signer = chain.scheduled(1);
    let first = chain.forge(1, &[], SetHash::Round);
    let second = chain.forge(1, &[chain.transfer(1, 2, 1)], SetHash::Round);
    // Another producer's block on the genesis block carries another submitter's evidence of the
    // pair.
    let mut other = Lifted::new(&net);
    let carrier = other.accept(2, &[evidence(&net, &first, &second)]);

    let scratch = Scratch::new("fin35-observer-held-carrier");
    let clock = Arc::new(ManualClock::new(at_slot(3)));
    let node = spawn(&net, &scratch, &clock);
    let handle = node.handle();
    let genesis = tip(&handle);
    hand(&handle, &first);
    // The carrier does not win against the node's block: it is held as a candidate.
    let outcome = offer_page(&handle, 1, genesis, &[&carrier]);
    assert_eq!(outcome, SwitchOutcome::Validated { held: 1 });
    assert_eq!(tip(&handle), id_of(&first));
    // The second block makes the pair: the tip is demoted and the re-selection takes the carrier,
    // whose chain records the pair; the observer, looking after the demotion, offers nothing.
    hand(&handle, &second);
    assert_eq!((height(&handle), tip(&handle)), (2, id_of(&carrier)));
    let committed = handle.committed();
    let record = (committed.rules.as_ref())
        .and_then(|rules| rules.penalty(&signer).copied())
        .expect("the node's chain records the pair");
    assert_eq!(record.evidence_height, 2);
    assert_eq!(handle.pool_size(), 0);
    assert!(committed.evidence_news.is_empty());
    node.stop().expect("a clean stop");
}

/// A pair recorded on the chain is not offered after a start from the records either: the start
/// reads the recorded pair back from the store (the accused's validator record and its tail), and
/// the pair the restarted node comes to hold is found recorded there.
#[test]
fn a_pair_recorded_on_the_chain_is_not_offered_after_a_start_from_the_records() {
    let net = Arc::new(lifted::net_enforced(1));
    let mut chain = Lifted::new(&net);
    let signer = chain.scheduled(1);
    let first = chain.forge(1, &[], SetHash::Round);
    let second = chain.forge(1, &[chain.transfer(1, 2, 1)], SetHash::Round);
    chain.apply(first.clone()).expect("the first block");
    // Another submitter's evidence of the pair is carried by the next block.
    let carried = chain.accept(2, &[evidence(&net, &first, &second)]);
    let pairs: Vec<([u8; 32], [u8; 32])> = (chain.state.rules().expect("an enforced chain"))
        .penalties()
        .pairs_of(&signer)
        .collect();
    assert_eq!(pairs.len(), 1, "the recorded pair");

    let scratch = Scratch::new("fin35-observer-recorded-restart");
    let clock = Arc::new(ManualClock::new(at_slot(3)));
    let node = spawn(&net, &scratch, &clock);
    let handle = node.handle();
    hand(&handle, &first);
    hand(&handle, &carried);
    assert_eq!(height(&handle), 3);
    node.stop().expect("a clean stop");

    // The start reads the records: the rules state holds the recorded pair.
    let node = spawn(&net, &scratch, &clock);
    assert_eq!(node.restore_path(), RestorePath::FromRecords);
    let handle = node.handle();
    assert_eq!((height(&handle), tip(&handle)), (3, id_of(&carried)));
    let rules = (handle.committed().rules.clone()).expect("the rules state");
    assert_eq!(
        rules.penalties().pairs_of(&signer).collect::<Vec<_>>(),
        pairs
    );
    // The second block makes the pair with a block that has a child: nothing is demoted, and the
    // pair, recorded on the chain, is not offered.
    hand(&handle, &second);
    let committed = handle.committed();
    let held: Vec<[u8; 32]> = (committed.pair_news.iter())
        .map(|(_, block)| block.block.id)
        .collect();
    assert_eq!(
        held,
        vec![*id_of(&second).as_bytes()],
        "the node holds the pair"
    );
    assert_eq!((height(&handle), tip(&handle)), (3, id_of(&carried)));
    assert_eq!(handle.pool_size(), 0);
    assert!(committed.evidence_news.is_empty());
    node.stop().expect("a clean stop");
}

/// The state the store of `scratch` starts from, and how it got it.
fn started(net: &common::Net, scratch: &Scratch) -> (RestorePath, State) {
    let mut store = scratch.open();
    let restored = restore(&mut store, net, &net.pinned, &net.genesis.bytes).expect("a start");
    (restored.path, restored.state)
}

/// The observer's offer for a pair found in a candidate page that wins, on stored records: the node
/// holds its own block of the pair, stops and starts from its records (its journal of one byte
/// holds no undo record), and the page of the second block and its child wins: the switch takes the
/// node's block back through the undo record read from the store, and the observer offers the
/// evidence before. The next producer's block on the branch carries it; after a stop the start from
/// the records holds the penalty and the pair, and the state is the branch's.
#[test]
fn a_pair_found_in_a_winning_page_is_offered_on_stored_records_and_its_penalty_starts_from_them() {
    let net = Arc::new(lifted::net_enforced(1));
    let chain = Lifted::new(&net);
    let signer = chain.scheduled(1);
    let first = chain.forge(1, &[], SetHash::Round);
    let second = chain.forge(1, &[chain.transfer(1, 2, 1)], SetHash::Round);
    let mut other = Lifted::new(&net);
    other.apply(second.clone()).expect("the second block");
    let child = other.accept(2, &[]);
    let expected = evidence(&net, &first, &second);

    let scratch = Scratch::new("fin35-observer-page-stored");
    let clock = Arc::new(ManualClock::new(at_slot(3)));
    let node = spawn_with_journal(&net, &scratch, &clock, 1);
    let handle = node.handle();
    let genesis = tip(&handle);
    hand(&handle, &first);
    assert_eq!(height(&handle), 2);
    node.stop().expect("a clean stop");
    let node = spawn_with_journal(&net, &scratch, &clock, 1);
    assert_eq!(node.restore_path(), RestorePath::FromRecords);
    let handle = node.handle();
    assert_eq!((height(&handle), tip(&handle)), (2, id_of(&first)));
    let outcome = offer_page(&handle, 1, genesis, &[&second, &child]);
    assert_eq!(
        outcome,
        SwitchOutcome::Applied {
            removed: 1,
            holds_last: true
        }
    );
    assert_eq!((height(&handle), tip(&handle)), (3, id_of(&child)));
    assert_eq!(handle.pool_size(), 1, "the observer offered one evidence");
    let news = handle.committed().evidence_news.clone();
    assert_eq!(news.len(), 1, "the relay is to announce it");
    assert_eq!(news[0].1, expected.id().0);

    // The next producer's block on the branch carries it; the records hold the penalty.
    assert_ne!(other.scheduled(3), signer);
    let block = other.accept(3, std::slice::from_ref(&expected));
    hand(&handle, &block);
    assert_eq!(height(&handle), 4);
    assert_eq!(handle.pool_size(), 0, "the block took the evidence");
    node.stop().expect("a clean stop");
    let (path, state) = started(&net, &scratch);
    assert_eq!(path, RestorePath::FromRecords);
    assert_eq!(state, other.state);
    let node = spawn_with_journal(&net, &scratch, &clock, 1);
    assert_eq!(node.restore_path(), RestorePath::FromRecords);
    let handle = node.handle();
    let rules = handle.committed().rules.clone().expect("the rules state");
    assert_eq!(
        rules.penalty(&signer).copied(),
        other
            .state
            .rules()
            .and_then(|r| r.penalty(&signer).copied())
    );
    assert_eq!(rules.penalties().pairs_of(&signer).count(), 1, "the pair");
    node.stop().expect("a clean stop");
}

/// The demotion after a removal, with the observer, on stored records: the node holds the double
/// signer's first block with a child; the second block makes the pair (held, the member has a
/// child) and the observer offers its evidence. A removal of one block takes the child back through
/// the undo record read from the store, leaves the member as the tip, and the demotion takes it
/// back the same way before the removal is answered. After a stop the pool still holds the
/// evidence, the next producer's block on the genesis block carries it, and the start from the
/// records holds the penalty.
#[test]
fn a_removal_that_leaves_a_pair_member_demotes_it_through_the_stored_undo_records_and_the_evidence_is_carried()
 {
    let net = Arc::new(lifted::net_enforced(1));
    let mut chain = Lifted::new(&net);
    let signer = chain.scheduled(1);
    let first = chain.forge(1, &[], SetHash::Round);
    let second = chain.forge(1, &[chain.transfer(1, 2, 1)], SetHash::Round);
    let expected = evidence(&net, &first, &second);
    let mut on_first = Lifted::new(&net);
    on_first.apply(first.clone()).expect("the first block");
    let child = on_first.accept(2, &[]);

    let scratch = Scratch::new("fin35-observer-removal-stored");
    let clock = Arc::new(ManualClock::new(at_slot(3)));
    let node = spawn_with_journal(&net, &scratch, &clock, 1);
    let handle = node.handle();
    let genesis = tip(&handle);
    hand(&handle, &first);
    hand(&handle, &child);
    assert_eq!((height(&handle), tip(&handle)), (3, id_of(&child)));
    hand(&handle, &second);
    assert_eq!(
        (height(&handle), tip(&handle)),
        (3, id_of(&child)),
        "the member with a child stays"
    );
    assert_eq!(handle.pool_size(), 1, "the observer offered the pair");
    assert_eq!(handle.remove_blocks_blocking(1), Ok(1));
    assert_eq!(
        (height(&handle), tip(&handle)),
        (1, genesis),
        "the member left as the tip is demoted"
    );
    let news: Vec<[u8; 32]> = (handle.committed().pair_news.iter())
        .map(|(_, block)| block.block.id)
        .collect();
    assert!(news.contains(id_of(&first).as_bytes()), "{news:?}");
    node.stop().expect("a clean stop");
    let (path, state) = started(&net, &scratch);
    assert_eq!(path, RestorePath::FromRecords);
    assert_eq!(state, net.genesis_state());

    let node = spawn_with_journal(&net, &scratch, &clock, 1);
    let handle = node.handle();
    assert_eq!(handle.pool_size(), 1, "the pool kept the evidence");
    assert_ne!(chain.scheduled(2), signer);
    let block = chain.accept(2, std::slice::from_ref(&expected));
    hand(&handle, &block);
    assert_eq!(height(&handle), 2);
    node.stop().expect("a clean stop");
    let (path, state) = started(&net, &scratch);
    assert_eq!(path, RestorePath::FromRecords);
    assert_eq!(state, chain.state);
    assert!(
        state.rules().and_then(|r| r.penalty(&signer)).is_some(),
        "the penalty starts from the records"
    );
}
