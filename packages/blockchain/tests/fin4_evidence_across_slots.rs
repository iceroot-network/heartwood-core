//! The relay's evidence observer on a contradiction across slots (`docs/finality.md` 8 and 9.2):
//! two forgers that run one validator's key each sign from their own record. The first signs a
//! block that the chain leaves; the second, whose record never held that block, signs the
//! validator's next block with the previous forged height of its own record. The two headers are
//! of different slots and contradict (the second claims a previous block below the first). A node
//! that validated both offers the `EVIDENCE` to its own pool, once; the next producer's block
//! carries it and the validator is penalized.
//!
//! A chain by slot of four seats with an election check every round. Each forger's blocks are made
//! by the production builders on the chain that forger sees, with the previous forged height an
//! honest forger writes there (the validator's latest block on that chain), and signed once with
//! the validator's key in force. The evidence the tests compare with is the production builder's
//! over the same two blocks. Nothing here alters a byte or a signature.

mod common;
mod lifted;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::Scratch;
use heartwood_blockchain::fork_choice::{BranchOffer, SwitchOutcome};
use heartwood_blockchain::{
    BlockProcessor, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts, PoolSteps, QueueLimits,
};
use heartwood_crypto::Params;
use heartwood_crypto::blocks::{BlockId, decode_block};
use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TransactionId};
use heartwood_finality::Contradiction;
use heartwood_kernel::ManualClock;
use heartwood_pool::{AddError, BatchResult, Changes, Collated, Entry, Options, Pool, PoolContext};
use heartwood_primitives::Address;
use heartwood_state::finality::penalties::{Evidence, SignedHeader};
use heartwood_transactions::pool_query::tx_rules;
use lifted::{BLOCK_TIME, Lifted, Rules, SEATS, SetHash};

/// The header and witness of a block's bytes as one signed header of an evidence object.
fn signed_header(bytes: &[u8]) -> SignedHeader {
    let block = decode_block(bytes, |version, _| version == 1, true).expect("a block");
    SignedHeader::new(&block.header, &block.witness).expect("a signed header")
}

/// The object of the headers of two blocks.
fn object(a: &[u8], b: &[u8]) -> Evidence {
    Evidence::new(signed_header(a), signed_header(b)).expect("an object")
}

/// The production builder's `EVIDENCE` of the headers of two blocks.
fn evidence(net: &common::Net, a: &[u8], b: &[u8]) -> Transaction<Operation> {
    evidence_transaction(&object(a, b).encode(), &tx_rules(net.milestones.at(2)))
        .expect("an evidence")
}

/// Half a second into `slot`, in milliseconds after the epoch.
fn at_slot(slot: u32) -> i64 {
    i64::from(slot * BLOCK_TIME) * 1000 + 500
}

/// What the node posted to its pool, in order: each entry's bytes and the pool's answer, `None`
/// when the pool took it and the reason when it refused it. In these tests only the evidence
/// observer posts.
type Posts = Arc<Mutex<Vec<(Vec<u8>, Option<&'static str>)>>>;

/// The production pool, with a log of every entry posted to it. Every call is the pool's own.
struct Logged {
    pool: Pool,
    posts: Posts,
}

impl PoolSteps for Logged {
    fn restore(&mut self, ctx: &mut PoolContext<'_>) -> Result<Changes, AddError> {
        PoolSteps::restore(&mut self.pool, ctx)
    }

    fn add_batch(
        &mut self,
        entries: &[Entry],
        ctx: &mut PoolContext<'_>,
    ) -> Result<BatchResult, AddError> {
        let batch = PoolSteps::add_batch(&mut self.pool, entries, ctx)?;
        let mut posts = self.posts.lock().expect("the log");
        for (index, entry) in entries.iter().enumerate() {
            let refused = (batch.refused.iter()).find(|refused| refused.index == index);
            posts.push((
                entry.bytes.clone(),
                refused.map(|refused| refused.refusal.reason),
            ));
        }
        Ok(batch)
    }

    fn collate(
        &mut self,
        ctx: &mut PoolContext<'_>,
        exclude: &[TransactionId],
    ) -> Result<Collated, AddError> {
        PoolSteps::collate(&mut self.pool, ctx, exclude)
    }

    fn unconfirmed(&self, exclude: &[TransactionId], params: &Params) -> Vec<Vec<u8>> {
        PoolSteps::unconfirmed(&self.pool, exclude, params)
    }

    fn remove_forged(
        &mut self,
        forged: &[TransactionId],
        ctx: &mut PoolContext<'_>,
    ) -> Result<Changes, AddError> {
        PoolSteps::remove_forged(&mut self.pool, forged, ctx)
    }

    fn readd(&mut self, entries: &[Entry], ctx: &mut PoolContext<'_>) -> Result<Changes, AddError> {
        PoolSteps::readd(&mut self.pool, entries, ctx)
    }

    fn size(&self) -> usize {
        PoolSteps::size(&self.pool)
    }

    fn by_arrival(&self, offset: usize, limit: usize) -> Vec<TransactionId> {
        PoolSteps::by_arrival(&self.pool, offset, limit)
    }

    fn get(&self, id: &TransactionId) -> Option<Vec<u8>> {
        PoolSteps::get(&self.pool, id)
    }

    fn highest_nonce(&self, sender: &[u8; 32]) -> Option<u64> {
        PoolSteps::highest_nonce(&self.pool, sender)
    }
}

/// The pool's answers to what the node posted so far, in order.
fn answers(posts: &Posts) -> Vec<Option<&'static str>> {
    (posts.lock().expect("the log").iter())
        .map(|(_, answer)| *answer)
        .collect()
}

/// The bytes of the last entry the node posted.
fn last_posted(posts: &Posts) -> Vec<u8> {
    (posts.lock().expect("the log").last())
        .map(|(bytes, _)| bytes.clone())
        .expect("a post")
}

/// A node with a pool on the scratch store, whose clock is `clock`.
fn spawn(net: &Arc<common::Net>, scratch: &Scratch, clock: &Arc<ManualClock>) -> Node {
    spawn_logged(net, scratch, clock).0
}

/// [`spawn`], with the log of what the node posts to its pool.
fn spawn_logged(
    net: &Arc<common::Net>,
    scratch: &Scratch,
    clock: &Arc<ManualClock>,
) -> (Node, Posts) {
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
    let posts = Posts::default();
    parts.pool = Some(Box::new(Logged {
        pool,
        posts: Arc::clone(&posts),
    }));
    let node = Node::spawn(config, parts, BlockProcessor).expect("the node starts");
    (node, posts)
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

/// What the two forgers of one validator sign, and the chain the network keeps.
struct TwoForgers<'a> {
    /// The validator whose key two forgers run.
    validator: Address,
    /// The first forger's block of slot 1 on the genesis block, at height 2.
    first: Vec<u8>,
    /// The blocks of slots 2 and 3 by the next producers, which never received `first`.
    others: [Vec<u8>; 2],
    /// The blocks of the slots from 4 up to the validator's next slot, by their producers.
    between: Vec<Vec<u8>>,
    /// The validator's next slot.
    slot: u32,
    /// The chain the network keeps, up to the block before the validator's next slot.
    chain: Lifted<'a>,
}

/// The first forger signs slot 1; the producers of slots 2 and 3 build on the genesis block; the
/// chain goes on to the slot before the validator's next one.
fn two_forgers(net: &common::Net) -> TwoForgers<'_> {
    let seen_by_first = Lifted::new(net);
    let validator = seen_by_first.scheduled(1);
    let first = seen_by_first.forge(1, &[], SetHash::Round);
    let mut chain = Lifted::new(net);
    let others = [chain.accept(2, &[]), chain.accept(3, &[])];
    let mut between = Vec::new();
    let mut slot = SEATS;
    while chain.scheduled(slot) != validator {
        between.push(chain.accept(slot, &[]));
        slot += 1;
        assert!(slot < 3 * SEATS, "the validator keeps its seat in round 2");
    }
    assert_eq!(chain.latest_of(&validator), 0, "no block of its own here");
    TwoForgers {
        validator,
        first,
        others,
        between,
        slot,
        chain,
    }
}

/// A node that applied the first forger's block, then switched to the chain the network keeps.
fn node_that_saw_the_first(
    net: &Arc<common::Net>,
    scratch: &Scratch,
    clock: &Arc<ManualClock>,
    run: &TwoForgers<'_>,
) -> Node {
    let node = spawn(net, scratch, clock);
    let handle = node.handle();
    let genesis = tip(&handle);
    hand(&handle, &run.first);
    assert_eq!((height(&handle), tip(&handle)), (2, id_of(&run.first)));
    let outcome = offer_page(&handle, 1, genesis, &[&run.others[0], &run.others[1]]);
    assert_eq!(
        outcome,
        SwitchOutcome::Applied {
            removed: 1,
            holds_last: true
        }
    );
    clock.set(at_slot(run.slot + 2));
    for block in &run.between {
        hand(&handle, block);
    }
    assert_eq!(height(&handle), run.chain.state.height());
    assert_eq!(handle.pool_size(), 0, "nothing contradicts so far");
    node
}

#[test]
fn the_second_forgers_next_block_is_offered_as_evidence_and_the_block_that_carries_it_jails() {
    let net = Arc::new(lifted::net_enforced(1));
    let mut run = two_forgers(&net);
    // The second forger's record never held the first block: the previous forged height it
    // writes is the validator's latest block on the chain, none.
    let second = run.chain.forge(run.slot, &[], SetHash::Round);
    let pair = object(&run.first, &second);
    assert_ne!(
        pair.first().header().timestamp / BLOCK_TIME,
        pair.second().header().timestamp / BLOCK_TIME,
        "two slots"
    );
    assert_eq!(pair.check_structure(2), Ok(Contradiction::OverlappingVotes));
    let expected = evidence(&net, &run.first, &second);

    let scratch = Scratch::new("fin4-across-offered");
    let clock = Arc::new(ManualClock::new(at_slot(3)));
    let node = node_that_saw_the_first(&net, &scratch, &clock, &run);
    let handle = node.handle();
    hand(&handle, &second);
    run.chain.apply(second.clone()).expect("the second block");
    assert_eq!(
        (height(&handle), tip(&handle)),
        (run.chain.state.height(), id_of(&second))
    );
    assert!(
        handle.committed().pair_news.is_empty(),
        "no pair of one slot"
    );
    assert_eq!(handle.pool_size(), 1, "the observer offered one evidence");
    let candidates = handle
        .collate_blocking(true, Vec::new())
        .expect("candidates");
    assert_eq!(candidates, vec![expected.bytes().to_vec()]);
    let news = handle.committed().evidence_news.clone();
    assert_eq!(news.len(), 1, "the relay is to announce it");
    assert_eq!(news[0].1, expected.id().0);
    assert_eq!(news[0].2.as_slice(), expected.bytes());

    // The next producer's block carries it: the validator is penalized as for any evidence.
    assert_ne!(run.chain.scheduled(run.slot + 1), run.validator);
    let carrier = run
        .chain
        .accept(run.slot + 1, std::slice::from_ref(&expected));
    hand(&handle, &carrier);
    assert_eq!(height(&handle), run.chain.state.height());
    assert_eq!(handle.pool_size(), 0, "the block took the evidence");
    let record = (handle.committed().rules.as_ref())
        .and_then(|rules| rules.penalty(&run.validator).copied())
        .expect("the validator is penalized");
    let built = (run.chain.state.rules())
        .and_then(|rules| rules.penalty(&run.validator).copied())
        .expect("a record on the builder's chain");
    assert_eq!(record, built);
    assert!(record.jail_end > record.last_round, "jailed");
    // Later blocks of the others bring no second offer of the pair.
    let mut slot = run.slot + 2;
    for _ in 0..2 {
        while run.chain.scheduled(slot) == run.validator {
            slot += 1;
        }
        clock.set(at_slot(slot + 1));
        let block = run.chain.accept(slot, &[]);
        hand(&handle, &block);
        slot += 1;
    }
    assert_eq!(height(&handle), run.chain.state.height());
    assert_eq!(handle.pool_size(), 0);
    assert_eq!(handle.committed().evidence_news.len(), 1);
    node.stop().expect("a clean stop");
}

/// One forger with one record: its record holds the first block, so its next block names that
/// block's height. The two headers do not contradict and nothing is offered.
#[test]
fn a_next_block_signed_from_the_record_that_holds_the_first_is_no_evidence() {
    let net = Arc::new(lifted::net_enforced(1));
    let mut run = two_forgers(&net);
    let next = run
        .chain
        .forge_fields(run.slot, &[], SetHash::Round, |e| e, |_| 2);
    assert!(object(&run.first, &next).check_structure(2).is_err());

    let scratch = Scratch::new("fin4-across-one-record");
    let clock = Arc::new(ManualClock::new(at_slot(3)));
    let node = node_that_saw_the_first(&net, &scratch, &clock, &run);
    let handle = node.handle();
    hand(&handle, &next);
    run.chain.apply(next.clone()).expect("the next block");
    assert_eq!(
        (height(&handle), tip(&handle)),
        (run.chain.state.height(), id_of(&next))
    );
    assert_eq!(handle.pool_size(), 0);
    assert!(handle.committed().evidence_news.is_empty());
    node.stop().expect("a clean stop");
}

/// The headers are remembered in memory only. A node restarted after the chain left the first
/// block no longer holds it: the second forger's block is applied and nothing is offered.
#[test]
fn a_node_restarted_after_the_first_block_left_its_chain_offers_nothing() {
    let net = Arc::new(lifted::net_enforced(1));
    let mut run = two_forgers(&net);
    let second = run.chain.forge(run.slot, &[], SetHash::Round);

    let scratch = Scratch::new("fin4-across-restart");
    let clock = Arc::new(ManualClock::new(at_slot(3)));
    let node = node_that_saw_the_first(&net, &scratch, &clock, &run);
    node.stop().expect("a clean stop");
    let node = spawn(&net, &scratch, &clock);
    let handle = node.handle();
    hand(&handle, &second);
    run.chain.apply(second.clone()).expect("the second block");
    assert_eq!(
        (height(&handle), tip(&handle)),
        (run.chain.state.height(), id_of(&second))
    );
    assert_eq!(handle.pool_size(), 0);
    assert!(handle.committed().evidence_news.is_empty());
    // The chain goes on.
    let block = run.chain.accept(run.slot + 1, &[]);
    hand(&handle, &block);
    assert_eq!(height(&handle), run.chain.state.height());
    node.stop().expect("a clean stop");
}

/// As for a pair of one slot, the observer offers the pair of an accused that is already jailed
/// and the pool refuses it: nothing is pooled and nothing announced. The validator double signs
/// slot 1 (two blocks of one slot), the node's observer offers that evidence and the block of
/// slot 2 carries it; the second forger then signs the validator's next block.
#[test]
fn a_pair_across_slots_of_a_jailed_validator_is_refused_by_the_pool() {
    let net = Arc::new(lifted::net_enforced(1));
    let seen_by_first = Lifted::new(&net);
    let validator = seen_by_first.scheduled(1);
    let first = seen_by_first.forge(1, &[], SetHash::Round);
    let twin = seen_by_first.forge(1, &[seen_by_first.transfer(1, 2, 1)], SetHash::Round);
    let of_one_slot = evidence(&net, &first, &twin);

    let scratch = Scratch::new("fin4-across-jailed");
    let clock = Arc::new(ManualClock::new(at_slot(2)));
    let node = spawn(&net, &scratch, &clock);
    let handle = node.handle();
    hand(&handle, &first);
    hand(&handle, &twin);
    assert_eq!(height(&handle), 1, "the tip was demoted");
    assert_eq!(handle.pool_size(), 1);
    let mut chain = Lifted::new(&net);
    let carrier = chain.accept(2, std::slice::from_ref(&of_one_slot));
    hand(&handle, &carrier);
    assert_eq!(handle.pool_size(), 0, "the block took the evidence");
    let mut slot = 3;
    while chain.scheduled(slot) != validator {
        clock.set(at_slot(slot + 1));
        let block = chain.accept(slot, &[]);
        hand(&handle, &block);
        slot += 1;
        assert!(
            slot < 3 * SEATS,
            "the jailed validator keeps its seat in round 2"
        );
    }
    clock.set(at_slot(slot + 1));
    let second = chain.accept(slot, &[]);
    assert!(object(&first, &second).check_structure(2).is_ok());
    hand(&handle, &second);
    assert_eq!(
        (height(&handle), tip(&handle)),
        (chain.state.height(), id_of(&second))
    );
    assert_eq!(handle.pool_size(), 0, "the pool refuses a jailed accused");
    assert_eq!(handle.committed().evidence_news.len(), 1, "the first alone");
    node.stop().expect("a clean stop");
}

/// A pair the pool refused only because its accused was jailed is offered again after the
/// release. As the test above up to the second forger's block, whose evidence the pool refuses;
/// the chain goes on without the validator, and at the first block the node takes with its clock
/// in a round at or above both bounds of the record, the observer offers the same pair again:
/// the pool takes it, the next block carries it and a second penalty applies. Nothing is posted
/// to the pool between the refusal and the release.
#[test]
fn a_pair_across_slots_refused_for_the_jail_is_offered_again_after_the_release_and_carried() {
    refused_for_the_jail_and_offered_again_after_the_release(2, "fin4-across-released");
}

/// As the test above with the withheld bound above the jail bound: in the rounds between the
/// two the accused is no longer jailed but withheld (rule EVR-6), the pool would refuse the
/// evidence again, and the observer posts nothing before the withheld bound's round.
#[test]
fn a_pair_across_slots_is_not_offered_again_while_the_accused_is_withheld_after_the_jail() {
    refused_for_the_jail_and_offered_again_after_the_release(4, "fin4-across-withheld");
}

/// The run of the two tests above on a network whose evidence withholds for `withheld` rounds
/// (and jails for one election check of one round).
fn refused_for_the_jail_and_offered_again_after_the_release(withheld: u32, name: &str) {
    let net = Arc::new(lifted::net_penalised(1, 1, withheld));
    let seen_by_first = Lifted::new(&net);
    let validator = seen_by_first.scheduled(1);
    let first = seen_by_first.forge(1, &[], SetHash::Round);
    let twin = seen_by_first.forge(1, &[seen_by_first.transfer(1, 2, 1)], SetHash::Round);
    let of_one_slot = evidence(&net, &first, &twin);

    let scratch = Scratch::new(name);
    let clock = Arc::new(ManualClock::new(at_slot(2)));
    let (node, posts) = spawn_logged(&net, &scratch, &clock);
    let handle = node.handle();
    hand(&handle, &first);
    hand(&handle, &twin);
    assert_eq!(handle.pool_size(), 1);
    assert_eq!(answers(&posts), vec![None], "the pair of one slot, taken");
    assert_eq!(last_posted(&posts), of_one_slot.bytes());
    let mut chain = Lifted::new(&net);
    let carrier = chain.accept(2, std::slice::from_ref(&of_one_slot));
    hand(&handle, &carrier);
    assert_eq!(handle.pool_size(), 0, "the block took the evidence");
    let penalty = |chain: &Lifted<'_>| {
        (chain.state.rules())
            .and_then(|rules| rules.penalty(&validator).copied())
            .expect("a record on the builder's chain")
    };
    let before = penalty(&chain);
    assert_eq!(
        before.withheld_until - before.jail_end,
        withheld - 2,
        "the jail bound two rounds after the evidence's round, the withheld bound {withheld}"
    );
    let release = before.jail_end.max(before.withheld_until);
    let mut slot = 3;
    while chain.scheduled(slot) != validator {
        clock.set(at_slot(slot + 1));
        let block = chain.accept(slot, &[]);
        hand(&handle, &block);
        slot += 1;
        assert!(slot < 3 * SEATS, "the jailed validator keeps its seat");
    }
    assert!(1 + slot / SEATS < release, "still jailed");
    clock.set(at_slot(slot + 1));
    let second = chain.accept(slot, &[]);
    // The second forger's block contradicts both blocks of slot 1; the pair is made with the
    // highest remembered header, of two at one height the one with the higher block id.
    let member = match id_of(&first).as_bytes() > id_of(&twin).as_bytes() {
        true => &first,
        false => &twin,
    };
    let expected = evidence(&net, member, &second);
    assert_eq!(
        answers(&posts).len(),
        1,
        "nothing posted while the chain goes on"
    );
    hand(&handle, &second);
    assert_eq!(height(&handle), chain.state.height());
    assert_eq!(handle.pool_size(), 0, "the pool refuses a jailed accused");
    assert_eq!(
        answers(&posts),
        vec![None, Some("evidence_accused_jailed")],
        "the pair across slots, refused for the jail"
    );
    assert_eq!(last_posted(&posts), expected.bytes());

    // The others' blocks up to the release: nothing is posted while the clock's round is below
    // a bound, and the pair is offered at the first block after.
    let mut offered_in = None;
    for _ in 0..8 * SEATS {
        slot += 1;
        if chain.scheduled(slot) == validator {
            continue;
        }
        let judged_in = 1 + (slot + 1) / SEATS;
        clock.set(at_slot(slot + 1));
        let block = chain.accept(slot, &[]);
        hand(&handle, &block);
        assert_eq!(height(&handle), chain.state.height());
        if judged_in >= release {
            offered_in = Some(judged_in);
            break;
        }
        assert_eq!(
            handle.pool_size(),
            0,
            "round {judged_in} is below {release}"
        );
        assert_eq!(
            answers(&posts).len(),
            2,
            "nothing posted in round {judged_in}, below {release}"
        );
    }
    assert_eq!(
        offered_in,
        Some(release),
        "the first round after the bounds"
    );
    assert_eq!(handle.pool_size(), 1, "the observer offered the pair again");
    assert_eq!(
        answers(&posts),
        vec![None, Some("evidence_accused_jailed"), None],
        "offered once more, and taken"
    );
    assert_eq!(last_posted(&posts), expected.bytes());
    let candidates = handle
        .collate_blocking(true, Vec::new())
        .expect("candidates");
    assert_eq!(candidates, vec![expected.bytes().to_vec()]);
    let news = handle.committed().evidence_news.clone();
    assert_eq!(news.len(), 2, "the relay is to announce the second too");
    assert_eq!(news[1].1, expected.id().0);

    // The next producer's block carries it: a second penalty, equal to the builder chain's.
    slot += 1;
    while chain.scheduled(slot) == validator {
        slot += 1;
    }
    clock.set(at_slot(slot + 1));
    let carrier = chain.accept(slot, std::slice::from_ref(&expected));
    hand(&handle, &carrier);
    assert_eq!(height(&handle), chain.state.height());
    assert_eq!(handle.pool_size(), 0, "the block took the evidence");
    let record = (handle.committed().rules.as_ref())
        .and_then(|rules| rules.penalty(&validator).copied())
        .expect("the validator is penalized");
    assert_eq!(record, penalty(&chain));
    assert!(record.last_round >= release && record.jail_end > before.jail_end);
    // Later blocks bring no third offer.
    for _ in 0..2 {
        slot += 1;
        while chain.scheduled(slot) == validator {
            slot += 1;
        }
        clock.set(at_slot(slot + 1));
        let block = chain.accept(slot, &[]);
        hand(&handle, &block);
    }
    assert_eq!(height(&handle), chain.state.height());
    assert_eq!(handle.pool_size(), 0);
    assert_eq!(handle.committed().evidence_news.len(), 2);
    assert_eq!(answers(&posts).len(), 3, "no third post");
    node.stop().expect("a clean stop");
}

/// A pair the pool refuses for a reason that is not a bar is not kept. The validator double signs
/// slot 1; the observer offers that evidence and the pool takes it, but no block carries it. The
/// second forger's block in the validator's next slot makes a pair across slots, which the pool
/// refuses because it already holds an evidence against that accused (`evidence_pending`): the
/// accused is neither jailed nor withheld, and the observer posts nothing more at the later looks.
#[test]
fn a_pair_across_slots_refused_for_another_reason_is_not_kept() {
    let net = Arc::new(lifted::net_enforced(1));
    let seen_by_first = Lifted::new(&net);
    let validator = seen_by_first.scheduled(1);
    let first = seen_by_first.forge(1, &[], SetHash::Round);
    let twin = seen_by_first.forge(1, &[seen_by_first.transfer(1, 2, 1)], SetHash::Round);
    let of_one_slot = evidence(&net, &first, &twin);

    let scratch = Scratch::new("fin4-across-other-reason");
    let clock = Arc::new(ManualClock::new(at_slot(2)));
    let (node, posts) = spawn_logged(&net, &scratch, &clock);
    let handle = node.handle();
    hand(&handle, &first);
    hand(&handle, &twin);
    assert_eq!(handle.pool_size(), 1);
    assert_eq!(answers(&posts), vec![None]);
    assert_eq!(last_posted(&posts), of_one_slot.bytes());
    // The chain goes on without carrying it, up to the validator's next slot.
    let mut chain = Lifted::new(&net);
    let mut slot = 2;
    while chain.scheduled(slot) != validator {
        clock.set(at_slot(slot + 1));
        let block = chain.accept(slot, &[]);
        hand(&handle, &block);
        slot += 1;
        assert!(slot < 3 * SEATS, "the validator keeps its seat in round 2");
    }
    clock.set(at_slot(slot + 1));
    let second = chain.accept(slot, &[]);
    assert!(object(&first, &second).check_structure(2).is_ok());
    hand(&handle, &second);
    assert_eq!(
        (height(&handle), tip(&handle)),
        (chain.state.height(), id_of(&second))
    );
    let record =
        (handle.committed().rules.as_ref()).and_then(|rules| rules.penalty(&validator).copied());
    assert_eq!(record, None, "neither jailed nor withheld");
    assert_eq!(
        answers(&posts),
        vec![None, Some("evidence_pending")],
        "the pair across slots, refused: the pool holds an evidence against the accused"
    );
    // The later looks post nothing: the refused pair was not kept.
    for _ in 0..4 {
        slot += 1;
        while chain.scheduled(slot) == validator {
            slot += 1;
        }
        clock.set(at_slot(slot + 1));
        let block = chain.accept(slot, &[]);
        hand(&handle, &block);
    }
    assert_eq!(height(&handle), chain.state.height());
    assert_eq!(handle.pool_size(), 1, "the first evidence alone");
    assert_eq!(answers(&posts).len(), 2, "nothing posted again");
    assert_eq!(handle.committed().evidence_news.len(), 1);
    node.stop().expect("a clean stop");
}

/// Two forgers sign the SAME height in two slots: the first forger's block of slot 1 stands on
/// the genesis block, and so does the second forger's block of the validator's next slot, whose
/// relay never received a block in between. Any two headers of one height by one producer
/// contradict (double forging); they are of two slots, so the pair book holds no pair and the
/// evidence is that of the headers the node remembers by producer.
#[test]
fn two_blocks_of_one_height_in_two_slots_are_offered_as_evidence_of_double_forging() {
    let net = Arc::new(lifted::net_enforced(1));
    let seen_by_first = Lifted::new(&net);
    let validator = seen_by_first.scheduled(1);
    let first = seen_by_first.forge(1, &[], SetHash::Round);
    let seen_by_second = Lifted::new(&net);
    let mut slot = SEATS;
    while seen_by_second.scheduled(slot) != validator {
        slot += 1;
        assert!(slot < 3 * SEATS, "the validator keeps its seat in round 2");
    }
    let second = seen_by_second.forge(slot, &[], SetHash::Round);
    let pair = object(&first, &second);
    assert_eq!(
        (pair.first().votes().height, pair.second().votes().height),
        (2, 2),
        "one height"
    );
    assert_ne!(
        pair.first().header().timestamp / BLOCK_TIME,
        pair.second().header().timestamp / BLOCK_TIME,
        "two slots"
    );
    assert_eq!(pair.check_structure(2), Ok(Contradiction::DoubleForge));
    let expected = evidence(&net, &first, &second);

    let scratch = Scratch::new("fin4-across-one-height");
    let clock = Arc::new(ManualClock::new(at_slot(slot + 1)));
    let node = spawn(&net, &scratch, &clock);
    let handle = node.handle();
    let genesis = tip(&handle);
    hand(&handle, &first);
    assert_eq!((height(&handle), tip(&handle)), (2, id_of(&first)));
    assert_eq!(handle.pool_size(), 0);
    // The second block comes as a candidate branch of one block on the genesis block.
    let outcome = offer_page(&handle, 1, genesis, &[&second]);
    assert!(
        matches!(
            outcome,
            SwitchOutcome::Validated { held: 1 } | SwitchOutcome::Applied { removed: 1, .. }
        ),
        "the node validated the second block: {outcome:?}"
    );
    assert!(
        handle.committed().pair_news.is_empty(),
        "no pair of one slot"
    );
    assert_eq!(handle.pool_size(), 1, "the observer offered one evidence");
    let pooled = handle
        .pool_transaction_blocking(expected.id().0)
        .expect("a pool answer");
    assert!(pooled.is_some(), "the pool holds the builder's evidence");
    node.stop().expect("a clean stop");
}

/// The other order of arrival: the node follows the chain to the second forger's block and only
/// then validates the first forger's block, offered as a candidate branch of one block that does
/// not win. The same evidence is offered.
#[test]
fn the_first_block_validated_after_the_second_is_offered_as_the_same_evidence() {
    let net = Arc::new(lifted::net_enforced(1));
    let mut run = two_forgers(&net);
    let second = run.chain.forge(run.slot, &[], SetHash::Round);
    let expected = evidence(&net, &run.first, &second);

    let scratch = Scratch::new("fin4-across-other-order");
    let clock = Arc::new(ManualClock::new(at_slot(run.slot + 2)));
    let node = spawn(&net, &scratch, &clock);
    let handle = node.handle();
    let genesis = tip(&handle);
    for block in run.others.iter().chain(&run.between) {
        hand(&handle, block);
    }
    hand(&handle, &second);
    run.chain.apply(second.clone()).expect("the second block");
    assert_eq!(
        (height(&handle), tip(&handle)),
        (run.chain.state.height(), id_of(&second))
    );
    assert_eq!(handle.pool_size(), 0);
    let outcome = offer_page(&handle, 1, genesis, &[&run.first]);
    assert_eq!(outcome, SwitchOutcome::Validated { held: 1 });
    assert_eq!(tip(&handle), id_of(&second), "the node stays on its chain");
    assert_eq!(handle.pool_size(), 1, "the observer offered one evidence");
    let pooled = handle
        .pool_transaction_blocking(expected.id().0)
        .expect("a pool answer");
    assert!(pooled.is_some(), "the pool holds the builder's evidence");
    node.stop().expect("a clean stop");
}
