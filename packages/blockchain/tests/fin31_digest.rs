//! The live state after a candidate branch the node does not take, and after a switch refused on
//! its live pass, has the canonical state digest (CSD-2) of a state that never saw the branch.
//!
//! Every block is legal: two honest branches forged by the production builders on one common
//! prefix and signed with the producers' valid keys, and one block of a seated validator in a slot
//! the round gives another, signed with its own valid key. The refusal on the live pass comes from
//! a processor of this file that wraps the production one and refuses one legal block once (fault
//! injection: no byte is changed).

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::lifted::{Rules, branch, forge_by, milestones, prefix, round_for, wait_height};
use common::{Net, Scratch};
use heartwood_blockchain::fork_choice::{BranchOffer, SwitchOutcome};
use heartwood_blockchain::processor::{ProcessContext, Processed};
use heartwood_blockchain::{
    BlockProcess, BlockProcessor, CommitObserver, IncomingBlock, Node, NodeConfig, NodeParts,
    ProcessError, QueueLimits, Verdict,
};
use heartwood_crypto::blocks::{BlockId, decode_block};
use heartwood_kernel::ManualClock;
use heartwood_state::State;
use heartwood_state::digest::csd2;
use heartwood_state::machine::Applied;

type Digests = Arc<Mutex<Vec<(u32, [u8; 32])>>>;

struct Refusing {
    refuse: Mutex<Option<(Vec<u8>, usize)>>,
    seen: AtomicUsize,
}

impl BlockProcess for Refusing {
    fn process(
        &self,
        state: &mut State,
        ctx: &ProcessContext<'_>,
        block: &IncomingBlock,
    ) -> Result<Processed, ProcessError> {
        let mut refuse = self.refuse.lock().unwrap();
        if let Some((bytes, at)) = refuse.as_ref()
            && *bytes == block.bytes
            && self.seen.fetch_add(1, Ordering::SeqCst) + 1 == *at
        {
            *refuse = None;
            return Err(ProcessError::NotJudged("a refusal of the test's processor"));
        }
        drop(refuse);
        BlockProcessor.process(state, ctx, block)
    }
}

struct Digesting(Digests);

fn digest(state: &State) -> [u8; 32] {
    csd2(state).expect("a digest").height_digest
}

impl CommitObserver for Digesting {
    fn applied(&mut self, state: &State, _block: &[u8], _applied: &Applied) {
        self.0.lock().unwrap().push((state.height(), digest(state)));
    }

    fn reverted(&mut self, state: &State) {
        self.0.lock().unwrap().push((state.height(), digest(state)));
    }

    fn restarted(&mut self, state: &State) {
        self.0.lock().unwrap().push((state.height(), digest(state)));
    }
}

fn node(
    net: &Arc<Net>,
    scratch: &Scratch,
    log: &Digests,
    refuse: Option<(Vec<u8>, usize)>,
) -> Node {
    let config = NodeConfig {
        rules: Rules(Arc::clone(net)),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: 256 * 1024 * 1024,
    };
    let mut parts = NodeParts::new(Arc::new(ManualClock::new(10_000_000)));
    parts.observer = Box::new(Digesting(Arc::clone(log)));
    let processor = Refusing {
        refuse: Mutex::new(refuse),
        seen: AtomicUsize::new(0),
    };
    Node::spawn(config, parts, processor).expect("the node starts")
}

fn push(node: &Node, blocks: &[Vec<u8>]) {
    for bytes in blocks {
        (node.handle())
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            )
            .expect("queued");
    }
}

fn id_of(bytes: &[u8]) -> BlockId {
    decode_block(bytes, |version, _| version == 1, true)
        .expect("a block")
        .id
}

fn page(common: u32, parent: &[u8], blocks: &[Vec<u8>]) -> BranchOffer {
    BranchOffer {
        common,
        parent: id_of(parent),
        ids: blocks.iter().map(|bytes| id_of(bytes)).collect(),
        blocks: (blocks.iter())
            .map(|bytes| IncomingBlock {
                bytes: bytes.clone(),
            })
            .collect(),
        received: None,
    }
}

fn offer(node: &Node, offer: BranchOffer) -> SwitchOutcome {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(node.handle().offer_branch(offer))
        .expect("an answer")
}

/// The digest of a state that applied `blocks` on the genesis state of `net`, never seeing a branch.
fn reference(net: &Net, blocks: &[Vec<u8>]) -> (u32, [u8; 32]) {
    let mut state = net.genesis_state();
    for bytes in blocks {
        net.process(&mut state, bytes.clone(), common::LATE)
            .unwrap();
    }
    (state.height(), digest(&state))
}

/// The `MHP` of each block of `blocks` and the finalized height after it, applied after `pre`.
fn read(net: &Net, pre: &[Vec<u8>], blocks: &[Vec<u8>]) -> Vec<(u32, u32)> {
    let mut state = net.genesis_state();
    for bytes in pre {
        net.process(&mut state, bytes.clone(), common::LATE)
            .unwrap();
    }
    (blocks.iter())
        .map(|bytes| {
            net.process(&mut state, bytes.clone(), common::LATE)
                .unwrap();
            let header = decode_block(bytes, |v, _| v == 1, true).unwrap().header;
            (
                header.max_height_prevoted,
                state.tally().unwrap().finalized_height(),
            )
        })
        .collect()
}

fn last(log: &Digests) -> (u32, [u8; 32]) {
    *log.lock().unwrap().last().expect("an observed state")
}

/// For a branch that loses after validation (both forms) and one that breaks a rule: the node's next
/// own block is applied on a live state whose digest is the digest of a state that never saw the
/// branch.
#[test]
fn a_branch_not_taken_leaves_the_live_state_digest_identical() {
    for (case, enforced) in [("loses", false), ("loses", true), ("refused", false)] {
        let net = Arc::new(Net::with_milestones(4, 2, milestones(enforced)));
        let (pre, state, last_own) = prefix(&net, 1..=4);
        let c = state.height();
        let (ours, _) = branch(&net, (&state, &last_own), 5, 7, |_| true);
        let next = round_for(&net, &state, 5);
        let pair = [next.order()[2], next.order()[3]];
        // From slot 12, after the slots of `ours`: no validator signs two blocks for one slot.
        let (two, _) = branch(&net, (&state, &last_own), 12, 8, |p| pair.contains(p));
        let (held, offered): (usize, Vec<Vec<u8>>) = match (case, enforced) {
            ("loses", false) => (6, two[..4].to_vec()),
            ("loses", true) => {
                // As much of ours as keeps the finalized height at the common block, and as much of
                // theirs as prevotes less at every block.
                let full = read(&net, &pre, &ours);
                let n = full.iter().take_while(|(_, f)| *f <= c).count();
                let tip_mhp = full[n - 1].0;
                let theirs = read(&net, &pre, &two);
                let m = theirs.iter().take_while(|(mhp, _)| *mhp < tip_mhp).count();
                assert!(m >= 1 && n < ours.len(), "n {n} m {m}");
                (n, two[..m].to_vec())
            }
            _ => {
                let (good, after) = branch(&net, (&state, &last_own), 6, 2, |_| true);
                let slot = 8;
                let round = round_for(&net, &after, slot);
                let other = round.order()[usize::try_from((slot + 1) % 4).unwrap()];
                let bad = forge_by(&net, &after, (slot, Some(other)), &last_own);
                (6, [good, vec![bad]].concat())
            }
        };
        let scratch = Scratch::new(&format!("fin31-digest-{case}-{enforced}"));
        let log: Digests = Arc::default();
        let node = node(&net, &scratch, &log, None);
        let ours_held = [pre.clone(), ours[..held].to_vec()].concat();
        push(&node, &ours_held);
        wait_height(&node.handle(), u32::try_from(ours_held.len()).unwrap() + 1);
        assert_eq!(
            last(&log),
            reference(&net, &ours_held),
            "{case} {enforced}: before"
        );
        let outcome = offer(&node, page(c, pre.last().unwrap(), &offered));
        match case {
            "loses" => assert!(
                matches!(outcome, SwitchOutcome::Validated { .. }),
                "{case} {enforced}: {outcome:?}"
            ),
            _ => assert!(
                matches!(
                    outcome,
                    SwitchOutcome::Refused {
                        verdict: Verdict::InvalidBlock,
                        ..
                    }
                ),
                "{outcome:?}"
            ),
        }
        let seen = log.lock().unwrap().len();
        push(&node, &ours[held..=held]);
        let all = [ours_held.clone(), ours[held..=held].to_vec()].concat();
        wait_height(&node.handle(), u32::try_from(all.len()).unwrap() + 1);
        assert_eq!(
            log.lock().unwrap().len(),
            seen + 1,
            "{case} {enforced}: one apply"
        );
        assert_eq!(
            last(&log),
            reference(&net, &all),
            "{case} {enforced}: after"
        );
        assert_eq!(node.handle().status().unwrap().id, id_of(&ours[held]));
        node.stop().expect("a clean stop");
    }
}

/// A switch refused on its live pass: the state the restore leaves has the digest the old tip had
/// before the offer, and the node's next own block is applied on it with the digest of a state that
/// never saw the branch.
#[test]
fn a_refused_switch_restores_the_state_digest() {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(false)));
    let (pre, state, last_own) = prefix(&net, 1..=4);
    let c = state.height();
    let (ours, _) = branch(&net, (&state, &last_own), 5, 7, |_| true);
    let next = round_for(&net, &state, 5);
    let pair = [next.order()[2], next.order()[3]];
    // From slot 12, after the slots of `ours`: no validator signs two blocks for one slot.
    let (two, _) = branch(&net, (&state, &last_own), 12, 8, |p| pair.contains(p));
    for k in [0_usize, 2, 6] {
        let scratch = Scratch::new(&format!("fin31-digest-restore-{k}"));
        let log: Digests = Arc::default();
        let node = node(&net, &scratch, &log, Some((two[k].clone(), 2)));
        let held = [pre.clone(), ours[..6].to_vec()].concat();
        push(&node, &held);
        wait_height(&node.handle(), c + 6);
        let before = last(&log);
        assert_eq!(before, reference(&net, &held));
        let outcome = offer(&node, page(c, pre.last().unwrap(), &two));
        assert_eq!(
            outcome,
            SwitchOutcome::Restored {
                height: c + 1 + u32::try_from(k).unwrap()
            },
            "k {k}"
        );
        assert_eq!(last(&log), before, "k {k}: the restored state's digest");
        push(&node, &ours[6..7]);
        wait_height(&node.handle(), c + 7);
        let all = [held, ours[6..7].to_vec()].concat();
        assert_eq!(
            last(&log),
            reference(&net, &all),
            "k {k}: the next block on it"
        );
        node.stop().expect("a clean stop");
    }
}
