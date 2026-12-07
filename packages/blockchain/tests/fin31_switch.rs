//! The switch to a candidate branch (docs/finality.md section 7, Mechanics): a page of the branch
//! is replayed on an isolated copy of the node's state with the same processor, and only a
//! validated prefix that wins the comparison is switched to, in one commit, before which nothing
//! live changes; a branch that loses or breaks a rule changes nothing; a switch refused on its live
//! pass restores the old chain from undo records; the replay's copies and the peer verifier's
//! copies take no turn of each other; and the node ends on the tip the comparison prefers,
//! whichever branch it held (P-F3, the replay).
//!
//! Every fork is made of legal blocks: two branches forged by the production builders on one
//! common prefix and signed with the producers' valid keys, one by every seated validator and one
//! by two of them (fewer heights prevoted). The one block that breaks a rule is made by a seated
//! validator in a slot the round gives another, signed with its own valid key. The refusal in the
//! middle of a switch comes from a processor of this file that wraps the production one and
//! refuses one block on the live pass (fault injection: every block is legal, no byte is changed).

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::lifted::{Rules, branch, forge, forge_by, milestones, prefix, round_for, wait_height};
use common::{Net, Scratch};
use heartwood_blockchain::fork_choice::{BranchOffer, MAX_BRANCH_DEPTH, SwitchOutcome};
use heartwood_blockchain::processor::{ProcessContext, Processed};
use heartwood_blockchain::{
    BlockProcess, BlockProcessor, CommitObserver, IncomingBlock, Node, NodeConfig, NodeEvent,
    NodeHandle, NodeListener, NodeParts, ProcessError, QueueLimits, RoundAfterError, Verdict,
};
use heartwood_crypto::blocks::{BlockId, decode_block};
use heartwood_kernel::ManualClock;
use heartwood_primitives::Address;
use heartwood_state::State;
use heartwood_state::machine::Applied;

/// What the node thread did, in the order it did it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Did {
    /// The processor judged the block at this height (on whatever state it was given).
    Judged(u32),
    /// The observer saw the state after a block applied, at this height.
    Applied(u32),
    /// The observer saw the state after blocks were taken back, at this height.
    Reverted(u32),
    /// The listener heard the events of one commit.
    Committed(Vec<NodeEvent>),
}

type Log = Arc<Mutex<Vec<Did>>>;

/// The production processor, noting each call; it refuses the `refuse.1`-th sight (from 1) of the
/// block whose bytes are `refuse.0`, once.
struct Noting {
    log: Log,
    refuse: Mutex<Option<(Vec<u8>, usize)>>,
    seen: AtomicUsize,
}

impl BlockProcess for Noting {
    fn process(
        &self,
        state: &mut State,
        ctx: &ProcessContext<'_>,
        block: &IncomingBlock,
    ) -> Result<Processed, ProcessError> {
        self.log
            .lock()
            .unwrap()
            .push(Did::Judged(state.height() + 1));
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

struct Observer(Log);

impl CommitObserver for Observer {
    fn applied(&mut self, state: &State, _block: &[u8], _applied: &Applied) {
        self.0.lock().unwrap().push(Did::Applied(state.height()));
    }

    fn reverted(&mut self, state: &State) {
        self.0.lock().unwrap().push(Did::Reverted(state.height()));
    }

    fn restarted(&mut self, _state: &State) {}
}

struct Listener(Log);

impl NodeListener for Listener {
    fn committed(&self, events: &[NodeEvent]) {
        self.0.lock().unwrap().push(Did::Committed(events.to_vec()));
    }
}

/// A fork of a lifted network: the common prefix (slots 1 to 4, heights 2 to 5), a branch of six
/// blocks by every seated validator from slot 5 (slots 5 to 10, heights 6 to 11) and one of eight
/// blocks by the two validators of slots 6 and 7 from slot 11 on (heights 6 to 13, fewer heights
/// prevoted). The second branch leaves slots 5 to 10 empty, so the branches part at the common
/// block and no validator signs two blocks for one slot (a pair the node would demote: section 7,
/// Demotion).
struct Fork {
    net: Arc<Net>,
    prefix: Vec<Vec<u8>>,
    full: Vec<Vec<u8>>,
    two: Vec<Vec<u8>>,
    common: u32,
}

/// The validators the round after `state` schedules for slots 6 and 7: a branch of theirs from
/// slot 5 leaves slot 5 empty.
fn two_of(net: &Net, state: &State) -> [heartwood_primitives::Address; 2] {
    let next = round_for(net, state, 5);
    [next.order()[2], next.order()[3]]
}

fn fork(enforced: bool) -> Fork {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(enforced)));
    let (prefix, state, last_own) = prefix(&net, 1..=4);
    let (full, _) = branch(&net, (&state, &last_own), 5, 6, |_| true);
    let pair = two_of(&net, &state);
    let (two, _) = branch(&net, (&state, &last_own), 11, 8, |p| pair.contains(p));
    Fork {
        common: state.height(),
        net,
        prefix,
        full,
        two,
    }
}

/// A node of `net` on its own store whose clock reads long after every slot (each block it is
/// handed counts as received after its slot), with the noting processor, observer and listener.
fn node(net: &Arc<Net>, scratch: &Scratch, log: &Log, refuse: Option<(Vec<u8>, usize)>) -> Node {
    node_at(net, scratch, log, refuse, 10_000_000)
}

/// As [`node`], with the clock at `now_ms`.
fn node_at(
    net: &Arc<Net>,
    scratch: &Scratch,
    log: &Log,
    refuse: Option<(Vec<u8>, usize)>,
    now_ms: i64,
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
    let mut parts = NodeParts::new(Arc::new(ManualClock::new(now_ms)));
    parts.observer = Box::new(Observer(Arc::clone(log)));
    parts.listener = Arc::new(Listener(Arc::clone(log)));
    let processor = Noting {
        log: Arc::clone(log),
        refuse: Mutex::new(refuse),
        seen: AtomicUsize::new(0),
    };
    Node::spawn(config, parts, processor).expect("the node starts")
}

/// The node holds `blocks` (from height 2), and the listener has heard the commit that ends at
/// the held tip.
fn hold(node: &Node, log: &Log, blocks: &[Vec<u8>]) {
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
    let tip = u32::try_from(blocks.len()).unwrap() + 1;
    wait_height(&node.handle(), tip);
    wait_heard(log, tip);
}

/// Waits until the listener has heard the commit whose applied blocks end at `tip`. The node
/// publishes its committed view (which the status reads) before it calls its listener, so a status
/// at `tip` does not say that the listener has heard the events up to it; without this wait the
/// events of that commit could arrive after the test empties the log and head what it takes next.
fn wait_heard(log: &Log, tip: u32) {
    // Sixty seconds, in steps of ten milliseconds, as `wait_height`.
    for _ in 0..6_000 {
        let heard = (log.lock().unwrap().iter().rev()).any(|did| {
            matches!(did, Did::Committed(events) if applied_heights(events).last() == Some(&tip))
        });
        if heard {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for the listener to hear height {tip}");
}

fn id_of(bytes: &[u8]) -> BlockId {
    decode_block(bytes, |version, _| version == 1, true)
        .expect("a block")
        .id
}

/// The page `blocks` after the block `parent` at `common`.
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

fn offer(handle: &NodeHandle, offer: BranchOffer) -> SwitchOutcome {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(handle.offer_branch(offer))
        .expect("an answer")
}

fn take(log: &Log) -> Vec<Did> {
    std::mem::take(&mut *log.lock().unwrap())
}

fn reverted(heights: impl Iterator<Item = u32>) -> Vec<NodeEvent> {
    heights
        .map(|height| NodeEvent::BlockReverted { height })
        .collect()
}

fn applied_heights(events: &[NodeEvent]) -> Vec<u32> {
    (events.iter())
        .filter_map(|event| match event {
            NodeEvent::BlockApplied { height, .. } => Some(*height),
            _ => None,
        })
        .collect()
}

/// On a network that does not enforce finality the longer branch wins by height: the page is
/// replayed on the copy, block by block, before anything live happens; the first prefix that wins
/// (seven blocks, height 12 against the tip at 11) is switched to in one commit, whose events are
/// the six reverts and then the seven applies; the rest of the page then extends the new tip as an
/// ordinary block.
#[test]
fn a_validated_branch_that_wins_is_switched_to_in_one_commit_at_its_first_winning_prefix() {
    let fork = fork(false);
    let scratch = Scratch::new("fin31-switch-wins");
    let log: Log = Arc::default();
    let node = node(&fork.net, &scratch, &log, None);
    let ours: Vec<Vec<u8>> = [fork.prefix.clone(), fork.full.clone()].concat();
    hold(&node, &log, &ours);
    take(&log);
    let c = fork.common;
    let outcome = offer(
        &node.handle(),
        page(c, fork.prefix.last().unwrap(), &fork.two),
    );
    assert_eq!(
        outcome,
        SwitchOutcome::Applied {
            removed: 6,
            holds_last: true
        }
    );
    let did = take(&log);
    // The replay: seven judgements on the copy, from the block above the common one, and nothing
    // seen or heard before them.
    let replay: Vec<Did> = (c + 1..=c + 7).map(Did::Judged).collect();
    assert_eq!(did[..7], replay[..]);
    // The switch: back to the common block, then the seven blocks judged and applied live.
    assert_eq!(did[7], Did::Reverted(c));
    let live: Vec<Did> = (c + 1..=c + 7)
        .flat_map(|h| [Did::Judged(h), Did::Applied(h)])
        .collect();
    assert_eq!(did[8..22], live[..]);
    let Did::Committed(events) = &did[22] else {
        panic!("one commit after the switch: {did:?}");
    };
    assert_eq!(events[..6], reverted((c + 1..=c + 6).rev())[..]);
    assert_eq!(
        applied_heights(&events[6..]),
        (c + 1..=c + 7).collect::<Vec<_>>()
    );
    // The last block of the page, as an ordinary block of the new tip, in a commit of its own.
    assert_eq!(did[23..25], [Did::Judged(c + 8), Did::Applied(c + 8)]);
    assert!(matches!(&did[25], Did::Committed(events) if applied_heights(events) == [c + 8]));
    assert_eq!(did.len(), 26);
    let tip = node.handle().status().unwrap();
    assert_eq!(
        (tip.height, tip.id),
        (c + 8, id_of(fork.two.last().unwrap()))
    );
    // The committed view holds the new branch above the common block, and nothing of the old.
    let view = node.handle().committed();
    let rows: Vec<(u32, [u8; 32])> = (view.last_blocks.iter())
        .map(|block| (block.block.height, block.block.id))
        .collect();
    let theirs: Vec<(u32, [u8; 32])> = (fork.two.iter().enumerate())
        .map(|(n, bytes)| (c + 1 + u32::try_from(n).unwrap(), *id_of(bytes).as_bytes()))
        .collect();
    assert!(rows.ends_with(&theirs), "{rows:?}");
    assert!(
        rows.windows(2).all(|pair| pair[0].0 + 1 == pair[1].0),
        "{rows:?}"
    );
    node.stop().expect("a clean stop");
}

/// The `MHP` the header of each block of `blocks` carries and the finalized height after it, the
/// blocks being applied after the prefix of `fork`.
fn read(fork: &Fork, blocks: &[Vec<u8>]) -> Vec<(u32, u32)> {
    let mut state = fork.net.genesis_state();
    for bytes in &fork.prefix {
        fork.net
            .process(&mut state, bytes.clone(), common::LATE)
            .unwrap();
    }
    (blocks.iter())
        .map(|bytes| {
            fork.net
                .process(&mut state, bytes.clone(), common::LATE)
                .unwrap();
            let header = decode_block(bytes, |v, _| v == 1, true).unwrap().header;
            (
                header.max_height_prevoted,
                state.tally().unwrap().finalized_height(),
            )
        })
        .collect()
}

/// A branch whose validated tip does not win changes nothing: on a network that does not enforce
/// finality a shorter branch, and on one that does a longer branch with fewer heights prevoted. The
/// page is judged on the copy only, and the observer and the listener hear nothing.
#[test]
fn a_branch_that_loses_after_validation_changes_nothing() {
    for enforced in [false, true] {
        let fork = fork(enforced);
        let scratch = Scratch::new(&format!("fin31-switch-loses-{enforced}"));
        let log: Log = Arc::default();
        let node = node(&fork.net, &scratch, &log, None);
        // Not enforcing: the node holds the longer branch and is offered the shorter one.
        // Enforcing: the node holds as much of the branch of every validator as keeps its
        // finalized height at the common block, and is offered as much of the branch of two as
        // prevotes less at every block, past the node's height.
        let (held, offered) = if enforced {
            let full = read(&fork, &fork.full);
            let n = full.iter().take_while(|(_, f)| *f <= fork.common).count();
            let tip_mhp = full[n - 1].0;
            let two = read(&fork, &fork.two);
            let m = two.iter().take_while(|(mhp, _)| *mhp < tip_mhp).count();
            assert!(m > n, "held {n} of {full:?}, offered {m} of {two:?}");
            (fork.full[..n].to_vec(), fork.two[..m].to_vec())
        } else {
            (fork.two.clone(), fork.full.clone())
        };
        hold(&node, &log, &[fork.prefix.clone(), held].concat());
        let before = node.handle().status().unwrap();
        take(&log);
        let outcome = offer(
            &node.handle(),
            page(fork.common, fork.prefix.last().unwrap(), &offered),
        );
        let len = u32::try_from(offered.len()).unwrap();
        assert_eq!(outcome, SwitchOutcome::Validated { held: len });
        let judged: Vec<Did> = (fork.common + 1..=fork.common + len)
            .map(Did::Judged)
            .collect();
        assert_eq!(take(&log), judged, "judged on the copy only");
        assert_eq!(node.handle().status().unwrap(), before);
        node.stop().expect("a clean stop");
    }
}

/// A branch one of whose blocks breaks a rule (a seated validator forges in a slot the round gives
/// another, signed with its own valid key) is refused on the copy, before anything live changes:
/// the answer names the block as invalid, and the node keeps its tip.
#[test]
fn a_branch_that_breaks_a_rule_is_refused_with_no_live_revert() {
    let fork = fork(false);
    let (_, state, last_own) = prefix(&fork.net, 1..=4);
    // Two blocks from slot 6 (slot 5 left empty, so the branch parts at the common block), then
    // the block of slot 8 by the validator the round seats after the scheduled one.
    let (good, after) = branch(&fork.net, (&state, &last_own), 6, 2, |_| true);
    let slot = 8;
    let round = round_for(&fork.net, &after, slot);
    let other = round.order()[usize::try_from((slot + 1) % 4).unwrap()];
    let bad = forge_by(&fork.net, &after, (slot, Some(other)), &last_own);
    let scratch = Scratch::new("fin31-switch-refused");
    let log: Log = Arc::default();
    let node = node(&fork.net, &scratch, &log, None);
    hold(
        &node,
        &log,
        &[fork.prefix.clone(), fork.full.clone()].concat(),
    );
    let before = node.handle().status().unwrap();
    take(&log);
    let theirs = [good, vec![bad]].concat();
    let outcome = offer(
        &node.handle(),
        page(fork.common, fork.prefix.last().unwrap(), &theirs),
    );
    assert!(
        matches!(
            outcome,
            SwitchOutcome::Refused {
                verdict: Verdict::InvalidBlock,
                code: Some(_)
            }
        ),
        "{outcome:?}"
    );
    let c = fork.common;
    assert_eq!(
        take(&log),
        [Did::Judged(c + 1), Did::Judged(c + 2), Did::Judged(c + 3)]
    );
    assert_eq!(node.handle().status().unwrap(), before);
    node.stop().expect("a clean stop");
}

/// A switch that the live pass refuses at its third block (the test's processor refuses the block
/// the second time it sees it: the first was the replay) restores the old chain: the two branch
/// blocks applied are taken back with their undo records and the six old blocks applied again from
/// the store, the observer hears it all, nothing is committed, and the node is where it was. The
/// same branch offered again is switched to, and a restart finds the store and the state agree.
#[test]
fn the_live_state_is_restored_after_a_refusal_in_the_middle_of_a_switch() {
    let fork = fork(false);
    let c = fork.common;
    let scratch = Scratch::new("fin31-switch-restore");
    let log: Log = Arc::default();
    let refuse = Some((fork.two[2].clone(), 2));
    let node = node(&fork.net, &scratch, &log, refuse);
    hold(
        &node,
        &log,
        &[fork.prefix.clone(), fork.full.clone()].concat(),
    );
    let before = node.handle().status().unwrap();
    let view = node.handle().committed();
    take(&log);
    let theirs = page(c, fork.prefix.last().unwrap(), &fork.two);
    let outcome = offer(&node.handle(), theirs.clone());
    assert_eq!(outcome, SwitchOutcome::Restored { height: c + 3 });
    let mut expected: Vec<Did> = (c + 1..=c + 7).map(Did::Judged).collect();
    expected.push(Did::Reverted(c));
    expected.extend([
        Did::Judged(c + 1),
        Did::Applied(c + 1),
        Did::Judged(c + 2),
        Did::Applied(c + 2),
        Did::Judged(c + 3),
    ]);
    expected.push(Did::Reverted(c));
    expected.extend((c + 1..=c + 6).flat_map(|h| [Did::Judged(h), Did::Applied(h)]));
    assert_eq!(take(&log), expected);
    assert_eq!(node.handle().status().unwrap(), before);
    let after = node.handle().committed();
    assert_eq!(after.last_blocks, view.last_blocks);
    assert_eq!(after.finality, view.finality);
    // The node is whole: the same branch is now taken.
    assert_eq!(
        offer(&node.handle(), theirs),
        SwitchOutcome::Applied {
            removed: 6,
            holds_last: true
        }
    );
    let tip = node.handle().status().unwrap();
    node.stop().expect("a clean stop");
    let again = self::node(&fork.net, &scratch, &log, None);
    assert_eq!(again.handle().status().unwrap(), tip);
    again.stop().expect("a clean stop");
}

/// The same restore on a network that enforces finality, where header rules 2 and 3 read the chain
/// below each block: the node holds the branch of two (its finalized height stays at the common
/// block) and is offered the branch of every validator, whose first winning prefix prevotes more.
/// The live pass is refused at the last block of that prefix; the old blocks applied again are
/// judged against the store's chain, so the node keeps running where it was, and the same branch
/// offered again is switched to.
#[test]
fn the_live_state_is_restored_after_a_refusal_in_the_middle_of_a_switch_that_enforces_finality() {
    use heartwood_finality::fork_choice::{Mode, Preference, TipView, prefer_in};

    let fork = fork(true);
    let c = fork.common;
    assert!(
        read(&fork, &fork.two).iter().all(|(_, f)| *f <= c),
        "the branch of two finalizes nothing above the common block"
    );
    let view = |blocks: &[Vec<u8>]| {
        let (mhp, height) = tip_of(&fork.net, &[fork.prefix.clone(), blocks.to_vec()].concat());
        TipView {
            max_height_prevoted: mhp,
            height,
            received_in_slot: false,
            contains_finalized: true,
        }
    };
    let held = view(&fork.two);
    let wins = (1..=fork.full.len())
        .find(|n| {
            prefer_in(Mode::Enforced, &held, &view(&fork.full[..*n])) == Preference::TakeCandidate
        })
        .expect("a prefix of the branch of every validator wins");
    let k = u32::try_from(wins).unwrap();
    let old = u32::try_from(fork.two.len()).unwrap();
    let scratch = Scratch::new("fin31-switch-restore-enforced");
    let log: Log = Arc::default();
    let refuse = Some((fork.full[wins - 1].clone(), 2));
    let node = node(&fork.net, &scratch, &log, refuse);
    hold(
        &node,
        &log,
        &[fork.prefix.clone(), fork.two.clone()].concat(),
    );
    let before = node.handle().status().unwrap();
    let committed = node.handle().committed();
    take(&log);
    let theirs = page(c, fork.prefix.last().unwrap(), &fork.full);
    let outcome = offer(&node.handle(), theirs.clone());
    assert_eq!(outcome, SwitchOutcome::Restored { height: c + k });
    let mut expected: Vec<Did> = (c + 1..=c + k).map(Did::Judged).collect();
    expected.push(Did::Reverted(c));
    expected.extend((c + 1..c + k).flat_map(|h| [Did::Judged(h), Did::Applied(h)]));
    expected.push(Did::Judged(c + k));
    expected.push(Did::Reverted(c));
    expected.extend((c + 1..=c + old).flat_map(|h| [Did::Judged(h), Did::Applied(h)]));
    assert_eq!(take(&log), expected);
    assert_eq!(node.handle().status().unwrap(), before);
    let after = node.handle().committed();
    assert_eq!(after.last_blocks, committed.last_blocks);
    assert_eq!(after.finality, committed.finality);
    // The node is whole: the same branch is now taken.
    assert!(
        matches!(
            offer(&node.handle(), theirs),
            SwitchOutcome::Applied { removed, .. } if removed == old
        ),
        "the branch is switched to"
    );
    let tip = node.handle().status().unwrap();
    assert_eq!(tip.id, id_of(fork.full.last().unwrap()));
    node.stop().expect("a clean stop");
    let again = self::node(&fork.net, &scratch, &log, None);
    assert_eq!(again.handle().status().unwrap(), tip);
    again.stop().expect("a clean stop");
}

/// On a network that enforces finality a candidate is replayed above the local finalized height
/// only: a branch whose first page was validated while its common block was at or above the floor
/// is refused, with nothing changed, once the node's own chain has finalized past that block.
#[test]
fn a_switch_never_reverts_below_the_floor() {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (prefix_blocks, state, last_own) = prefix(&net, 1..=4);
    let common = state.height();
    let (ours, _) = branch(&net, (&state, &last_own), 5, 14, |_| true);
    let pair = two_of(&net, &state);
    let (theirs, _) = branch(&net, (&state, &last_own), 5, 4, |p| pair.contains(p));
    // The most of our blocks the node can hold with its finalized height at or below the common
    // block, and the first count that takes it above.
    let mut replay = state.clone();
    let mut finalized = Vec::new();
    for bytes in &ours {
        net.process(&mut replay, bytes.clone(), common::LATE)
            .unwrap();
        finalized.push(replay.tally().unwrap().finalized_height());
    }
    let low = finalized.iter().rposition(|f| *f <= common).unwrap() + 1;
    let high = finalized.iter().position(|f| *f > common).unwrap() + 1;
    assert!(low >= 3 && high > low, "finalized heights {finalized:?}");
    let scratch = Scratch::new("fin31-switch-floor");
    let log: Log = Arc::default();
    let node = node(&net, &scratch, &log, None);
    hold(
        &node,
        &log,
        &[prefix_blocks.clone(), ours[..low].to_vec()].concat(),
    );
    let first = page(common, prefix_blocks.last().unwrap(), &theirs[..2]);
    assert_eq!(
        offer(&node.handle(), first),
        SwitchOutcome::Validated { held: 2 }
    );
    for bytes in &ours[low..high] {
        (node.handle())
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            )
            .expect("queued");
    }
    wait_height(&node.handle(), common + u32::try_from(high).unwrap());
    let floor = finalized[high - 1];
    let before = node.handle().status().unwrap();
    let second = page(common + 2, &theirs[1], &theirs[2..]);
    assert_eq!(
        offer(&node.handle(), second.clone()),
        SwitchOutcome::BelowFloor { floor }
    );
    assert_eq!(node.handle().status().unwrap(), before);
    node.stop().expect("a clean stop");
}

/// A clock reading after every slot of the chains past the deepest switch (some ten thousand
/// slots of eight seconds).
const LONG_AFTER_MS: i64 = 1_000_000_000;

/// The node holds `blocks` (from height 2), handed in parts the queue takes, and the listener has
/// heard the commit that ends at the held tip.
fn hold_many(node: &Node, log: &Log, blocks: &[Vec<u8>]) {
    let mut held = 0;
    for part in blocks.chunks(500) {
        for bytes in part {
            (node.handle())
                .handle_incoming_block(
                    IncomingBlock {
                        bytes: bytes.clone(),
                    },
                    false,
                )
                .expect("queued");
        }
        held += part.len();
        wait_height(&node.handle(), u32::try_from(held).unwrap() + 1);
    }
    wait_heard(log, u32::try_from(held).unwrap() + 1);
}

/// The deepest switch: a page of a branch whose common block lies one more than
/// [`MAX_BRANCH_DEPTH`] below the node's tip is not replayed (nothing is judged and the tip stays),
/// and a page whose common block lies exactly that far below is replayed on the copy. Every block
/// is legal: one in each slot by the producer its round schedules, and the branch's block one slot
/// after the node's block above the common one.
#[test]
fn a_page_deeper_than_the_deepest_switch_is_not_replayed_and_one_at_that_depth_is() {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(false)));
    // One block in each slot from 1 (the block of slot s is at height s + 1).
    let last_slot = MAX_BRANCH_DEPTH + 3;
    let tip = last_slot + 1;
    let deep = tip - MAX_BRANCH_DEPTH - 1;
    let (mut state, mut last_own) = (net.genesis_state(), BTreeMap::new());
    let (mut ours, mut at) = (Vec::new(), BTreeMap::new());
    for slot in 1..=last_slot {
        if [deep, deep + 1].contains(&state.height()) {
            at.insert(state.height(), (state.clone(), last_own.clone()));
        }
        let bytes = forge(&net, &state, slot, &last_own);
        let processed = (net.process(&mut state, bytes.clone(), common::LATE))
            .unwrap_or_else(|error| panic!("slot {slot}: {error}"));
        last_own.insert(
            Address::from_bytes(processed.block.block.producer),
            state.height(),
        );
        ours.push(bytes);
    }
    let scratch = Scratch::new("fin31-switch-deepest");
    let log: Log = Arc::default();
    let node = node_at(&net, &scratch, &log, None, LONG_AFTER_MS);
    hold_many(&node, &log, &ours);
    let before = node.handle().status().unwrap();
    assert_eq!(before.height, tip);
    take(&log);
    for (common, judged) in [(deep, false), (deep + 1, true)] {
        let (at_common, last_own) = &at[&common];
        let (theirs, _) = branch(&net, (at_common, last_own), common + 1, 1, |_| true);
        let parent = &ours[usize::try_from(common - 2).unwrap()];
        let outcome = offer(&node.handle(), page(common, parent, &theirs));
        if judged {
            assert_eq!(tip - common, MAX_BRANCH_DEPTH);
            assert_eq!(outcome, SwitchOutcome::Validated { held: 1 });
            assert_eq!(take(&log), [Did::Judged(common + 1)]);
        } else {
            assert_eq!(tip - common, MAX_BRANCH_DEPTH + 1);
            assert_eq!(outcome, SwitchOutcome::TooDeep);
            assert_eq!(take(&log), [], "nothing judged");
        }
        assert_eq!(node.handle().status().unwrap(), before);
    }
    node.stop().expect("a clean stop");
}

/// A branch fed page by page that never wins (on a network that enforces finality, a branch of two
/// of the four validators prevotes less than the node's tip however long it grows) is replayed
/// while it is at most [`MAX_BRANCH_DEPTH`] blocks long and ended when it grows one past: every
/// block was judged on the copy only, nothing live changed, and the candidate is gone (a page that
/// would continue it links to nothing the node holds).
#[test]
fn a_branch_that_grows_past_the_deepest_switch_without_winning_ends_with_nothing_live_changed() {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true)));
    let (prefix_blocks, state, last_own) = prefix(&net, 1..=4);
    let common = state.height();
    let (full, _) = branch(&net, (&state, &last_own), 5, 6, |_| true);
    // The node holds as much of the branch of every validator as keeps its finalized height at the
    // common block (the floor stays at or below it).
    let mut replay = state.clone();
    let mut held = Vec::new();
    for bytes in &full {
        net.process(&mut replay, bytes.clone(), common::LATE)
            .unwrap();
        if replay.tally().unwrap().finalized_height() > common {
            break;
        }
        held.push(bytes.clone());
    }
    assert!(!held.is_empty());
    let header = |bytes: &[u8]| decode_block(bytes, |v, _| v == 1, true).unwrap().header;
    let tip_mhp = header(held.last().unwrap()).max_height_prevoted;
    let pair = two_of(&net, &state);
    let length = usize::try_from(MAX_BRANCH_DEPTH).unwrap() + 2;
    // From slot 11, after the slots of `full`: no validator signs two blocks for one slot.
    let (theirs, _) = branch(&net, (&state, &last_own), 11, length, |p| pair.contains(p));
    assert!(
        (theirs.iter()).all(|bytes| header(bytes).max_height_prevoted < tip_mhp),
        "the branch of two prevotes less than the tip at every block"
    );
    let scratch = Scratch::new("fin31-switch-grows");
    let log: Log = Arc::default();
    let node = node_at(&net, &scratch, &log, None, LONG_AFTER_MS);
    hold(&node, &log, &[prefix_blocks.clone(), held].concat());
    let before = node.handle().status().unwrap();
    take(&log);
    let depth = usize::try_from(MAX_BRANCH_DEPTH).unwrap();
    let mut from = 0;
    while from < depth {
        let to = from + 1_000;
        let (at, parent) = if from == 0 {
            (common, prefix_blocks.last().unwrap())
        } else {
            (common + u32::try_from(from).unwrap(), &theirs[from - 1])
        };
        assert_eq!(
            offer(&node.handle(), page(at, parent, &theirs[from..to])),
            SwitchOutcome::Validated {
                held: u32::try_from(to).unwrap()
            }
        );
        from = to;
    }
    // The page whose first block takes the branch one past the deepest switch ends it.
    let at = common + MAX_BRANCH_DEPTH;
    let last = page(at, &theirs[depth - 1], &theirs[depth..]);
    assert_eq!(offer(&node.handle(), last), SwitchOutcome::TooDeep);
    let did = take(&log);
    assert_eq!(did.len(), depth + 1);
    assert!(
        did.iter().all(|d| matches!(d, Did::Judged(_))),
        "judged on the copy only"
    );
    assert_eq!(node.handle().status().unwrap(), before);
    let next = page(at + 1, &theirs[depth], &theirs[depth + 1..]);
    assert_eq!(offer(&node.handle(), next), SwitchOutcome::DoesNotLink);
    assert_eq!(take(&log), [], "the candidate is gone");
    node.stop().expect("a clean stop");
}

/// The replay's copy of the state and the peer verifier's copies take no turn of each other: a
/// question about a round asked right after a page was replayed is answered (not turned away as
/// busy), and a page offered right after a question made a copy is replayed.
#[test]
fn the_replay_and_the_verifier_s_copies_take_no_turn_of_each_other() {
    let fork = fork(false);
    let scratch = Scratch::new("fin31-switch-budgets");
    let log: Log = Arc::default();
    let node = node(&fork.net, &scratch, &log, None);
    hold(
        &node,
        &log,
        &[fork.prefix.clone(), fork.two.clone()].concat(),
    );
    let c = fork.common;
    let common_id = id_of(fork.prefix.last().unwrap());
    let (_, at_common, _) = prefix(&fork.net, 1..=4);
    let round = at_common.round().number() + 1;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let ask = |height, id| runtime.block_on(node.handle().round_after(height, id, round, [7; 7]));
    let first = page(c, fork.prefix.last().unwrap(), &fork.full[..3]);
    assert_eq!(
        offer(&node.handle(), first),
        SwitchOutcome::Validated { held: 3 }
    );
    let answer = ask(c, common_id);
    assert!(!matches!(answer, Err(RoundAfterError::Busy)), "{answer:?}");
    // The verifier's own copy holds its next one back; the replay goes on.
    let again = ask(c - 1, id_of(&fork.prefix[fork.prefix.len() - 2]));
    assert_eq!(again.unwrap_err(), RoundAfterError::Busy);
    let second = page(c + 3, &fork.full[2], &fork.full[3..]);
    assert_eq!(
        offer(&node.handle(), second),
        SwitchOutcome::Validated { held: 6 }
    );
    node.stop().expect("a clean stop");
}

/// The tip of `blocks` after the prefix, as the node would read it: its `MHP` and height.
fn tip_of(net: &Net, blocks: &[Vec<u8>]) -> (u32, u32) {
    let mut state = net.genesis_state();
    for bytes in blocks {
        net.process(&mut state, bytes.clone(), common::LATE)
            .unwrap();
    }
    let row = decode_block(blocks.last().unwrap(), |version, _| version == 1, true).unwrap();
    (row.header.max_height_prevoted, state.height())
}

/// P-F3, the replay: for forks of legal branches of several shapes, on a network that enforces
/// finality and on one that does not, a node that holds one branch and is offered the other ends on
/// the tip the comparison prefers among the validated prefixes (every block arrived after its
/// slot, so the receipt flags never decide), and never on both: whichever branch it held, the two
/// nodes end on one tip, or each keeps its own on a full tie.
#[test]
fn p_f3_the_node_ends_on_the_tip_the_comparison_prefers_whichever_branch_it_held() {
    use heartwood_finality::fork_choice::{Mode, Preference, TipView, prefer_in};

    // (blocks by every validator, blocks by two of them) above the common block.
    let shapes = [(3, 3), (2, 5), (5, 2), (4, 6), (6, 4), (1, 1)];
    let mut cases = 0;
    for enforced in [false, true] {
        let mode = if enforced {
            Mode::Enforced
        } else {
            Mode::NotEnforced
        };
        let net = Arc::new(Net::with_milestones(4, 2, milestones(enforced)));
        let (prefix_blocks, state, last_own) = prefix(&net, 1..=4);
        let pair = two_of(&net, &state);
        for (full_count, two_count) in shapes {
            let (a, _) = branch(&net, (&state, &last_own), 5, full_count, |_| true);
            // After the slots of `a`: no validator signs two blocks for one slot.
            let after = 5 + u32::try_from(full_count).unwrap();
            let (b, _) = branch(&net, (&state, &last_own), after, two_count, |p| {
                pair.contains(p)
            });
            let view = |blocks: &[Vec<u8>]| {
                let (mhp, height) =
                    tip_of(&net, &[prefix_blocks.clone(), blocks.to_vec()].concat());
                TipView {
                    max_height_prevoted: mhp,
                    height,
                    received_in_slot: false,
                    contains_finalized: true,
                }
            };
            // The tip a node holding `held` ends on when offered `other`: the first prefix of
            // `other` the comparison prefers to `held`'s tip, then the rest of `other`.
            let expected = |held: &[Vec<u8>], other: &[Vec<u8>]| {
                let wins = (1..=other.len()).any(|n| {
                    prefer_in(mode, &view(held), &view(&other[..n])) == Preference::TakeCandidate
                });
                if wins { other } else { held }
                    .last()
                    .map(|b| id_of(b))
                    .unwrap()
            };
            let mut ends = Vec::new();
            for (held, other) in [(&a, &b), (&b, &a)] {
                let scratch = Scratch::new(&format!(
                    "fin31-pf3-{enforced}-{full_count}-{two_count}-{}",
                    ends.len()
                ));
                let log: Log = Arc::default();
                let node = node(&net, &scratch, &log, None);
                hold(&node, &log, &[prefix_blocks.clone(), held.clone()].concat());
                offer(
                    &node.handle(),
                    page(state.height(), prefix_blocks.last().unwrap(), other),
                );
                let tip = node.handle().status().unwrap().id;
                assert_eq!(
                    tip,
                    expected(held, other),
                    "enforced {enforced}, shape ({full_count}, {two_count})"
                );
                ends.push(tip);
                node.stop().expect("a clean stop");
                cases += 1;
            }
            // Never both switched: either both ended on one tip, or each kept its own (a tie).
            let (a_tip, b_tip) = (id_of(a.last().unwrap()), id_of(b.last().unwrap()));
            assert!(
                ends[0] == ends[1] || (ends[0] == a_tip && ends[1] == b_tip),
                "enforced {enforced}, shape ({full_count}, {two_count}): {ends:?}"
            );
        }
    }
    assert_eq!(cases, 24);
}
