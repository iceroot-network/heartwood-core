//! The drill's node half: the scripted chain through the node thread of `heartwood-blockchain`,
//! in this process, with a store in a temporary directory. No socket, no peer, no devnet.
//!
//! Three nodes run over the chain of [`super::chain::build`]:
//!
//! 1. A node of the drill network (its milestones list version 2 from [`VERSION_HEIGHT`]): the
//!    blocks are queued and committed; the blocks from [`MIGRATION_HEIGHT`] are removed and queued
//!    again; a legal version 1 block above the height is refused; the store is read back and then
//!    replayed from the genesis block, and both reach the digest of the first build.
//! 2. A node whose milestones do not list version 2 (a node that has not taken the milestone: its
//!    milestone file lists version 1 throughout and has no migration, so its state is not the
//!    chain's from [`MIGRATION_HEIGHT`] on): it commits up to the block before [`VERSION_HEIGHT`]
//!    and stops there, refusing the block of version 2 at its height. A release that has no layout
//!    for version 2 does not get so far: it refuses the milestone file that lists it when it
//!    starts (`unknown_version`, a test of `heartwood-crypto` without the feature).
//! 3. A node of the drill network that is offered a legal version 2 block below its height and a
//!    legal version 1 block at it: both refused, the chain goes on with the right blocks.
//!
//! The blocks that are refused are legal blocks of the other version, written by the builder.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heartwood_blockchain::{
    BlockSink, ChainRules, IncomingBlock, Node, NodeConfig, NodeError, NodeHandle, NodeParts,
    QueueLimits, Refused, RestorePath, Verdict, restore,
};
use heartwood_crypto::Milestones;
use heartwood_kernel::Clock;
use heartwood_state::digest::csd2;
use heartwood_state::{ApplyContext, State};

use super::chain::{Built, UNLISTED};
use super::common::{Net, POLICY, Scratch};
use super::{Evidence, LAST_HEIGHT, MIGRATION_HEIGHT, VERSION_HEIGHT, check, milestones};

/// Undo records kept in memory without a practical bound.
const MEMORY: usize = 256 * 1024 * 1024;

/// A clock far past every slot of the chain: no block is early.
struct LateClock;

impl Clock for LateClock {
    fn now_ms(&self) -> i64 {
        10_000_000_000
    }
}

/// The rules of the drill network, or of milestones that list header version 1 throughout.
struct Rules {
    net: Arc<Net>,
    milestones: Milestones,
}

impl Rules {
    fn new(net: &Arc<Net>, drill: bool) -> Rules {
        Rules {
            net: Arc::clone(net),
            milestones: milestones(drill),
        }
    }
}

impl ChainRules for Rules {
    fn milestones(&self) -> &Milestones {
        &self.milestones
    }

    fn genesis_context(&self) -> ApplyContext<'_> {
        ApplyContext {
            height: 1,
            params: self.milestones.at(1),
            scope: &self.net.genesis_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }

    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        ApplyContext {
            height,
            params: self.milestones.at(height),
            scope: &self.net.chain_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }
}

/// What the node said of the blocks it refused: the verdict and the code, in order.
#[derive(Default)]
struct Refusals(Mutex<Vec<(Verdict, Option<&'static str>)>>);

impl BlockSink for Refusals {
    fn refused(&self, refused: Refused<'_>) {
        if let Ok(mut all) = self.0.lock() {
            all.push((refused.verdict, refused.code));
        }
    }
}

impl Refusals {
    fn all(&self) -> Vec<(Verdict, Option<&'static str>)> {
        self.0.lock().map(|all| all.clone()).unwrap_or_default()
    }
}

/// A node over a scratch store.
struct Harness {
    net: Arc<Net>,
    drill: bool,
    /// The bytes of undo records the node keeps in memory; 1 makes a removal read them back from
    /// the store.
    journal_budget: usize,
    scratch: Scratch,
    refusals: Arc<Refusals>,
}

impl Harness {
    fn new(built: &Built, name: &str, drill: bool, journal_budget: usize) -> Harness {
        // One directory per node, also when several drills run in one process.
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        Harness {
            net: Arc::clone(&built.net),
            drill,
            journal_budget,
            scratch: Scratch::new(&format!("{name}-{n}")),
            refusals: Arc::new(Refusals::default()),
        }
    }

    fn rules(&self) -> Rules {
        Rules::new(&self.net, self.drill)
    }

    fn spawn(&self) -> Result<Node, String> {
        let mut parts = NodeParts::new(Arc::new(LateClock));
        parts.sink = self.refusals.clone();
        Node::spawn(
            NodeConfig {
                rules: self.rules(),
                pinned: self.net.pinned.clone(),
                genesis_bytes: self.net.genesis.bytes.clone(),
                settings: self.scratch.settings(),
                epoch_seconds: 0,
                limits: QueueLimits::default(),
                journal_budget: self.journal_budget,
            },
            parts,
            heartwood_blockchain::BlockProcessor,
        )
        .map_err(|error| format!("the node does not start: {error:?}"))
    }
}

/// Queue `bytes`, waiting while the queue is full.
fn feed(handle: &NodeHandle, bytes: &[u8]) -> Result<(), String> {
    for _ in 0..3_000 {
        match handle.handle_incoming_block(
            IncomingBlock {
                bytes: bytes.to_vec(),
            },
            false,
        ) {
            Ok(()) => return Ok(()),
            Err(NodeError::Busy(_)) => std::thread::sleep(Duration::from_millis(10)),
            Err(error) => return Err(format!("the node does not take a block: {error:?}")),
        }
    }
    Err("the queue stayed full".to_owned())
}

/// Wait (up to sixty seconds) for `done`.
fn wait(what: &str, mut done: impl FnMut() -> bool) -> Result<(), String> {
    for _ in 0..6_000 {
        if done() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err(format!("timed out waiting for {what}"))
}

fn wait_height(handle: &NodeHandle, height: u32) -> Result<(), String> {
    wait(&format!("height {height}"), || {
        handle.status().is_ok_and(|status| status.height >= height)
    })
}

fn wait_refusals(refusals: &Refusals, count: usize) -> Result<(), String> {
    wait(&format!("{count} refusals"), || {
        refusals.all().len() >= count
    })
}

fn tip_of(handle: &NodeHandle) -> Result<(u32, [u8; 32]), String> {
    let status = handle
        .status()
        .map_err(|error| format!("no status: {error:?}"))?;
    Ok((status.height, *status.id.as_bytes()))
}

fn state_tip(built: &Built, height: u32) -> (u32, [u8; 32]) {
    let state = &built.states[usize::try_from(height - 1).expect("an index")];
    (height, *state.tip().id.as_bytes())
}

fn digest_of(state: &State) -> Result<[u8; 32], String> {
    csd2(state)
        .map(|digest| digest.height_digest)
        .map_err(|error| format!("digest: {error}"))
}

/// The refusal the node reported, as the drill expects it of a version that is not listed.
fn check_unlisted(refusals: &Refusals, count: usize, what: &str) -> Result<(), String> {
    let all = refusals.all();
    let last = all.last().copied();
    check(
        all.len() == count
            && matches!(last, Some((Verdict::InvalidBlock, Some(code))) if code == UNLISTED),
        || format!("{what}: the node's refusals are {all:?}"),
    )
}

/// Node 1: the drill network.
fn drill_network(built: &Built) -> Result<Evidence, String> {
    let mut lines = Vec::new();
    let harness = Harness::new(built, "drill-node-network", true, 1);
    let node = harness.spawn()?;
    check(node.restore_path() == RestorePath::FirstStart, || {
        "the first start is not a first start".to_owned()
    })?;
    let handle = node.handle();
    for bytes in &built.blocks {
        feed(&handle, bytes)?;
    }
    wait_height(&handle, LAST_HEIGHT)?;
    check(tip_of(&handle)? == state_tip(built, LAST_HEIGHT), || {
        "the node's tip is not the first build's".to_owned()
    })?;
    lines.push(format!(
        "node: {} blocks queued and committed across the milestone, the tip is the first build's",
        LAST_HEIGHT - 1
    ));

    // Removal across the milestone, then the same blocks again.
    let floor = MIGRATION_HEIGHT - 1;
    let removed = handle
        .remove_blocks_blocking(LAST_HEIGHT - floor)
        .map_err(|error| format!("the removal failed: {error:?}"))?;
    check(removed == LAST_HEIGHT - floor, || {
        format!("{removed} blocks removed")
    })?;
    check(tip_of(&handle)? == state_tip(built, floor), || {
        "the tip after the removal is not the block below the migration".to_owned()
    })?;
    for bytes in &built.blocks[usize::try_from(MIGRATION_HEIGHT - 2).expect("an index")..] {
        feed(&handle, bytes)?;
    }
    wait_height(&handle, LAST_HEIGHT)?;
    check(tip_of(&handle)? == state_tip(built, LAST_HEIGHT), || {
        "the tip after queueing the blocks again is not the first build's".to_owned()
    })?;
    lines.push(format!(
        "node: {removed} blocks removed across the milestone with the undo records read back from the store (tip back at height {floor}) and queued again, the tip is the first build's"
    ));

    // A legal version 1 block above the height of version 2.
    let above = built
        .others
        .iter()
        .find(|other| other.height == LAST_HEIGHT + 1)
        .ok_or("the block of version 1 above the last height is missing")?;
    feed(&handle, &above.bytes)?;
    wait_refusals(&harness.refusals, 1)?;
    check_unlisted(&harness.refusals, 1, "a version 1 block above the height")?;
    check(tip_of(&handle)? == state_tip(built, LAST_HEIGHT), || {
        "the refusal moved the tip".to_owned()
    })?;
    lines.push(format!(
        "node: a legal version 1 block at height {} is refused ({UNLISTED}) and the tip stays at {LAST_HEIGHT}",
        above.height
    ));
    node.stop()
        .map_err(|error| format!("the node did not stop: {error:?}"))?;

    // The store read back, then replayed from the genesis block.
    let wanted = digest_of(&built.states[usize::try_from(LAST_HEIGHT - 1).expect("an index")])?;
    let rules = harness.rules();
    {
        let mut store = harness.scratch.open();
        let restored = restore(
            &mut store,
            &rules,
            &harness.net.pinned,
            &harness.net.genesis.bytes,
        )
        .map_err(|error| format!("the store does not restore: {error:?}"))?;
        check(restored.path == RestorePath::FromRecords, || {
            format!("the restart took path {:?}", restored.path)
        })?;
        check(digest_of(&restored.state)? == wanted, || {
            "the state read back from the store has another digest".to_owned()
        })?;
        heartwood_blockchain::rollback::clear_state(store.database_mut())
            .map_err(|error| format!("the state records were not cleared: {error:?}"))?;
    }
    {
        let mut store = harness.scratch.open();
        let restored = restore(
            &mut store,
            &rules,
            &harness.net.pinned,
            &harness.net.genesis.bytes,
        )
        .map_err(|error| format!("the store does not replay: {error:?}"))?;
        check(restored.path == RestorePath::Replayed, || {
            format!(
                "the restart without state records took path {:?}",
                restored.path
            )
        })?;
        check(digest_of(&restored.state)? == wanted, || {
            "the state replayed from genesis has another digest".to_owned()
        })?;
    }
    lines.push(
        "node: the stored state reads back to the first build's digest; with the state records cleared, the node replays from the genesis block to the same digest"
            .to_owned(),
    );
    Ok(lines)
}

/// Node 2: milestones that list version 1 throughout.
fn release_without_version_two(built: &Built) -> Result<Evidence, String> {
    let harness = Harness::new(built, "drill-node-v1-listed", false, MEMORY);
    let node = harness.spawn()?;
    let handle = node.handle();
    let last_v1 = VERSION_HEIGHT - 1;
    for bytes in &built.blocks[..usize::try_from(last_v1 - 1).expect("a count")] {
        feed(&handle, bytes)?;
    }
    wait_height(&handle, last_v1)?;
    check(tip_of(&handle)? == state_tip(built, last_v1), || {
        "the node that lists version 1 does not follow the chain up to the height".to_owned()
    })?;
    check(harness.refusals.all().is_empty(), || {
        "a block below the height was refused".to_owned()
    })?;
    feed(
        &handle,
        &built.blocks[usize::try_from(VERSION_HEIGHT - 2).expect("an index")],
    )?;
    wait_refusals(&harness.refusals, 1)?;
    check_unlisted(&harness.refusals, 1, "the block of version 2 at its height")?;
    check(tip_of(&handle)? == state_tip(built, last_v1), || {
        "the node went past the height".to_owned()
    })?;
    node.stop()
        .map_err(|error| format!("the node did not stop: {error:?}"))?;
    Ok(vec![format!(
        "node whose milestones list version 1 throughout: follows heights 2 to {last_v1}, then refuses the version 2 block of height {VERSION_HEIGHT} ({UNLISTED}) and stays at {last_v1}; the refusal is the processor's (an invalid block), there is no separate upgrade message"
    )])
}

/// Node 3: the drill network offered the other version at the two sides of the height.
fn other_versions_at_the_height(built: &Built) -> Result<Evidence, String> {
    let harness = Harness::new(built, "drill-node-sides", true, MEMORY);
    let node = harness.spawn()?;
    let handle = node.handle();
    let below = VERSION_HEIGHT - 1;
    for bytes in &built.blocks[..usize::try_from(below - 2).expect("a count")] {
        feed(&handle, bytes)?;
    }
    wait_height(&handle, below - 1)?;
    let other = |height: u32| {
        built
            .others
            .iter()
            .find(|other| other.height == height)
            .ok_or_else(|| format!("the other-version block of height {height} is missing"))
    };
    // Version 2 below its height.
    let early = other(below)?;
    check(early.version == 2, || {
        "the early block is not version 2".to_owned()
    })?;
    feed(&handle, &early.bytes)?;
    wait_refusals(&harness.refusals, 1)?;
    check_unlisted(&harness.refusals, 1, "a version 2 block below its height")?;
    check(tip_of(&handle)? == state_tip(built, below - 1), || {
        "the early version 2 block moved the tip".to_owned()
    })?;
    // The block that is right for the height goes on.
    feed(
        &handle,
        &built.blocks[usize::try_from(below - 2).expect("an index")],
    )?;
    wait_height(&handle, below)?;
    // Version 1 at the height of version 2.
    let late = other(VERSION_HEIGHT)?;
    check(late.version == 1, || {
        "the late block is not version 1".to_owned()
    })?;
    feed(&handle, &late.bytes)?;
    wait_refusals(&harness.refusals, 2)?;
    check_unlisted(
        &harness.refusals,
        2,
        "a version 1 block at the height of version 2",
    )?;
    check(tip_of(&handle)? == state_tip(built, below), || {
        "the late version 1 block moved the tip".to_owned()
    })?;
    // And the version 2 block of the height is taken.
    feed(
        &handle,
        &built.blocks[usize::try_from(VERSION_HEIGHT - 2).expect("an index")],
    )?;
    wait_height(&handle, VERSION_HEIGHT)?;
    check(tip_of(&handle)? == state_tip(built, VERSION_HEIGHT), || {
        "the node did not take the version 2 block of the height".to_owned()
    })?;
    node.stop()
        .map_err(|error| format!("the node did not stop: {error:?}"))?;
    Ok(vec![format!(
        "node of the drill network: a legal version 2 block at height {below} and a legal version 1 block at height {VERSION_HEIGHT} are both refused ({UNLISTED}) without moving the tip; the right blocks of those heights are taken"
    )])
}

/// The node half of the drill.
pub fn check_node_half(built: &Built) -> Result<Evidence, String> {
    let mut lines = drill_network(built)?;
    lines.extend(release_without_version_two(built)?);
    lines.extend(other_versions_at_the_height(built)?);
    Ok(lines)
}
