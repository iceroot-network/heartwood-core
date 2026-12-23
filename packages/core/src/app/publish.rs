//! What the process makes of the node thread's output: the [`Published`] snapshot the client and
//! the server read, kept current from the committed view; and the listener that puts the node's
//! events on the bus. The sink that holds a peer to the block it served and the node refused is
//! [`super::faults`].
//!
//! The node thread publishes a [`Committed`] view after each commit and the state of its queue.
//! [`run`] makes a [`Published`] of them: the last blocks in the form the wire holds them (a block
//! already converted is reused, only a new one is converted), the pool's size, the last block
//! ping, and the two facts the follower owns: whether the node is synced and whether it is idle.
//! The follower ([`heartwood_blockchain::follower`]) says when the node is synced (it has booted,
//! its queue is idle and its tip is within three block times of the clock); idle is read from
//! the node's queue (nothing queued, no job running). The node's first sync, which the server's
//! idle and handshake scoring wait for, is armed once, when the follower says synced after its
//! boot and the node has applied a block from outside (a peer's, downloaded or posted): a relay
//! that has met no peer is not one that has synced with a network.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use heartwood_blockchain::follower::DriverStatus;
use heartwood_blockchain::{Committed, NodeEvent, NodeHandle, NodeListener, QueueStatus};
use heartwood_crypto::crypto::slots;
use heartwood_crypto::{Milestones, Network};
use heartwood_database::StoredBlock;
use heartwood_kernel::Clock;
use heartwood_kernel::bus::EventBus;
use heartwood_p2p::chain::ChainBlock;
use heartwood_p2p::errors::LookupError;
use heartwood_p2p::node_services::QueueState;
use heartwood_p2p::view::BlockPing;
use tokio::sync::watch;

use super::chain::{Published, Snapshots, block_bytes, channel};
use super::services::Links;

/// How often the snapshot is made again without a commit: the node stops being synced when its
/// tip grows old.
const REFRESH: Duration = Duration::from_secs(1);

/// The tip is current when it is younger than this many block times.
const SYNCED_WITHIN: u64 = 3;

/// What the snapshots are made from.
#[derive(Clone)]
pub struct PublishParts {
    /// The node thread.
    pub node: NodeHandle,
    /// The links, whose last block ping the snapshot carries.
    pub links: Arc<Links>,
    /// The milestones.
    pub milestones: Arc<Milestones>,
    /// The network.
    pub network: Arc<Network>,
    /// The wall clock.
    pub clock: Arc<dyn Clock>,
}

/// A stored block as the wire holds it.
pub(super) fn converted(stored: &StoredBlock) -> Result<Arc<ChainBlock>, LookupError> {
    let bytes = block_bytes(stored)?;
    let block = ChainBlock::decode(&bytes).map_err(|error| LookupError(error.to_string()))?;
    Ok(Arc::new(block))
}

/// Whether a tip stamped `timestamp` (seconds after the epoch) is current at `now_ms`.
pub fn is_current(
    milestones: &Milestones,
    network: &Network,
    tip: u32,
    timestamp: u32,
    now_ms: i64,
) -> bool {
    let (block_time, epoch_ms) = super::rounds::slot_times(milestones, network, tip);
    let now = slots::epoch_time(now_ms, epoch_ms);
    // A tip stamped after the clock (a clock a little behind) is as young as it can be.
    let age = now.saturating_sub(i64::from(timestamp)).max(0);
    u64::try_from(age).is_ok_and(|age| age < SYNCED_WITHIN.saturating_mul(block_time))
}

/// Whether the node is synced as published, and whether that is the node's first sync.
///
/// The follower says whether the node is synced; before it exists nothing is, and a tip that is
/// not current is not. The first sync is armed after the follower's boot and the first block from
/// outside that the node has applied (`outside`: a block a peer served, downloaded or posted; the
/// block of the node's own forger is not one, and a block received and not yet judged is not
/// either), so a relay that has met no peer is never armed.
pub fn sync_facts(driver: Option<&DriverStatus>, current: bool, outside: bool) -> (bool, bool) {
    let Some(driver) = driver else {
        return (false, false);
    };
    let synced = driver.synced && current;
    (synced, synced && driver.booted && outside)
}

/// The snapshot of `committed` with `ping`, `pool_size` and `synced` as given, reusing the
/// converted blocks of `before`. A block that cannot be converted is an error: a snapshot with a
/// hole is not published.
fn assemble(
    committed: Arc<Committed>,
    before: &[Arc<ChainBlock>],
    queue: QueueStatus,
    facts: (Option<BlockPing>, usize, bool),
) -> Result<Published, LookupError> {
    let mut blocks = Vec::with_capacity(committed.last_blocks.len());
    for stored in &committed.last_blocks {
        match before
            .iter()
            .find(|held| held.id.as_bytes() == &stored.block.id)
        {
            Some(held) => blocks.push(Arc::clone(held)),
            None => blocks.push(converted(stored)?),
        }
    }
    let mut published = Published::new(committed, blocks)
        .ok_or_else(|| LookupError("the node's last blocks do not end at its tip".into()))?;
    (published.ping, published.pool_size, published.synced) = facts;
    published.idle = queue.queued == 0 && !queue.running;
    Ok(published)
}

impl PublishParts {
    /// The snapshot of `committed`, reusing the converted blocks of `before`.
    pub fn snapshot(
        &self,
        committed: Arc<Committed>,
        before: &[Arc<ChainBlock>],
        queue: QueueStatus,
    ) -> Result<Published, LookupError> {
        let tip = committed.tip;
        let now = self.clock.now_ms();
        let current = is_current(
            &self.milestones,
            &self.network,
            tip.height,
            tip.timestamp,
            now,
        );
        let driver = self.links.follower.get().map(|status| *status.borrow());
        let ping = self.links.pings.get();
        let outside = self.links.outside_applied.load(Ordering::Acquire);
        let (synced, first) = sync_facts(driver.as_ref(), current, outside);
        if first {
            let _ = self.links.first_synced.set(self.clock.monotonic_ms());
        }
        let facts = (ping, self.node.pool_size(), synced);
        assemble(committed, before, queue, facts)
    }
}

/// The first snapshot, and the channel the next ones go to.
pub fn start(
    parts: &PublishParts,
) -> Result<(watch::Sender<Arc<Published>>, Snapshots), LookupError> {
    let first = parts.snapshot(
        parts.node.committed(),
        &[],
        *parts.node.queue_status().borrow(),
    )?;
    Ok(channel(first))
}

/// Keep `snapshots` current until `stop` says so: a new snapshot at every commit, at every change
/// of the queue and every second, and the queue's running state for the server's waits.
pub async fn run(
    parts: PublishParts,
    snapshots: watch::Sender<Arc<Published>>,
    queue_state: watch::Sender<QueueState>,
    mut stop: watch::Receiver<bool>,
    monitor: Arc<super::relay::Monitor>,
) {
    let mut committed = parts.node.subscribe();
    let mut queue = parts.node.queue_status();
    let mut tick = tokio::time::interval(REFRESH);
    let mut upgrade = None;
    loop {
        let status = *queue.borrow_and_update();
        queue_state.send_replace(QueueState {
            new_block: false,
            running: status.running,
        });
        let latest = Arc::clone(&committed.borrow_and_update());
        // A replay can cross an activation in a single update. Remove obsolete
        // peer records even if no further blocks or requests arrive.
        let active = parts
            .milestones
            .protocol_upgrade(latest.tip.height)
            .map(|p| p.height());
        if active != upgrade {
            monitor.disconnect_invalid_peers();
            upgrade = active;
        }
        let before = snapshots.borrow().last_blocks.clone();
        match parts.snapshot(latest, &before, status) {
            Ok(next) => {
                snapshots.send_replace(Arc::new(next));
            }
            Err(error) => {
                heartwood_kernel::warning!("The node's view could not be published: {error}");
            }
        }
        tokio::select! {
            changed = committed.changed() => {
                // The node thread ended and dropped its sender: nothing more will be published.
                if changed.is_err() {
                    return;
                }
            }
            _ = queue.changed() => {}
            _ = tick.tick() => {}
            _ = stop.changed() => return,
        }
    }
}

/// The node's events on the bus.
pub struct BusListener(pub EventBus);

impl NodeListener for BusListener {
    fn committed(&self, events: &[NodeEvent]) {
        for event in events {
            self.0.emit(event.event());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::testing::{genesis, node};

    #[test]
    fn a_snapshot_reuses_the_blocks_it_has_converted_and_converts_the_new_ones() {
        let node = node("publish");
        let genesis = &node.genesis;
        let committed = Arc::clone(&genesis.committed);
        let before = vec![Arc::clone(&genesis.block)];
        let facts = || (None, 3, true);
        // The snapshot of the view whose tip is converted already holds the one it was given.
        let made = assemble(
            Arc::clone(&committed),
            &before,
            QueueStatus::default(),
            facts(),
        )
        .unwrap();
        assert!(Arc::ptr_eq(made.tip().unwrap(), &before[0]));
        assert!(made.idle && made.synced);
        assert_eq!(made.pool_size, 3);
        // A running job is not idle.
        let busy = QueueStatus {
            running: true,
            ..QueueStatus::default()
        };
        assert!(
            !assemble(Arc::clone(&committed), &before, busy, facts())
                .unwrap()
                .idle
        );
        // From the store's rows, the block is converted to the bytes it was made of.
        let made = assemble(committed, &[], QueueStatus::default(), facts()).unwrap();
        assert_eq!(made.tip().unwrap().bytes, genesis.block.bytes);
    }

    fn driver(booted: bool, synced: bool, downloaded: u64) -> DriverStatus {
        DriverStatus {
            state: heartwood_blockchain::follower::machine::State::Idle,
            booted,
            synced,
            idle: true,
            last_downloaded: None,
            downloaded,
        }
    }

    #[test]
    fn the_first_sync_is_armed_only_after_the_boot_and_a_block_from_outside_was_applied() {
        let synced = driver(true, true, 0);
        // Before the follower exists nothing is synced.
        assert_eq!(sync_facts(None, true, true), (false, false));
        // A lone relay: synced by its tip, but no block from outside was applied (its own
        // forger's is not one, nor is a block downloaded and not yet judged).
        assert_eq!(sync_facts(Some(&synced), true, false), (true, false));
        assert_eq!(
            sync_facts(Some(&driver(true, true, 3)), true, false),
            (true, false)
        );
        // A block from outside, applied, arms it ...
        assert_eq!(sync_facts(Some(&synced), true, true), (true, true));
        // ... but not before the boot, nor when the node is not synced or its tip is old.
        assert_eq!(
            sync_facts(Some(&driver(false, true, 3)), true, true),
            (true, false)
        );
        assert_eq!(
            sync_facts(Some(&driver(true, false, 3)), true, true),
            (false, false)
        );
        assert_eq!(
            sync_facts(Some(&driver(true, true, 3)), false, true),
            (false, false)
        );
    }

    #[test]
    fn a_tip_is_current_within_three_block_times_of_the_clock() {
        let genesis = genesis(5);
        let (m, n) = (&genesis.milestones, &genesis.network);
        let epoch_ms = i64::from(n.epoch_seconds) * 1000;
        // 8-second blocks: 24 seconds.
        assert!(is_current(m, n, 1, 0, epoch_ms + 23_000));
        assert!(!is_current(m, n, 1, 0, epoch_ms + 24_000));
        assert!(is_current(m, n, 5, 80, epoch_ms + 100_000));
        assert!(!is_current(m, n, 5, 80, epoch_ms + 110_000));
        // A tip stamped after the clock (a skewed clock) is current.
        assert!(is_current(m, n, 5, 80, epoch_ms));
    }
}
