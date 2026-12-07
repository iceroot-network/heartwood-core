//! The idle follower's upkeep of the peers: the seeds again every [`Timing::reseed`] while the
//! node holds fewer peers than its minimum, and a discovery every [`Timing::rediscover`].
//!
//! It runs as a task of its own while the follower is idle, so a refresh that waits never holds
//! the idle loop: accepting a seed that is down waits for its verification, and a new session to
//! an address waits out the connector's reconnect pause (ten seconds), and a block committed in
//! the meantime is announced at once all the same. The refreshes keep their order and their
//! periods: one at a time, each tick after the one before (a tick missed while a refresh runs
//! comes when it ends). When the follower leaves the idle state the task takes no new tick; a
//! refresh in flight is never cut short (a re-seed forgets each seed before it accepts it again),
//! it ends in the background.
//!
//! A re-seed leaves the peer table empty from the first seed it forgets until the last one is
//! accepted again, so it holds the [`PeerGate`] for each refresh, and the polls of the idle loop
//! (the blocks, the peers' transactions) hold it for the tick that reads the peers: a poll never
//! reads the table while a re-seed holds it open. The announcement of a committed block does not
//! take the gate.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, Notify, OwnedMutexGuard};
use tokio::time::{Instant, Interval, MissedTickBehavior, interval_at};

use super::{Network, Refresh, Timing};

/// The exclusion between the re-seed of the upkeep and the polls that read the peers: one holder
/// at a time, in the order they ask.
#[derive(Clone, Default)]
pub(super) struct PeerGate(Arc<Mutex<()>>);

impl PeerGate {
    /// Wait for the gate; it is held until the guard is dropped.
    pub(super) async fn hold(&self) -> OwnedMutexGuard<()> {
        Arc::clone(&self.0).lock_owned().await
    }
}

/// The upkeep task of one idle period; dropping it ends the task after the refresh in flight.
pub(super) struct Upkeep {
    stop: Arc<(AtomicBool, Notify)>,
}

/// A ticker whose first tick is one `period` from now and that delays the next tick after one it
/// missed.
pub(super) fn ticker(period: Duration) -> Interval {
    let now = Instant::now();
    let mut every = interval_at(now.checked_add(period).unwrap_or(now), period);
    every.set_missed_tick_behavior(MissedTickBehavior::Delay);
    every
}

impl Upkeep {
    /// Start the upkeep of `network` with the periods of `timing`; its re-seeds hold `gate`.
    pub(super) fn start<N: Network>(network: Arc<N>, timing: Timing, gate: PeerGate) -> Upkeep {
        let stop = Arc::new((AtomicBool::new(false), Notify::new()));
        let stopping = Arc::clone(&stop);
        tokio::spawn(async move {
            let (mut reseed, mut discover) = (ticker(timing.reseed), ticker(timing.rediscover));
            loop {
                let what = tokio::select! {
                    () = stopping.1.notified() => return,
                    _ = reseed.tick() => Refresh::Reseed,
                    _ = discover.tick() => Refresh::Discover,
                };
                if stopping.0.load(Ordering::Acquire) {
                    return;
                }
                if what == Refresh::Discover {
                    network.refresh(what).await;
                } else if !network.has_minimum_peers() {
                    // The table is empty for the length of the re-seed: no poll reads it then.
                    let held = tokio::select! {
                        () = stopping.1.notified() => return,
                        held = gate.hold() => held,
                    };
                    if stopping.0.load(Ordering::Acquire) {
                        return;
                    }
                    // The peers may have come while the gate was held by a poll.
                    if !network.has_minimum_peers() {
                        network.refresh(what).await;
                    }
                    drop(held);
                }
            }
        });
        Upkeep { stop }
    }
}

impl Drop for Upkeep {
    fn drop(&mut self) {
        self.stop.0.store(true, Ordering::Release);
        self.stop.1.notify_one();
    }
}

#[cfg(test)]
mod tests;
