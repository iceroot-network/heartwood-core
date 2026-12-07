use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

use super::*;
use crate::follower::{BootError, PeerBlock, Request};
use heartwood_database::StoredBlock;

/// A network whose refreshes take `hold` each and are counted.
#[derive(Default)]
struct Counted {
    hold: Duration,
    enough: AtomicBool,
    started: Mutex<Vec<Refresh>>,
    ended: AtomicUsize,
    running: AtomicUsize,
    most_at_once: AtomicUsize,
}

impl Network for Counted {
    async fn boot(&self) -> Result<(), BootError> {
        Ok(())
    }

    async fn refresh(&self, what: Refresh) {
        self.started.lock().unwrap().push(what);
        let now = self
            .running
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        self.most_at_once.fetch_max(now, Ordering::SeqCst);
        tokio::time::sleep(self.hold).await;
        self.running.fetch_sub(1, Ordering::SeqCst);
        self.ended.fetch_add(1, Ordering::SeqCst);
    }

    async fn download(&self, _from: u32, _request: Request) -> Vec<PeerBlock> {
        Vec::new()
    }

    fn network_height(&self) -> u32 {
        0
    }

    fn has_minimum_peers(&self) -> bool {
        self.enough.load(Ordering::SeqCst)
    }

    async fn broadcast(&self, _block: Arc<StoredBlock>) {}

    fn synced(&self) {}
}

fn timing(reseed_ms: u64, rediscover_ms: u64) -> Timing {
    Timing {
        reseed: Duration::from_millis(reseed_ms),
        rediscover: Duration::from_millis(rediscover_ms),
        ..Timing::NODE
    }
}

fn started(network: &Counted, what: Refresh) -> usize {
    let started = network.started.lock().unwrap();
    started.iter().filter(|seen| **seen == what).count()
}

/// Wait up to ten seconds for `done`.
async fn until(what: &str, done: impl Fn() -> bool) {
    let limit = Instant::now().checked_add(Duration::from_secs(10)).unwrap();
    while !done() {
        assert!(Instant::now() < limit, "waited ten seconds for {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn a_refresh_that_waits_runs_beside_the_caller_one_at_a_time() {
    let network = Arc::new(Counted {
        hold: Duration::from_millis(300),
        ..Counted::default()
    });
    let begun = Instant::now();
    let upkeep = Upkeep::start(
        Arc::clone(&network),
        timing(20, 3_600_000),
        PeerGate::default(),
    );
    // The caller is not held: it goes on while the first re-seed waits.
    assert!(begun.elapsed() < Duration::from_millis(20));
    until("the first re-seed", || {
        started(&network, Refresh::Reseed) == 1
    })
    .await;
    assert_eq!(network.ended.load(Ordering::SeqCst), 0, "it waits");
    // A re-seed every 20 ms that takes 300 ms: one at a time, the next tick when one ends.
    until("three re-seeds", || started(&network, Refresh::Reseed) >= 3).await;
    drop(upkeep);
    assert!(network.ended.load(Ordering::SeqCst) >= 2);
    assert_eq!(
        network.most_at_once.load(Ordering::SeqCst),
        1,
        "one at a time"
    );
}

#[tokio::test]
async fn the_seeds_are_asked_again_only_below_the_minimum_and_the_discovery_runs_on_its_period() {
    let network = Arc::new(Counted::default());
    network.enough.store(true, Ordering::SeqCst);
    let upkeep = Upkeep::start(Arc::clone(&network), timing(10, 50), PeerGate::default());
    until("three discoveries", || {
        started(&network, Refresh::Discover) >= 3
    })
    .await;
    assert_eq!(
        started(&network, Refresh::Reseed),
        0,
        "enough peers: no re-seed"
    );
    network.enough.store(false, Ordering::SeqCst);
    until("re-seeds below the minimum", || {
        started(&network, Refresh::Reseed) >= 3
    })
    .await;
    drop(upkeep);
}

#[tokio::test]
async fn the_end_of_the_idle_state_takes_no_new_tick_and_lets_the_refresh_in_flight_end() {
    let network = Arc::new(Counted {
        hold: Duration::from_millis(500),
        ..Counted::default()
    });
    let upkeep = Upkeep::start(
        Arc::clone(&network),
        timing(10, 3_600_000),
        PeerGate::default(),
    );
    until("a re-seed in flight", || {
        started(&network, Refresh::Reseed) == 1
    })
    .await;
    drop(upkeep);
    until("the re-seed to end", || {
        network.ended.load(Ordering::SeqCst) == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        started(&network, Refresh::Reseed),
        1,
        "no tick came after it"
    );

    // Dropped while waiting for a tick: nothing more starts.
    let quiet = Arc::new(Counted::default());
    drop(Upkeep::start(
        Arc::clone(&quiet),
        timing(10, 10),
        PeerGate::default(),
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(quiet.started.lock().unwrap().is_empty());
}
