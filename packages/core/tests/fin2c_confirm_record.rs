//! `heartwood forger confirm-record` reading the chain from the lift: the confirmation takes the
//! relay's expected prevoted height from its finality view, and from the lift it refuses to read a
//! chain whose relay gives no view instead of recording a height of 0 (`docs/finality.md` section
//! 12: the recorded prevoted height is the current expected one). Before the lift the read is what
//! it was: no view reads 0.
//!
//! The relay is the lifted stand-in of the forger's tests (a real state and tally behind the
//! relay's answers; a relay that gives no view is an ordinary legal answer of a relay that does not
//! serve the route), the chain is built by the forger and the processor, and the milestones are
//! the node's own (`finality.fieldsFrom` at height 1 or not). No byte of an answer or a record is
//! altered.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../blockchain/tests/common/mod.rs"]
mod common;
#[path = "../../forger/tests/support/lifted_chain.rs"]
mod lifted_chain;

use std::sync::atomic::{AtomicUsize, Ordering};

use common::Scratch;
use heartwood_core::app::confirm_record::read_for_next_block;
use heartwood_forger::chain_read::{ASK_WITHIN, ReadError, height_ceiling, read_chain_at};
use heartwood_forger::errors::RelayError;
use heartwood_forger::restart::{self, ChainFacts};
use heartwood_forger::seams::{Deadline, ForgerEvent, ForgingTransactions, RelayLink};
use heartwood_p2p_wire::codecs::peer::StatusReply;
use heartwood_p2p_wire::internal::finality_view::FinalityView;
use heartwood_p2p_wire::internal::{CurrentRound, NetworkState};
use heartwood_primitives::Address;
use lifted_chain::{LiftedRelay, World, first_start_service, hold_all, records_in};

/// Blocks the forger forges before the confirmation is asked for: enough for the tally's expected
/// prevoted height to be above the genesis block's.
const BLOCKS: u32 = 9;

/// A chain of `BLOCKS` blocks by the validators of the network, whose forger's records are in the
/// scratch directory: the world, the directory, and the validator that produced the last block.
async fn chain(lifted: bool, name: &str) -> (World, Scratch, Address) {
    let world = World::new(lifted);
    let dir = Scratch::new(name);
    let service = first_start_service(
        &world.net,
        &world.relay,
        &world.clock,
        &dir,
        hold_all(&world.net, None),
    );
    for slot in 1..=BLOCKS {
        world
            .relay
            .set_pool(&[world.transfer(slot as usize % 3, 1_000 + u128::from(slot))]);
        world.forged(&service, slot).await;
    }
    world.accepted(BLOCKS as usize);
    let stale = {
        let latest = world.relay.latest.lock().unwrap();
        *latest.iter().min_by_key(|(_, height)| **height).unwrap().0
    };
    (world, dir, stale)
}

/// What `heartwood forger confirm-record` reads of `validator` from the relay of `world`.
async fn read(
    world: &World,
    validator: &Address,
) -> Result<heartwood_forger::chain_read::ChainRead, ReadError> {
    read_for_next_block(&*world.relay, &world.net.milestones, validator, None).await
}

/// All the files under `dir` with their bytes: what a command that writes nothing leaves alone.
fn files_under(dir: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let bytes = std::fs::read(&path).unwrap();
                found.push((path, bytes));
            }
        }
    }
    found.sort();
    found
}

/// From the lift, a relay that serves the view gives the expected prevoted height, and the
/// confirmation records exactly that height.
#[tokio::test]
async fn from_the_lift_with_a_view_the_recorded_height_is_the_expected_prevoted_height() {
    let (world, dir, validator) = chain(true, "fin2c-confirm-view").await;
    let expected = world
        .relay
        .tally
        .lock()
        .unwrap()
        .expected_max_height_prevoted();
    assert!(
        expected > 1,
        "the tally expects a height above the genesis block: {expected}"
    );
    let read = read(&world, &validator).await.expect("the chain is read");
    assert_eq!(
        read.facts,
        ChainFacts {
            own_latest: world.relay.latest.lock().unwrap()[&validator],
            tip: world.relay.tip_height(),
            expected_mhp: expected,
        }
    );
    assert!(read.facts.own_latest < read.facts.tip);
    let mut records = records_in(&world.net, &dir);
    let before = records.get(&validator).expect("a record").clone();
    assert!(
        before.max_height_prevoted < expected,
        "the record is older than the view"
    );
    let confirmed = restart::confirm_record(Some(&before), read.facts, None, None).unwrap();
    assert_eq!(confirmed.max_height_prevoted, expected);
    records.record(confirmed).expect("the record is written");
    let after = records_in(&world.net, &dir);
    assert_eq!(after.get(&validator).unwrap().max_height_prevoted, expected);
}

/// From the lift, a relay that gives no view (it does not serve the route, or its source stopped)
/// is refused and says so; the command reaches no confirmation and writes nothing.
#[tokio::test]
async fn from_the_lift_without_a_view_the_read_is_refused_and_nothing_is_written() {
    let (world, dir, validator) = chain(true, "fin2c-confirm-noview").await;
    world.relay.view.off.store(true, Ordering::SeqCst);
    let before = files_under(&dir.dir);
    assert!(!before.is_empty(), "the forger's records are on disk");
    // `run` writes only a confirmation made of the facts of a successful read.
    let outcome = read(&world, &validator).await;
    assert_eq!(outcome, Err(ReadError::NoView));
    assert!(!ReadError::NoView.is_waiting());
    assert!(
        ReadError::NoView.to_string().contains("no finality view"),
        "{}",
        ReadError::NoView
    );
    assert_eq!(files_under(&dir.dir), before);
}

/// The tip the relay states is bound by the host's own clock: the honest chain is under the bound
/// of the clock's slot, and a read under a bound below the relay's tip is refused with nothing
/// written.
#[tokio::test]
async fn a_tip_above_the_hosts_own_clock_is_refused_and_nothing_is_written() {
    let (world, dir, validator) = chain(false, "fin2c-confirm-ceiling").await;
    let tip = world.relay.tip_height();
    let now = heartwood_kernel::Clock::now_ms(&*world.clock);
    let ceiling = height_ceiling(&world.net.milestones, now, 0).expect("a chain by slot");
    assert!(tip <= ceiling, "{tip} {ceiling}");
    let before = files_under(&dir.dir);
    let hostile = read_for_next_block(
        &*world.relay,
        &world.net.milestones,
        &validator,
        Some(tip - 1),
    )
    .await;
    assert!(
        matches!(hostile, Err(ReadError::AboveClock(ref above)) if above.value == tip),
        "{hostile:?}"
    );
    assert_eq!(files_under(&dir.dir), before);
    let honest = read_for_next_block(
        &*world.relay,
        &world.net.milestones,
        &validator,
        Some(ceiling),
    )
    .await;
    assert!(honest.is_ok(), "{honest:?}");
}

/// The view source of the relay stopping between the calls of the confirmation is the same
/// refusal: the read is of the lift's rule, not of how the view is missing.
#[tokio::test]
async fn from_the_lift_a_view_that_stops_is_refused_too() {
    let (world, _dir, validator) = chain(true, "fin2c-confirm-stopped").await;
    *world.relay.view.views_left.lock().unwrap() = Some(0);
    assert_eq!(read(&world, &validator).await, Err(ReadError::NoView));
}

/// Before the lift the read is as it was: a relay that gives no view leaves the expected prevoted
/// height at 0, and one that serves the view gives the view's.
#[tokio::test]
async fn before_the_lift_the_read_is_unchanged_without_a_view_and_with_one() {
    let (world, _dir, validator) = chain(false, "fin2c-confirm-before").await;
    let tip = world.relay.tip_height();
    let own = world.relay.latest.lock().unwrap()[&validator];
    let expected = world
        .relay
        .tally
        .lock()
        .unwrap()
        .expected_max_height_prevoted();
    let with_view = read(&world, &validator).await.expect("a read");
    assert_eq!(
        with_view.facts,
        ChainFacts {
            own_latest: own,
            tip,
            expected_mhp: expected,
        }
    );
    world.relay.view.off.store(true, Ordering::SeqCst);
    let without = read(&world, &validator).await.expect("a read");
    assert_eq!(
        without.facts,
        ChainFacts {
            own_latest: own,
            tip,
            expected_mhp: 0,
        }
    );
}

/// A relay link that counts the `getCurrentRound` questions put to it and answers every call as the
/// stand-in relay does.
struct Counting<'a> {
    relay: &'a LiftedRelay,
    rounds: AtomicUsize,
}

impl RelayLink for Counting<'_> {
    async fn get_round(&self) -> Result<CurrentRound, RelayError> {
        self.rounds.fetch_add(1, Ordering::SeqCst);
        self.relay.get_round().await
    }

    async fn get_slot_number(
        &self,
        timestamp: Option<i64>,
        deadline: Deadline,
    ) -> Result<i64, RelayError> {
        self.relay.get_slot_number(timestamp, deadline).await
    }

    async fn get_network_state(
        &self,
        log: bool,
        deadline: Deadline,
    ) -> Result<NetworkState, RelayError> {
        self.relay.get_network_state(log, deadline).await
    }

    async fn get_status(&self, deadline: Deadline) -> Result<StatusReply, RelayError> {
        self.relay.get_status(deadline).await
    }

    async fn get_transactions(
        &self,
        deadline: Deadline,
    ) -> Result<Option<ForgingTransactions>, RelayError> {
        self.relay.get_transactions(deadline).await
    }

    async fn get_own_latest(
        &self,
        validator: &Address,
        deadline: Deadline,
    ) -> Result<u32, RelayError> {
        self.relay.get_own_latest(validator, deadline).await
    }

    async fn finality_view(
        &self,
        validators: &[Address],
        deadline: Deadline,
    ) -> Result<FinalityView, RelayError> {
        self.relay.finality_view(validators, deadline).await
    }

    async fn get_block(
        &self,
        height: u32,
        deadline: Deadline,
    ) -> Result<Option<Vec<u8>>, RelayError> {
        self.relay.get_block(height, deadline).await
    }

    async fn broadcast_block(&self, bytes: &[u8], deadline: Deadline) {
        self.relay.broadcast_block(bytes, deadline).await;
    }

    async fn sync_with_network(&self) -> Result<(), RelayError> {
        self.relay.sync_with_network().await
    }

    async fn emit_event(&self, event: ForgerEvent) {
        self.relay.emit_event(event).await;
    }

    fn dispose(&self) {
        self.relay.dispose();
    }
}

/// Before the lift the confirmation puts the same questions to the relay as the read it had before
/// the view existed: no question is asked first to learn the tip. From the lift the one extra
/// question is the price of deciding the lift at the next block.
#[tokio::test]
async fn the_tip_is_asked_first_only_from_the_lift() {
    for (lifted, extra) in [(false, 0), (true, 1)] {
        let (world, _dir, validator) = chain(lifted, "fin2c-confirm-asks").await;
        let plain = Counting {
            relay: &world.relay,
            rounds: AtomicUsize::new(0),
        };
        let within = |_| Deadline::after(ASK_WITHIN);
        read_chain_at(&plain, &validator, false, lifted, None, within, None)
            .await
            .expect("a read");
        let confirm = Counting {
            relay: &world.relay,
            rounds: AtomicUsize::new(0),
        };
        read_for_next_block(&confirm, &world.net.milestones, &validator, None)
            .await
            .expect("a read");
        assert_eq!(
            confirm.rounds.load(Ordering::SeqCst),
            plain.rounds.load(Ordering::SeqCst) + extra,
            "lifted: {lifted}"
        );
    }
}
