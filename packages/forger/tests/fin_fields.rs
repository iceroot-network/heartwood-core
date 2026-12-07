//! The forger on a chain whose finality fields are lifted (`finality.fieldsFrom` at height 1):
//! every header carries the previous height the validator signed, the relay view's expected
//! prevoted height and the set hash of the round's seated set and keys, and the processor takes
//! every block; without a usable view, or on a view below what the validator signed, nothing is
//! signed; a block recorded with the fields is sent again as it was; and before the lift the
//! blocks are the same whatever the view says.
//!
//! The relay is the stand-in of `support/lifted_chain.rs`, its view the finality crate's tally of
//! the stand-in's chain. Every block is built from legal inputs through the production path; the
//! views that do not suit the forger are ordinary values (no view, a view of another tip, a lower
//! expected prevoted height). No byte of a block or a view is altered.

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
#[path = "support/lifted_chain.rs"]
mod lifted_chain;

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use common::Scratch;
use heartwood_crypto::blocks::{
    BlockHeader, BlockId, BodySummary, decode_block, header_id, validator_set_hash,
};
use heartwood_finality::HeaderVotes;
use heartwood_forger::forger_service::{AttemptEnd, SignFailure};
use heartwood_forger::restart::{self, Skip};
use heartwood_forger::seams::Signed;
use heartwood_forger::signing_record_by_validator::SigningRecordByValidator;
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, AnySecretKey, Hrp, KeyId};
use lifted_chain::{
    HeldKey, LiftedRelay, ManualClock, World, chain_of, first_start_service, hold_all, records_in,
    register_validator, replace_key,
};

thread_local! {
    /// The lines this thread logs while a test holds a capture.
    static CAPTURE: std::cell::RefCell<Option<Arc<Mutex<Vec<u8>>>>> =
        const { std::cell::RefCell::new(None) };
}

/// Where the tests' subscriber writes: to the capture of the thread that logged, if it has one.
struct ToCapture;

impl std::io::Write for ToCapture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        CAPTURE.with_borrow(|capture| {
            if let Some(lines) = capture {
                lines.lock().unwrap().extend_from_slice(bytes);
            }
        });
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The log lines this thread writes from now on. The logger's line layer is the process's one
/// subscriber, installed once, and every test captures only its own thread's lines.
fn capture_lines() -> Arc<Mutex<Vec<u8>>> {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        let clock = Arc::new(heartwood_kernel::ManualClock::new(0));
        let layer = heartwood_logger::LineLayer::new(false, clock).output(
            heartwood_logger::Level::Debug,
            false,
            Box::new(ToCapture),
        );
        tracing_subscriber::registry()
            .with(layer)
            .try_init()
            .expect("the process's only subscriber");
        tracing::callsite::rebuild_interest_cache();
    });
    let lines = Arc::new(Mutex::new(Vec::new()));
    CAPTURE.set(Some(lines.clone()));
    lines
}

/// The lines of `capture` that contain `part`.
fn lines_with(capture: &Mutex<Vec<u8>>, part: &str) -> Vec<String> {
    let text = String::from_utf8(capture.lock().unwrap().clone()).expect("UTF-8 lines");
    (text.lines())
        .filter(|line| line.contains(part))
        .map(str::to_owned)
        .collect()
}

/// The set hash of the round the relay answers for `slot`: its seats with the keys it names.
fn set_hash_of(world: &World, slot: u32) -> [u8; 32] {
    let round = world.relay.round_at(slot);
    let seats: Vec<(Address, KeyId)> = (round.validators.iter())
        .map(|w| {
            (
                w.address(Hrp::Tice).expect("an address"),
                w.enacted_consensus_key_id()
                    .expect("a key id")
                    .expect("a key"),
            )
        })
        .collect();
    let chain = chain_of(&world.net);
    validator_set_hash(chain.chain_id, &chain.genesis_hash, 0, &seats)
}

/// A forger that holds every validator with its registered key, under the first-start flag.
fn forger(world: &World, name: &str) -> (heartwood_forger::ForgerService<LiftedRelay>, Scratch) {
    let dir = Scratch::new(name);
    let service = first_start_service(
        &world.net,
        &world.relay,
        &world.clock,
        &dir,
        hold_all(&world.net, None),
    );
    (service, dir)
}

/// Rounds 1 to 4 hold slots 0 to 15. Slots 3 and 9 are missed. Each block carries as `MHPF` the
/// height of its producer's previous block on the chain (0 for its first: no record and no block,
/// the first start), as `MHP` the expected prevoted height the relay's tally gave for its parent,
/// and the set hash of its round's seats and keys; the processor takes each one (rules 1 and 4),
/// the record on disk states the header's two heights, and finality moves on the chain. The block
/// of slot 13 registers a fifth validator, which no round of the test seats: from there the round
/// answer's list of every registered validator is not its list of seats, and the set hash is of
/// the seats.
#[tokio::test]
async fn from_the_lift_every_block_carries_the_previous_height_the_views_height_and_the_set_hash() {
    let world = World::new(true);
    let (service, dir) = forger(&world, "fin27-fields");
    let mut previous: BTreeMap<Address, u32> = BTreeMap::new();
    let slots: Vec<u32> = (1..16).filter(|slot| ![3, 9].contains(slot)).collect();
    for (n, slot) in slots.iter().enumerate() {
        let pool = if *slot == 13 {
            let keys = [(); 2].map(|()| AnySecretKey::MlDsa65(MlDsaSeed::generate().unwrap()));
            world.relay.with_state(|state| {
                let account = &world.net.others[2];
                register_validator(&world.net, state, account, "newcomer", (&keys[0], &keys[1]))
            })
        } else {
            world.transfer(n % 3, 1_000 + n as u128)
        };
        world.relay.set_pool(&[pool]);
        let round = world.relay.round_at(*slot);
        let registered = if *slot > 13 { 5 } else { 4 };
        assert_eq!(
            (round.validators.len(), round.all_validators.len()),
            (4, registered)
        );
        let set_hash = set_hash_of(&world, *slot);
        let height = world.forged(&service, *slot).await;
        let header = world.relay.header(height);
        let producer = Address::from_bytes(header.producer);
        assert_eq!(
            header.max_height_previously_forged,
            previous.get(&producer).copied().unwrap_or(0),
            "height {height}"
        );
        assert_eq!(
            header.max_height_prevoted,
            world.relay.expected_at.lock().unwrap()[&height],
            "height {height}"
        );
        assert_eq!(header.validator_set_hash, set_hash, "height {height}");
        assert_ne!(header.validator_set_hash, [0; 32]);
        let records = records_in(&world.net, &dir);
        let record = records.get(&producer).expect("a record");
        assert_eq!(
            (
                record.last.height,
                record.max_height_previously_forged,
                record.max_height_prevoted
            ),
            (
                height,
                header.max_height_previously_forged,
                header.max_height_prevoted
            )
        );
        previous.insert(producer, height);
    }
    world.accepted(slots.len());
    let tally = world.relay.tally.lock().unwrap();
    assert!(
        tally.finalized_height() > 1,
        "a height above the genesis block is final"
    );
    let last = world.relay.header(world.relay.tip_height());
    assert!(last.max_height_prevoted > 1, "{last:?}");
}

/// Before the lift the fields stay zero and the blocks do not depend on the view: two forgers of
/// one network, one whose relay gives a view and one whose relay gives none, forge the same slots
/// to the same headers and block ids.
#[tokio::test]
async fn before_the_lift_the_blocks_are_the_same_with_a_view_and_without_one() {
    let net = lifted_chain::net(false);
    let mut posted = Vec::new();
    for (view, name) in [(true, "fin27-before-view"), (false, "fin27-before-none")] {
        let clock = Arc::new(ManualClock::default());
        let relay = LiftedRelay::new(&net, &clock);
        relay.view.off.store(!view, Ordering::SeqCst);
        let world = World {
            net: net.clone(),
            relay,
            clock,
        };
        let (service, _dir) = forger(&world, name);
        for slot in [1, 2, 4, 5, 6, 7, 8] {
            world.forged(&service, slot).await;
        }
        world.accepted(7);
        // Each block's unsigned header and id, read as before the lift (the fields zero).
        let blocks: Vec<_> = (world.relay.posted().iter())
            .map(|bytes| {
                let block = decode_block(bytes, |_, _| true, false).expect("zero fields");
                (block.header, block.id, block.transactions.len())
            })
            .collect();
        posted.push(blocks);
    }
    // The signature is hedged, so the witness differs from one signing to the next; everything it
    // signs is the same.
    assert_eq!(posted[0], posted[1]);
    assert!(
        posted[0]
            .iter()
            .all(|(header, _, _)| header.finality_fields_are_zero())
    );
}

/// From the lift a relay that gives no view is not forged on: the attempt is refused, nothing is
/// signed or posted, and the refusal is logged once in the slot however often it is tried. With
/// the view back the slot is forged.
#[tokio::test]
async fn from_the_lift_no_view_means_no_block_and_one_line_a_slot() {
    let lines = capture_lines();
    let world = World::new(true);
    let (service, dir) = forger(&world, "fin27-no-view");
    world.relay.view.off.store(true, Ordering::SeqCst);
    for _ in 0..3 {
        assert_eq!(
            world.attempt(&service, 1).await,
            Ok(AttemptEnd::Unsigned(SignFailure::NoView))
        );
    }
    assert!(world.relay.posted().is_empty());
    assert_eq!(records_in(&world.net, &dir).validators().count(), 0);
    let refusals = lines_with(
        &lines,
        "Validator will not sign: the relay gives no finality view",
    );
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    world.relay.view.off.store(false, Ordering::SeqCst);
    assert_eq!(world.forged(&service, 1).await, 2);
    // A later slot without a view is logged again, once.
    world.relay.view.off.store(true, Ordering::SeqCst);
    for _ in 0..2 {
        assert_eq!(
            world.attempt(&service, 2).await,
            Ok(AttemptEnd::Unsigned(SignFailure::NoView))
        );
    }
    let refusals = lines_with(
        &lines,
        "Validator will not sign: the relay gives no finality view",
    );
    assert_eq!(refusals.len(), 2, "{refusals:?}");
}

/// From the lift the first start reads the chain with the view too: a relay that gives the view
/// to the slot's first question and none to the first start's read is not forged on, and no record
/// is written. With the view back the slot is forged.
#[tokio::test]
async fn from_the_lift_the_first_start_without_a_view_writes_no_record_and_signs_nothing() {
    let world = World::new(true);
    let (service, dir) = forger(&world, "fin27-first-start-no-view");
    *world.relay.view.views_left.lock().unwrap() = Some(1);
    assert_eq!(
        world.attempt(&service, 1).await,
        Ok(AttemptEnd::Unsigned(SignFailure::NoView))
    );
    assert!(world.relay.posted().is_empty());
    assert_eq!(records_in(&world.net, &dir).validators().count(), 0);
    *world.relay.view.views_left.lock().unwrap() = None;
    assert_eq!(world.forged(&service, 1).await, 2);
}

/// Each kind of refusal is logged once in a slot, also when the relay's answers change from one
/// attempt to the next (no view, a view of another tip, no view again, a view of a third tip); a
/// later slot logs its refusal again.
#[tokio::test]
async fn each_kind_of_refusal_is_logged_once_in_a_slot_however_the_answers_change() {
    let lines = capture_lines();
    let world = World::new(true);
    let (service, _dir) = forger(&world, "fin27-log-kinds");
    assert_eq!(world.forged(&service, 1).await, 2);
    let view = &world.relay.view;
    for (off, view_tip) in [
        (true, None),
        (false, Some(1)),
        (true, None),
        (false, Some(3)),
    ] {
        view.off.store(off, Ordering::SeqCst);
        *view.tip_height.lock().unwrap() = view_tip;
        let end = world.attempt(&service, 2).await;
        assert!(matches!(end, Ok(AttemptEnd::Unsigned(_))), "{end:?}");
    }
    assert_eq!(lines_with(&lines, "Validator will not sign").len(), 2);
    assert_eq!(world.relay.posted().len(), 1);
    view.off.store(true, Ordering::SeqCst);
    let end = world.attempt(&service, 3).await;
    assert_eq!(end, Ok(AttemptEnd::Unsigned(SignFailure::NoView)));
    assert_eq!(lines_with(&lines, "Validator will not sign").len(), 3);
}

/// A view of another tip than the round's is not forged on (the relay's view lags its round by a
/// block); the same view of the round's tip is.
#[tokio::test]
async fn a_view_of_another_tip_is_not_forged_on() {
    let world = World::new(true);
    let (service, _dir) = forger(&world, "fin27-view-tip");
    assert_eq!(world.forged(&service, 1).await, 2);
    *world.relay.view.tip_height.lock().unwrap() = Some(1);
    assert_eq!(
        world.attempt(&service, 2).await,
        Ok(AttemptEnd::Unsigned(SignFailure::ViewForAnotherTip {
            view_tip: 1,
            tip: 2
        }))
    );
    assert_eq!(world.relay.posted().len(), 1);
    *world.relay.view.tip_height.lock().unwrap() = None;
    assert_eq!(world.forged(&service, 2).await, 3);
}

/// A view of a sibling of the round's tip (a block at the same height on another branch of the
/// chain, forged through the production path by a second relay of the same network) is not forged
/// on: the view's tip is compared by its id as well as its height. The view of the tip is.
#[tokio::test]
async fn a_view_of_a_sibling_of_the_tip_at_the_same_height_is_not_forged_on() {
    let world = World::new(true);
    let clock = Arc::new(ManualClock::default());
    let other = World {
        net: world.net.clone(),
        relay: LiftedRelay::new(&world.net, &clock),
        clock,
    };
    let (sibling_forger, _sibling_dir) = forger(&other, "fin27-view-sibling-other");
    assert_eq!(other.forged(&sibling_forger, 2).await, 2);
    let sibling = other.relay.with_state(|state| state.tip().id);
    let (service, _dir) = forger(&world, "fin27-view-sibling");
    assert_eq!(world.forged(&service, 1).await, 2);
    assert_ne!(world.relay.with_state(|state| state.tip().id), sibling);
    *world.relay.view.tip_id.lock().unwrap() = Some(sibling);
    assert_eq!(
        world.attempt(&service, 2).await,
        Ok(AttemptEnd::Unsigned(SignFailure::ViewForAnotherTip {
            view_tip: 2,
            tip: 2
        }))
    );
    assert_eq!(world.relay.posted().len(), 1);
    *world.relay.view.tip_id.lock().unwrap() = None;
    assert_eq!(world.forged(&service, 2).await, 3);
}

/// A view whose latest block of the validator is not the one the relay's other answer names is
/// not of one chain with it: the attempt ends out of sync and nothing is signed.
#[tokio::test]
async fn a_view_whose_latest_block_of_the_validator_differs_from_the_relays_answer_is_not_used() {
    let world = World::new(true);
    let (service, dir) = forger(&world, "fin27-view-latest");
    *world.relay.view.own_latest.lock().unwrap() = Some(5);
    assert_eq!(world.attempt(&service, 1).await, Ok(AttemptEnd::OutOfSync));
    assert!(world.relay.posted().is_empty());
    assert_eq!(records_in(&world.net, &dir).validators().count(), 0);
    *world.relay.view.own_latest.lock().unwrap() = None;
    assert_eq!(world.forged(&service, 1).await, 2);
}

/// A view whose expected prevoted height is below the one the validator signed would make the
/// next header contradict the recorded one (the prevoted height going down): nothing is signed and
/// the record stays as it is. Once the view is the chain's again, the slot is forged.
#[tokio::test]
async fn a_view_below_the_prevoted_height_on_record_is_refused_before_signing() {
    let world = World::new(true);
    let (service, dir) = forger(&world, "fin27-view-low");
    // Rounds 1 and 2: every validator has signed a block, and so has a record.
    for slot in 1..8 {
        world.forged(&service, slot).await;
    }
    let producer = world.producer_of(8);
    let before = records_in(&world.net, &dir)
        .get(&producer)
        .expect("a record of round 1")
        .to_text();
    let recorded = records_in(&world.net, &dir)
        .get(&producer)
        .unwrap()
        .max_height_prevoted;
    assert!(recorded >= 1);
    *world.relay.view.expected.lock().unwrap() = Some(recorded - 1);
    assert_eq!(
        world.attempt(&service, 8).await,
        Ok(AttemptEnd::Unsigned(SignFailure::Skipped(
            Skip::PrevotedDecreased {
                view: recorded - 1,
                recorded
            }
        )))
    );
    assert_eq!(world.relay.posted().len(), 7);
    assert_eq!(
        records_in(&world.net, &dir)
            .get(&producer)
            .unwrap()
            .to_text(),
        before
    );
    *world.relay.view.expected.lock().unwrap() = None;
    let height = world.forged(&service, 8).await;
    assert!(world.relay.header(height).max_height_prevoted >= recorded);
}

/// A block recorded with the fields (signed through the production path, the relay keeping it
/// without taking it) is read back and sent again as it was in the slot's later attempts, and the
/// processor takes it when the relay does.
#[tokio::test]
async fn a_block_recorded_with_the_fields_is_sent_again_as_it_was() {
    let world = World::new(true);
    let (service, _dir) = forger(&world, "fin27-resent");
    world.relay.leave_posted.store(true, Ordering::SeqCst);
    let Ok(AttemptEnd::Forged { id, height }) = world.attempt(&service, 1).await else {
        panic!("the slot is forged");
    };
    let first = world.relay.posted()[0].clone();
    let header = decode_block(&first, |_, _| true, true).unwrap().header;
    assert!(!header.finality_fields_are_zero());
    assert_eq!(header.max_height_prevoted, 1);
    assert_eq!(
        world.attempt(&service, 1).await,
        Ok(AttemptEnd::Resent { id, height })
    );
    world.relay.leave_posted.store(false, Ordering::SeqCst);
    assert_eq!(
        world.attempt(&service, 1).await,
        Ok(AttemptEnd::Resent { id, height })
    );
    let posted = world.relay.posted();
    assert_eq!(posted.len(), 3);
    assert!(posted.iter().all(|bytes| *bytes == first));
    world.accepted(1);
    assert_eq!(world.relay.tip_height(), height);
}

/// The validator scheduled first in round 2 (slot 4) replaces its consensus key in the block of
/// slot 1; the replacement is enacted by the start of round 2. The blocks of round 1 carry the set
/// hash with the registered key and the opener of round 2 (and every later block) the one with the
/// replacement, which the processor checks against the round start's keys.
#[tokio::test]
async fn the_opener_of_a_round_carries_the_set_hash_with_the_key_its_round_start_enacts() {
    let world = World::new(true);
    let opener = world.relay.round_at(4).validators[0]
        .address(Hrp::Tice)
        .expect("an address");
    let target = world.index_of(&opener);
    let replacement = Arc::new(HeldKey {
        secret: AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed")),
    });
    let dir = Scratch::new("fin27-opener");
    let service = first_start_service(
        &world.net,
        &world.relay,
        &world.clock,
        &dir,
        hold_all(&world.net, Some((target, &replacement, 2))),
    );
    let update = world
        .relay
        .with_state(|state| replace_key(&world.net, state, target, &replacement.secret));
    world.relay.set_pool(&[update]);
    let round_1 = set_hash_of(&world, 1);
    assert_eq!(world.forged(&service, 1).await, 2);
    world.relay.set_pool(&[]);
    assert_eq!(world.forged(&service, 2).await, 3);
    assert_eq!(world.forged(&service, 3).await, 4);
    let round_2 = set_hash_of(&world, 4);
    assert_ne!(round_1, round_2, "the round start enacts the replacement");
    assert_eq!(world.forged(&service, 4).await, 5);
    assert_eq!(world.forged(&service, 5).await, 6);
    world.accepted(5);
    for height in 2..=4 {
        assert_eq!(world.relay.header(height).validator_set_hash, round_1);
    }
    for height in 5..=6 {
        assert_eq!(world.relay.header(height).validator_set_hash, round_2);
    }
    assert_eq!(world.relay.producer(5), opener);
}

/// What the fields add to the step between the block's assembly and its signature, measured on a
/// debug build: the set hash of 53 seats, the block id of a header with the fields and the check
/// before signing. The release measure of the whole sign-and-record step is the bench's
/// (`benches/sign_and_record.rs`, 50 ms at the 99th percentile); this states that the added
/// work is far inside it.
#[test]
fn the_steps_the_fields_add_before_signing_take_far_less_than_the_budget() {
    let seats: Vec<(Address, KeyId)> = (0..53_u8)
        .map(|i| (Address::from_bytes([i; 32]), KeyId([i ^ 0x5a; 32])))
        .collect();
    let record = SigningRecordByValidator {
        chain_id: common::CHAIN_ID,
        genesis_hash: [1; 32],
        validator: Address::from_bytes([2; 32]),
        key_id: KeyId([3; 32]),
        last: Signed {
            height: 100,
            slot: 120,
            id: BlockId::from_bytes([4; 32]),
            bytes: vec![5],
        },
        max_height_previously_forged: 90,
        max_height_prevoted: 60,
        confirmed_at: None,
    };
    let mut header = BlockHeader::genesis(
        [0; 32],
        &BodySummary {
            count: 0,
            payload_length: 0,
            payload_root: [0; 32],
            witness_root: [0; 32],
        },
    );
    let rounds = 1_000_u32;
    let start = Instant::now();
    for i in 0..rounds {
        let hash = validator_set_hash(common::CHAIN_ID, &[1; 32], 0, &seats);
        header.height = 101 + i;
        header.max_height_previously_forged = 100 + i;
        header.max_height_prevoted = 60;
        header.validator_set_hash = hash;
        let id = header_id(&header).expect("an id");
        let candidate = HeaderVotes {
            height: header.height,
            producer: record.validator,
            max_height_previously_forged: header.max_height_previously_forged,
            max_height_prevoted: header.max_height_prevoted,
            block_id: id,
        };
        assert_eq!(restart::would_contradict(Some(&record), &candidate), None);
    }
    let each = start.elapsed() / rounds;
    eprintln!("the steps the fields add: {each:?} for each block (debug build)");
    assert!(each < Duration::from_millis(5), "{each:?}");
}
