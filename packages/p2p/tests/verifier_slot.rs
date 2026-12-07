//! The peer verifier on a chain whose rounds are counted by slot (five seats, a block in every
//! slot from slot 1, so the block at height `h` is in slot `h` and round `1 + h / 5`). A fork
//! segment is judged in the round of its first block: the round of the common block against this
//! node's keys, or, when that block opens a later round, against the seated list and keys the node
//! gives for that round on the state after the common block.
//! Every signature is a real signature; nothing here alters a signature.

#![cfg(all(feature = "node", feature = "difftest"))]

mod chain_support;

use std::sync::Arc;
use std::time::Duration;

use chain_support::*;
use heartwood_crypto::Milestones;
use heartwood_kernel::ManualClock;
use heartwood_p2p::conflict::ConflictSanctions;
use heartwood_p2p::errors::VerificationStopped;
use heartwood_p2p::seams::{Deadline, StateCheck};
use heartwood_p2p::verifier::{Outcome, PeerVerifier, ROUND_ASKS_KEPT, Refusal};
use heartwood_p2p::view::RoundAfterError;
use heartwood_primitives::mldsa;
use serde_json::json;

fn by_slot() -> Milestones {
    let (_, network) = devnet();
    let file = json!({"milestones": [{
        "height": 1, "activeValidators": SEATS, "blockTime": 8,
        "p2p.minimumVersions": [">=4.3.0"], "finality.roundsBySlot": true,
    }]});
    Milestones::load(&file.to_string(), network.hrp).unwrap()
}

fn verifier(node: TestChain) -> PeerVerifier {
    verifier_of(Arc::new(node.with_milestones(by_slot())))
}

fn verifier_of(node: Arc<TestChain>) -> PeerVerifier {
    verifier_on(node, Arc::new(ManualClock::new(1_800_000_000_000)))
}

fn verifier_on(node: Arc<TestChain>, clock: Arc<ManualClock>) -> PeerVerifier {
    PeerVerifier::new(node.clone(), node, clock)
}

async fn verify(
    verifier: &PeerVerifier,
    served: &ServedPeer,
    peer: &heartwood_p2p::peer::SharedPeer,
    theirs: &[Arc<heartwood_p2p::chain::ChainBlock>],
) -> Outcome {
    let claimed = state_of(theirs.last().unwrap());
    verifier
        .verify(
            served,
            peer,
            &claimed,
            Deadline::after(Duration::from_secs(5)),
        )
        .await
}

fn start() {
    mldsa::selftest::run().expect("the start-up self-test passes");
}

#[tokio::test]
async fn a_fork_inside_the_round_of_the_common_block_is_judged_to_the_end_of_that_round() {
    start();
    // Round 2 is slots 5 to 9. The peer shares heights 1 to 5 and goes its own way.
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours)));
    match verify(&verifier, &served, &peer, &theirs).await {
        Outcome::Verified(v) => assert_eq!(
            (v.my_height, v.their_height, v.highest_common_height),
            (9, 12, 5)
        ),
        other => panic!("expected a verified peer, got {other:?}"),
    }
    assert!(peer.snapshot().violations.is_empty());
    // The reply starts at the common block and holds the blocks of the segment (at most eight).
    assert_eq!(served.fetched(), vec![(4, 8)]);
}

#[tokio::test]
async fn a_witness_by_another_seated_validators_key_in_that_round_is_refused_and_scored() {
    start();
    let ours = chain(9, 0);
    // Height 7 is in slot 7, validator 2's; validator 3, who is seated, signs it.
    let theirs = fork(&ours, 5, 10, 3, |height| {
        (height == 7).then_some(seed(3, 0))
    });
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours)));
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Refused(Refusal::Segment)
    );
    assert_eq!(peer.snapshot().violations.len(), 1);
}

/// The blocks of `ours` up to `up_to`, then a fork to `tip` whose block at height `h` is in slot
/// `h + gap` (the slots between stayed empty), made by the validator `producer` names for that
/// slot with the seed it returns.
fn fork_over_gap(
    ours: &[Arc<heartwood_p2p::chain::ChainBlock>],
    (up_to, tip, gap): (u32, u32, u32),
    producer: impl Fn(u32) -> (u8, [u8; 32]),
) -> Vec<Arc<heartwood_p2p::chain::ChainBlock>> {
    let mut blocks = ours[..usize::try_from(up_to).unwrap()].to_vec();
    while u32::try_from(blocks.len()).unwrap() < tip {
        let height = u32::try_from(blocks.len()).unwrap() + 1;
        let (validator, signer) = producer(height + gap);
        let previous = *blocks.last().unwrap().id.as_bytes();
        blocks.push(Arc::new(signed_block(
            &identity(),
            height,
            previous,
            validator,
            signer,
            gap * 8,
        )));
    }
    blocks
}

/// Round 2 of the tests that follow seats validator 5 in place of validator 0: slots 5 to 9 belong
/// to validators 5, 1, 2, 3, 4.
const ROUND_2: [u8; 5] = [5, 1, 2, 3, 4];

/// The producer of `slot` in round 2, with its own key.
fn in_round_2(slot: u32) -> (u8, [u8; 32]) {
    let validator = ROUND_2[usize::try_from(slot % SEATS).unwrap()];
    (validator, seed(validator, 0))
}

#[tokio::test]
async fn a_fork_whose_first_block_opens_a_later_round_is_judged_with_that_rounds_seated_list() {
    start();
    // The common block is height 3 (slot 3, round 1). Slot 4 stays empty, and the first fork block
    // (height 4) is in slot 5, the first slot of round 2, whose seated list the node gives for the
    // state after height 3: validator 5 holds the first seat, validator 0 holds none. The node's
    // own chain went on to height 9 in rounds 1 and 2.
    let ours = chain(9, 0);
    let theirs = fork_over_gap(&ours, (3, 8, 1), in_round_2);
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let node = Arc::new(
        TestChain::new(ours.clone())
            .with_milestones(by_slot())
            .with_round_after(&ROUND_2),
    );
    let (peer, verifier) = (peer(), verifier_of(node.clone()));
    match verify(&verifier, &served, &peer, &theirs).await {
        Outcome::Verified(v) => assert_eq!(
            (v.my_height, v.their_height, v.highest_common_height),
            (9, 8, 3)
        ),
        other => panic!("expected a verified peer, got {other:?}"),
    }
    assert!(peer.snapshot().violations.is_empty());
    // The node was asked once, for round 2 after its own block at height 3.
    assert_eq!(node.asked(), vec![(3, ours[2].id, 2)]);
    // The reply starts at the common block and holds the five blocks of the fork.
    assert_eq!(served.fetched(), vec![(2, 6)]);
}

#[tokio::test]
async fn a_first_block_by_a_validator_the_later_round_does_not_seat_is_refused_and_scored() {
    start();
    // Validator 0 is seated in round 1 (the common block's round) and holds a valid key, but the
    // state after height 3 seats validator 5 in the first slot of round 2: the block of slot 5 is
    // validator 0's own, signed with its own key, and is the wrong producer for the round it opens.
    let ours = chain(9, 0);
    let theirs = fork_over_gap(&ours, (3, 8, 1), |slot| {
        if slot == 5 {
            (0, seed(0, 0))
        } else {
            in_round_2(slot)
        }
    });
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let node = Arc::new(
        TestChain::new(ours)
            .with_milestones(by_slot())
            .with_round_after(&ROUND_2),
    );
    let (peer, verifier) = (peer(), verifier_of(node.clone()));
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Refused(Refusal::Segment)
    );
    assert_eq!(peer.snapshot().violations.len(), 1);
    assert_eq!(node.asked().len(), 1);
}

#[tokio::test]
async fn a_first_block_signed_by_another_seated_validators_key_is_refused_and_scored() {
    start();
    // The seat of slot 5 is validator 5's; validator 1, who is seated in round 2, signs the block.
    let ours = chain(9, 0);
    let theirs = fork_over_gap(&ours, (3, 8, 1), |slot| {
        let (validator, signer) = in_round_2(slot);
        (validator, if slot == 5 { seed(1, 0) } else { signer })
    });
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (
        peer(),
        verifier(TestChain::new(ours).with_round_after(&ROUND_2)),
    );
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Refused(Refusal::Segment)
    );
    assert_eq!(peer.snapshot().violations.len(), 1);
}

#[tokio::test]
async fn a_later_block_of_the_opened_round_is_judged_with_the_same_list() {
    start();
    // The first block is right; the block of slot 7 is by validator 3, who holds slot 8 of round 2.
    let ours = chain(9, 0);
    let theirs = fork_over_gap(&ours, (3, 8, 1), |slot| {
        if slot == 7 {
            (3, seed(3, 0))
        } else {
            in_round_2(slot)
        }
    });
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (
        peer(),
        verifier(TestChain::new(ours).with_round_after(&ROUND_2)),
    );
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Refused(Refusal::Segment)
    );
    assert_eq!(peer.snapshot().violations.len(), 1);
}

#[tokio::test]
async fn blocks_past_the_end_of_the_opened_round_are_left_to_the_processor() {
    start();
    // Round 2 is slots 5 to 9; the block of height 9 is in slot 10, a round whose seated list
    // depends on blocks the fork has not shown yet, and is by a validator round 2 does not seat.
    let ours = chain(9, 0);
    let theirs = fork_over_gap(&ours, (3, 9, 1), |slot| {
        if slot > 9 {
            (0, seed(0, 0))
        } else {
            in_round_2(slot)
        }
    });
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (
        peer(),
        verifier(TestChain::new(ours).with_round_after(&ROUND_2)),
    );
    match verify(&verifier, &served, &peer, &theirs).await {
        Outcome::Verified(v) => assert_eq!(v.highest_common_height, 3),
        other => panic!("expected a verified peer, got {other:?}"),
    }
    assert!(peer.snapshot().violations.is_empty());
}

#[tokio::test]
async fn a_round_no_block_opened_in_between_is_asked_for_by_its_own_number() {
    start();
    // The first fork block is in slot 12, the third slot of round 3: rounds 2 stayed empty.
    let ours = chain(9, 0);
    let theirs = fork_over_gap(&ours, (3, 6, 8), |slot| {
        let validator = [5, 1, 2, 3, 4][usize::try_from(slot % SEATS).unwrap()];
        (validator, seed(validator, 0))
    });
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let node = Arc::new(
        TestChain::new(ours.clone())
            .with_milestones(by_slot())
            .with_round_after(&ROUND_2),
    );
    let (peer, verifier) = (peer(), verifier_of(node.clone()));
    match verify(&verifier, &served, &peer, &theirs).await {
        Outcome::Verified(v) => assert_eq!(v.highest_common_height, 3),
        other => panic!("expected a verified peer, got {other:?}"),
    }
    assert_eq!(node.asked(), vec![(3, ours[2].id, 3)]);
}

#[tokio::test]
async fn a_peer_that_is_ahead_with_a_block_in_a_later_round_is_judged_the_same_way() {
    start();
    // The node's tip is height 4 (slot 4); the peer has the same blocks and two more, the first in
    // slot 6 (round 2), by validator 0, whom the state after height 4 does not seat there.
    let ours = chain(4, 0);
    let theirs = fork_over_gap(&ours, (4, 6, 1), |slot| {
        if slot == 6 {
            (0, seed(0, 0))
        } else {
            in_round_2(slot)
        }
    });
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let node = Arc::new(
        TestChain::new(ours.clone())
            .with_milestones(by_slot())
            .with_round_after(&ROUND_2),
    );
    let (peer, verifier) = (peer(), verifier_of(node.clone()));
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Refused(Refusal::Segment)
    );
    assert_eq!(node.asked(), vec![(4, ours[3].id, 2)]);
}

#[tokio::test]
async fn a_first_block_in_a_slot_that_has_not_started_asks_the_node_for_nothing() {
    start();
    // Height 4 is in a slot far past the clock: no evidence yet, no violation, and no copy of the
    // node's state is asked for.
    let ours = chain(9, 0);
    let theirs = fork(&ours, 3, 6, 4_000_000_000 - 4 * 8, |_| None);
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let node = Arc::new(
        TestChain::new(ours)
            .with_milestones(by_slot())
            .with_round_after(&ROUND_2),
    );
    let (peer, verifier) = (peer(), verifier_of(node.clone()));
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Refused(Refusal::NotYet)
    );
    assert!(peer.snapshot().violations.is_empty());
    assert!(node.asked().is_empty());
}

#[tokio::test]
async fn a_node_that_cannot_answer_now_leaves_the_verification_for_later_and_the_peer_unscored() {
    start();
    let ours = chain(9, 0);
    let theirs = fork_over_gap(&ours, (3, 8, 1), in_round_2);
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (
        peer(),
        verifier(TestChain::new(ours).without_round_after(RoundAfterError::Later)),
    );
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Stopped(VerificationStopped::Later)
    );
    assert!(peer.snapshot().violations.is_empty());
}

#[tokio::test]
async fn a_node_that_cannot_work_the_round_out_stops_the_verification_with_the_peer_unscored() {
    start();
    let ours = chain(9, 0);
    let theirs = fork_over_gap(&ours, (3, 8, 1), in_round_2);
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (
        peer(),
        verifier(TestChain::new(ours).without_round_after(RoundAfterError::Failed)),
    );
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Stopped(VerificationStopped::Lookup)
    );
    assert!(peer.snapshot().violations.is_empty());
}

/// A node whose finalized height lies above the common block answers the question as a conflict
/// with local finality, with no copy: the peer's chain is refused as such, and nothing is recorded
/// against the peer here (the sanction is the peer side's).
#[tokio::test]
async fn a_fork_below_the_finalized_height_is_refused_as_a_conflict_and_the_peer_unscored() {
    start();
    let ours = chain(9, 0);
    let theirs = fork_over_gap(&ours, (3, 8, 1), in_round_2);
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (
        peer(),
        verifier(TestChain::new(ours).without_round_after(RoundAfterError::ConflictsWithFinality)),
    );
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Refused(Refusal::ConflictsWithFinality)
    );
    assert!(peer.snapshot().violations.is_empty());
}

/// The sanctions of a node whose finality conflicts are held by address (no verified keys), with
/// a period of ten minutes.
fn sanctions(clock: Arc<ManualClock>) -> Arc<ConflictSanctions> {
    Arc::new(ConflictSanctions::new(Duration::from_secs(600), clock))
}

/// The state check of `claimed` by `verifier`: whether the chain verified, or why it stopped.
async fn checked(
    verifier: &PeerVerifier,
    served: &ServedPeer,
    peer: &heartwood_p2p::peer::SharedPeer,
    theirs: &[Arc<heartwood_p2p::chain::ChainBlock>],
) -> Result<bool, VerificationStopped> {
    let claimed = state_of(theirs.last().unwrap());
    let deadline = Deadline::after(Duration::from_secs(5));
    let checked = verifier.check_state(served, peer, &claimed, deadline).await;
    checked.map(|verification| verification.is_some())
}

/// A peer whose chain conflicts with local finality, found when the node will not judge its
/// fork's round for that reason, does not verify and is not left for a later round: the state
/// check hands it to the sanction, so the cleanse forgets it, and nothing is recorded against it.
#[tokio::test]
async fn a_peer_whose_chain_conflicts_with_local_finality_is_handed_to_the_sanction_and_not_kept() {
    start();
    let ours = chain(9, 0);
    let theirs = fork_over_gap(&ours, (3, 8, 1), in_round_2);
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let clock = Arc::new(ManualClock::new(1_800_000_000_000));
    let conflicts = sanctions(clock.clone());
    let node = TestChain::new(ours).without_round_after(RoundAfterError::ConflictsWithFinality);
    let verifier = verifier_on(Arc::new(node.with_milestones(by_slot())), clock)
        .with_conflicts(Arc::clone(&conflicts));
    let peer = peer();
    assert!(conflicts.takes_from(peer.ip()));
    assert_eq!(checked(&verifier, &served, &peer, &theirs).await, Ok(false));
    assert!(!conflicts.takes_from(peer.ip()));
    assert!(peer.snapshot().violations.is_empty());
}

/// A chain whose highest common block lies below the finalized height holds another block at a
/// height at or below it: refused as a conflict before any segment fetch, with no violation.
#[tokio::test]
async fn a_chain_whose_highest_common_block_lies_below_the_finalized_height_is_refused_as_a_conflict_without_a_segment_fetch()
 {
    start();
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    for finalized in [6, 9] {
        let served = ServedPeer::new(theirs.clone(), Behaviour::default());
        let node = TestChain::new(ours.clone()).with_finalized(finalized);
        let (peer, verifier) = (peer(), verifier(node));
        assert_eq!(
            verify(&verifier, &served, &peer, &theirs).await,
            Outcome::Refused(Refusal::ConflictsWithFinality),
            "{finalized}"
        );
        assert!(served.fetched().is_empty(), "{finalized}");
        assert!(peer.snapshot().violations.is_empty());
    }
}

/// A fork above the finalized height (the common block is the finalized one or above it) is
/// verified as before: a peer serving a valid competing branch there is not penalized.
#[tokio::test]
async fn a_fork_above_the_finalized_height_is_verified_as_before() {
    start();
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    for finalized in [1, 5] {
        let served = ServedPeer::new(theirs.clone(), Behaviour::default());
        let clock = Arc::new(ManualClock::new(1_800_000_000_000));
        let conflicts = sanctions(clock.clone());
        let node = TestChain::new(ours.clone()).with_finalized(finalized);
        let verifier = verifier_on(Arc::new(node.with_milestones(by_slot())), clock)
            .with_conflicts(Arc::clone(&conflicts));
        let peer = peer();
        assert_eq!(checked(&verifier, &served, &peer, &theirs).await, Ok(true));
        assert!(conflicts.takes_from(peer.ip()), "{finalized}");
        assert!(peer.snapshot().violations.is_empty());
        assert_eq!(served.fetched(), vec![(4, 8)]);
    }
}

/// The verifier's own finding of a conflict starts the sanction and records no violation.
#[tokio::test]
async fn a_conflict_found_by_the_verifier_starts_the_sanction_and_records_no_violation() {
    start();
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let clock = Arc::new(ManualClock::new(1_800_000_000_000));
    let conflicts = sanctions(clock.clone());
    let node = TestChain::new(ours).with_finalized(7);
    let verifier = verifier_on(Arc::new(node.with_milestones(by_slot())), clock.clone())
        .with_conflicts(Arc::clone(&conflicts));
    let peer = peer();
    assert_eq!(checked(&verifier, &served, &peer, &theirs).await, Ok(false));
    assert!(!conflicts.takes_from(peer.ip()));
    assert!(served.fetched().is_empty());
    assert!(peer.snapshot().violations.is_empty());
    // The sanction ends: the node takes from the peer again, and nothing was recorded.
    clock.advance(60_000 + 600_000);
    assert!(conflicts.takes_from(peer.ip()));
    assert!(peer.snapshot().violations.is_empty());
}

#[tokio::test]
async fn a_fork_below_what_the_undo_records_reach_is_left_to_the_processor() {
    start();
    // The node could not take this fork back, so it cannot judge its first block either; the
    // processor refuses to take the fork back when it is offered.
    let ours = chain(9, 0);
    let theirs = fork_over_gap(&ours, (3, 8, 1), |slot| {
        if slot == 5 {
            (0, seed(0, 0))
        } else {
            in_round_2(slot)
        }
    });
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (
        peer(),
        verifier(TestChain::new(ours).without_round_after(RoundAfterError::Beyond)),
    );
    match verify(&verifier, &served, &peer, &theirs).await {
        Outcome::Verified(v) => assert_eq!(v.highest_common_height, 3),
        other => panic!("expected a verified peer, got {other:?}"),
    }
    assert!(peer.snapshot().violations.is_empty());
}

#[tokio::test]
async fn the_keys_the_round_start_enacts_are_the_keys_the_first_block_is_judged_with() {
    start();
    // Validator 1's update is enacted at the start of round 2: the node's own tip state still
    // holds its first key, and the state after height 3 gives the second. The block of slot 6
    // is signed with the second key.
    let ours = chain(9, 0);
    let theirs = fork_over_gap(&ours, (3, 8, 1), |slot| {
        let (validator, signer) = in_round_2(slot);
        (validator, if slot == 6 { seed(1, 1) } else { signer })
    });
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (
        peer(),
        verifier(
            TestChain::new(ours)
                .with_round_after(&ROUND_2)
                .rotating(1, 1),
        ),
    );
    match verify(&verifier, &served, &peer, &theirs).await {
        Outcome::Verified(v) => assert_eq!(v.highest_common_height, 3),
        other => panic!("expected a verified peer, got {other:?}"),
    }
    assert!(peer.snapshot().violations.is_empty());
}

#[tokio::test]
async fn a_key_the_round_start_replaced_is_a_valid_key_that_is_not_in_force() {
    start();
    // The same round, with the block of slot 6 signed by validator 1's first key, which the node's
    // own state still holds and the state after height 3 has replaced.
    let ours = chain(9, 0);
    let theirs = fork_over_gap(&ours, (3, 8, 1), in_round_2);
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (
        peer(),
        verifier(
            TestChain::new(ours)
                .with_round_after(&ROUND_2)
                .rotating(1, 1),
        ),
    );
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Refused(Refusal::Segment)
    );
    assert_eq!(peer.snapshot().violations.len(), 1);
}

#[tokio::test]
async fn a_subnet_asks_one_new_question_at_a_time_and_the_same_one_again() {
    start();
    let ours = chain(9, 0);
    let node = Arc::new(
        TestChain::new(ours.clone())
            .with_milestones(by_slot())
            .with_round_after(&ROUND_2),
    );
    let clock = Arc::new(ManualClock::new(1_800_000_000_000));
    let verifier = verifier_on(node.clone(), clock.clone());
    // Forks from heights 3 and 4 open round 2 on different common blocks.
    let from_3 = fork_over_gap(&ours, (3, 8, 1), in_round_2);
    let from_4 = fork_over_gap(&ours, (4, 8, 1), in_round_2);
    let peer = peer();
    let ask = |theirs: Vec<Arc<heartwood_p2p::chain::ChainBlock>>| {
        let served = ServedPeer::new(theirs.clone(), Behaviour::default());
        let (verifier, peer) = (&verifier, &peer);
        async move { verify(verifier, &served, peer, &theirs).await }
    };
    assert!(matches!(ask(from_3.clone()).await, Outcome::Verified(_)));
    // The same question again is allowed (the node has kept the answer).
    assert!(matches!(ask(from_3.clone()).await, Outcome::Verified(_)));
    // Another from the same subnet waits, unscored.
    assert_eq!(
        ask(from_4.clone()).await,
        Outcome::Stopped(VerificationStopped::Later)
    );
    assert!(peer.snapshot().violations.is_empty());
    assert_eq!(node.asked().len(), 2);
    // Once the gap has passed it is asked.
    clock.advance(5_000);
    assert!(matches!(ask(from_4).await, Outcome::Verified(_)));
    assert_eq!(node.asked().len(), 3);
}

#[tokio::test]
async fn a_subnet_that_comes_when_the_record_is_full_waits_and_does_not_push_another_out() {
    start();
    let ours = chain(9, 0);
    let node = Arc::new(
        TestChain::new(ours.clone())
            .with_milestones(by_slot())
            .with_round_after(&ROUND_2),
    );
    let clock = Arc::new(ManualClock::new(1_800_000_000_000));
    let verifier = verifier_on(node.clone(), clock.clone());
    let from_3 = fork_over_gap(&ours, (3, 8, 1), in_round_2);
    let from_4 = fork_over_gap(&ours, (4, 8, 1), in_round_2);
    let ask = |theirs: Vec<Arc<heartwood_p2p::chain::ChainBlock>>, subnet: u8| {
        let served = ServedPeer::new(theirs.clone(), Behaviour::default());
        let (verifier, peer) = (&verifier, peer_in_subnet(subnet));
        async move { verify(verifier, &served, &peer, &theirs).await }
    };
    let kept = u8::try_from(ROUND_ASKS_KEPT).expect("a small record");
    for subnet in 0..kept {
        assert!(matches!(
            ask(from_3.clone(), subnet).await,
            Outcome::Verified(_)
        ));
    }
    assert_eq!(node.asked().len(), usize::from(kept));
    // One more subnet finds the record full and waits, unscored.
    assert_eq!(
        ask(from_3.clone(), kept).await,
        Outcome::Stopped(VerificationStopped::Later)
    );
    assert_eq!(node.asked().len(), usize::from(kept));
    // The first subnet's gap was not pushed out: it still waits for another question.
    assert_eq!(
        ask(from_4.clone(), 0).await,
        Outcome::Stopped(VerificationStopped::Later)
    );
    // Once the gap has passed the new subnet is heard.
    clock.advance(5_000);
    assert!(matches!(ask(from_3, kept).await, Outcome::Verified(_)));
}

#[tokio::test]
async fn a_node_that_does_not_answer_in_the_time_given_leaves_the_verification_for_later() {
    start();
    let ours = chain(9, 0);
    let theirs = fork_over_gap(&ours, (3, 8, 1), in_round_2);
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours).hanging()));
    let claimed = state_of(theirs.last().unwrap());
    let deadline = Deadline::after(Duration::from_secs(3));
    assert_eq!(
        verifier.verify(&served, &peer, &claimed, deadline).await,
        Outcome::Stopped(VerificationStopped::Later)
    );
    assert!(peer.snapshot().violations.is_empty());
}

#[tokio::test]
async fn the_question_to_the_node_carries_the_subnet_of_the_peer_that_caused_it() {
    start();
    let ours = chain(9, 0);
    let node = Arc::new(
        TestChain::new(ours.clone())
            .with_milestones(by_slot())
            .with_round_after(&ROUND_2),
    );
    let clock = Arc::new(ManualClock::new(1_800_000_000_000));
    let verifier = verifier_on(node.clone(), clock.clone());
    let from_3 = fork_over_gap(&ours, (3, 8, 1), in_round_2);
    let ask = |subnet: u8| {
        let theirs = from_3.clone();
        let served = ServedPeer::new(theirs.clone(), Behaviour::default());
        let (verifier, peer) = (&verifier, peer_in_subnet(subnet));
        async move { verify(verifier, &served, &peer, &theirs).await }
    };
    assert!(matches!(ask(1).await, Outcome::Verified(_)));
    assert!(matches!(ask(2).await, Outcome::Verified(_)));
    assert!(matches!(ask(1).await, Outcome::Verified(_)));
    let askers = node.askers();
    assert_eq!(askers.len(), 3);
    assert_eq!(askers[0], askers[2]);
    assert_ne!(askers[0], askers[1]);
}
