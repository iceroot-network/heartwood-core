//! The peer verifier over chains of ID blocks with real witnesses: a peer on our chain, ahead of
//! it, on a fork, and the ways a fork segment fails (a producer the round does not seat, a block
//! that does not follow, a witness by a key the chain does not expect, a short chain, a peer that
//! stalls). Every signature is a real signature; nothing here alters a signature.

#![cfg(all(feature = "node", feature = "difftest"))]

mod chain_support;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use chain_support::*;
use heartwood_kernel::ManualClock;
use heartwood_p2p::errors::VerificationStopped;
use heartwood_p2p::peer::{Peer, SharedPeer};
use heartwood_p2p::seams::Deadline;
use heartwood_p2p::verifier::{
    Outcome, PeerVerifier, Refusal, SEGMENT_BLOCKS, SEGMENT_FETCHES, SEGMENT_PER_SUBNET,
};
use heartwood_primitives::mldsa;

fn start() {
    mldsa::selftest::run().expect("the start-up self-test passes");
}

fn verifier(node: TestChain) -> PeerVerifier {
    let node = Arc::new(node);
    PeerVerifier::new(
        node.clone(),
        node,
        Arc::new(ManualClock::new(1_800_000_000_000)),
    )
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

fn verified(outcome: Outcome) -> (u32, u32, u32) {
    match outcome {
        Outcome::Verified(v) => (v.my_height, v.their_height, v.highest_common_height),
        other => panic!("expected a verified peer, got {other:?}"),
    }
}

#[tokio::test]
async fn a_peer_whose_tip_is_our_block_is_verified_at_once() {
    start();
    let ours = chain(8, 0);
    let served = ServedPeer::new(ours.clone(), Behaviour::default());
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours.clone())));
    // The peer is behind us, on our chain.
    let behind = ours[..6].to_vec();
    assert_eq!(
        verified(verify(&verifier, &served, &peer, &behind).await),
        (8, 6, 6)
    );
    assert_eq!(served.probed(), 0);
    assert!(served.fetched().is_empty());
}

#[tokio::test]
async fn a_peer_ahead_on_our_chain_is_judged_in_the_round_of_our_tip() {
    start();
    // Round 2 is heights 6 to 10; we are at 7, the peer at 12 on our chain.
    let theirs = chain(12, 0);
    let ours = theirs[..7].to_vec();
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours)));
    assert_eq!(
        verified(verify(&verifier, &served, &peer, &theirs).await),
        (7, 12, 7)
    );
    // Heights 8 to 10 are judged (the end of the round), height 11 starts a round we have not.
    assert_eq!(served.fetched(), vec![(6, 4)]);
    assert!(peer.snapshot().violations.is_empty());
}

#[tokio::test]
async fn a_peer_ahead_of_the_last_block_of_a_round_is_judged_by_the_processor_alone() {
    start();
    let theirs = chain(12, 0);
    let ours = theirs[..10].to_vec();
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours)));
    assert_eq!(
        verified(verify(&verifier, &served, &peer, &theirs).await),
        (10, 12, 10)
    );
    // The keys of round 3 are not in our state yet: nothing is fetched to be judged.
    assert!(served.fetched().is_empty());
}

#[tokio::test]
async fn a_fork_signed_by_the_expected_keys_is_verified_as_forked() {
    start();
    let ours = chain(9, 0);
    // The peer shares heights 1 to 5 and then goes its own way in the same round and the next.
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours)));
    let outcome = verify(&verifier, &served, &peer, &theirs).await;
    assert_eq!(verified(outcome), (9, 12, 5));
    assert!(peer.snapshot().violations.is_empty());
    // Heights 6 to 10, the end of the round, at most SEGMENT_BLOCKS.
    // The reply starts at the common block itself, whose header gives the parent's slot.
    assert_eq!(served.fetched(), vec![(4, 6)]);
    assert!(
        served
            .fetched()
            .iter()
            .all(|(_, count)| *count <= SEGMENT_BLOCKS)
    );
}

#[tokio::test]
async fn a_fork_segment_signed_by_a_valid_but_unexpected_key_is_refused_and_scored() {
    start();
    let ours = chain(9, 0);
    // Height 7's producer is validator 2, who signs here with a key it never registered.
    let outsider = seed(2, 9);
    let theirs = fork(&ours, 5, 10, 3, |height| (height == 7).then_some(outsider));
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours)));
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Refused(Refusal::Segment)
    );
    assert_eq!(peer.snapshot().violations.len(), 1);
}

#[tokio::test]
async fn a_witness_by_another_seated_validators_key_is_refused() {
    start();
    let ours = chain(9, 0);
    // Height 6's producer is validator 1; validator 3, who is seated, signs it.
    let theirs = fork(&ours, 5, 10, 3, |height| {
        (height == 6).then_some(seed(3, 0))
    });
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours)));
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Refused(Refusal::Segment)
    );
}

#[tokio::test]
async fn a_witness_by_the_key_a_validator_replaced_is_refused_in_the_round_it_was_replaced() {
    start();
    let ours = chain(9, 0);
    // Validator 3 (heights 8, 13) registered a new key from round 2; the fork signs height 8
    // with the old one.
    let node = TestChain::new(ours.clone()).with_key(3, 2, seed(3, 1));
    let theirs = fork(&ours, 5, 10, 3, |_| None);
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (peer(), verifier(node));
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Refused(Refusal::Segment)
    );
    // The same fork signed with the new key verifies.
    let renewed = fork(&ours, 5, 10, 3, |height| {
        (producer_of(height) == 3).then_some(seed(3, 1))
    });
    let served = ServedPeer::new(renewed.clone(), Behaviour::default());
    let (peer, verifier) = (
        self::peer(),
        self::verifier(TestChain::new(ours).with_key(3, 2, seed(3, 1))),
    );
    assert_eq!(
        verified(verify(&verifier, &served, &peer, &renewed).await).2,
        5
    );
}

#[tokio::test]
async fn a_producer_the_round_does_not_seat_is_refused() {
    start();
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 10, 3, |_| None);
    // Only validators 0 to 2 are seated on our chain; validator 3 produces height 8.
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours).seating(3)));
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Refused(Refusal::Segment)
    );
    assert_eq!(peer.snapshot().violations.len(), 1);
}

#[tokio::test]
async fn a_segment_that_does_not_follow_the_common_block_is_refused() {
    start();
    let ours = chain(9, 0);
    let identity = identity();
    // The peer's block 6 names a parent that is not our block 5.
    let mut theirs = ours[..5].to_vec();
    theirs.push(Arc::new(signed_block(
        &identity,
        6,
        [9; 32],
        producer_of(6),
        seed(producer_of(6), 0),
        3,
    )));
    let theirs = extend(theirs, 10, 3, |_| None);
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours.clone())));
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Refused(Refusal::Segment)
    );
    assert_eq!(peer.snapshot().violations.len(), 1);
    // A block of the wrong height after the common block is refused the same way.
    let mut skipping = ours[..5].to_vec();
    let parent = *skipping[4].id.as_bytes();
    skipping.push(Arc::new(signed_block(
        &identity,
        7,
        parent,
        producer_of(7),
        seed(producer_of(7), 0),
        3,
    )));
    let served = ServedPeer::new(skipping.clone(), Behaviour::default());
    let (peer, verifier) = (self::peer(), self::verifier(TestChain::new(ours)));
    let claimed = state_of(skipping.last().unwrap());
    let outcome = verifier
        .verify(
            &served,
            &peer,
            &claimed,
            Deadline::after(Duration::from_secs(5)),
        )
        .await;
    assert_eq!(outcome, Outcome::Refused(Refusal::Segment));
    assert_eq!(peer.snapshot().violations.len(), 1);
}

#[tokio::test]
async fn a_peer_with_no_block_of_ours_is_refused_without_a_fetch() {
    start();
    let ours = chain(9, 0);
    // Another genesis block: nothing is common, so the probe finds nothing.
    let theirs = extend(vec![Arc::new(genesis_of([2; 32]))], 9, 4, |_| None);
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours)));
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Refused(Refusal::NoCommonBlock)
    );
    assert!(served.fetched().is_empty());
}

#[tokio::test]
async fn a_common_block_it_was_not_asked_for_is_scored() {
    start();
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    let behaviour = Behaviour {
        bogus_common: true,
        ..Behaviour::default()
    };
    let served = ServedPeer::new(theirs.clone(), behaviour);
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours)));
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Refused(Refusal::NoCommonBlock)
    );
    assert_eq!(peer.snapshot().violations.len(), 1);
}

#[tokio::test]
async fn a_tip_that_is_not_our_block_beside_a_common_block_at_its_height_is_refused() {
    start();
    let ours = chain(9, 0);
    // The peer's status tip is a fork block at height 6, but it answers the probes as a peer that
    // has our chain up to height 6.
    let fork_tip = fork(&ours, 5, 6, 3, |_| None);
    let served = ServedPeer::new(ours[..6].to_vec(), Behaviour::default());
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours)));
    assert_eq!(
        verify(&verifier, &served, &peer, &fork_tip).await,
        Outcome::Refused(Refusal::TipDisagrees)
    );
}

#[tokio::test]
async fn a_segment_that_starts_with_our_own_block_is_refused_without_a_violation() {
    start();
    // The peer is on our chain and ahead, but it answers the probes only up to height 3.
    let theirs = chain(14, 0);
    let ours = theirs[..9].to_vec();
    let behaviour = Behaviour {
        known_up_to: Some(3),
        ..Behaviour::default()
    };
    let served = ServedPeer::new(theirs.clone(), behaviour);
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours)));
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Refused(Refusal::OwnSegment)
    );
    assert!(peer.snapshot().violations.is_empty());
}

#[tokio::test]
async fn a_peer_that_serves_a_short_chain_is_refused_and_one_that_serves_nothing_too() {
    start();
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    let short = Behaviour {
        serve_at_most: Some(2),
        ..Behaviour::default()
    };
    let served = ServedPeer::new(theirs.clone(), short);
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours.clone())));
    // Five blocks asked, two served with nearly the whole reply free: the peer stopped by itself.
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Refused(Refusal::ShortSegment)
    );
    let none = Behaviour {
        serve_at_most: Some(0),
        ..Behaviour::default()
    };
    let served = ServedPeer::new(theirs.clone(), none);
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Refused(Refusal::NoBlocks)
    );
    assert!(peer.snapshot().violations.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_stalls_past_the_deadline_stops_the_verification() {
    start();
    // A long fork needs several probes: the first answers after the deadline, so the next
    // request is not made.
    let ours = chain(100, 0);
    let theirs = fork(&ours, 40, 100, 3, |_| None);
    let stall = Behaviour {
        delay: Duration::from_secs(7),
        ..Behaviour::default()
    };
    let served = ServedPeer::new(theirs.clone(), stall);
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours.clone())));
    let claimed = state_of(theirs.last().unwrap());
    let outcome = verifier
        .verify(
            &served,
            &peer,
            &claimed,
            Deadline::after(Duration::from_secs(5)),
        )
        .await;
    assert_eq!(outcome, Outcome::Stopped(VerificationStopped::Deadline));
    assert_eq!(served.probed(), 1);
    // A short fork is found by one probe; the segment fetch finds the deadline passed.
    let theirs = fork(&ours[..9], 5, 12, 3, |_| None);
    let served = ServedPeer::new(theirs.clone(), stall);
    let (peer, verifier) = (
        self::peer(),
        self::verifier(TestChain::new(ours[..9].to_vec())),
    );
    let claimed = state_of(theirs.last().unwrap());
    let outcome = verifier
        .verify(
            &served,
            &peer,
            &claimed,
            Deadline::after(Duration::from_secs(5)),
        )
        .await;
    assert_eq!(outcome, Outcome::Refused(Refusal::NoBlocks));
    assert!(served.fetched().is_empty());
}

#[tokio::test]
async fn a_state_without_the_producers_key_is_this_nodes_fault_and_blames_no_one() {
    start();
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 10, 3, |_| None);
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours).forgetting(1)));
    // Validator 1 produces height 6.
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Stopped(VerificationStopped::Verifier)
    );
    assert!(peer.snapshot().violations.is_empty());
}

#[tokio::test]
async fn the_fast_verification_looks_at_the_tip_only() {
    start();
    let ours = chain(9, 0);
    let verifier = verifier(TestChain::new(ours.clone()));
    let fast = verifier.verify_fast(&state_of(&ours[6])).unwrap().unwrap();
    assert_eq!(fast.highest_common_height, Some(7));
    let theirs = fork(&ours, 5, 7, 3, |_| None);
    let fast = verifier
        .verify_fast(&state_of(theirs.last().unwrap()))
        .unwrap()
        .unwrap();
    assert_eq!(fast.highest_common_height, None);
    assert!(fast.forked());
}

#[tokio::test(start_paused = true)]
async fn only_a_few_segment_fetches_run_at_once_whatever_the_number_of_pings() {
    start();
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    let slow = Behaviour {
        delay: Duration::from_secs(1),
        ..Behaviour::default()
    };
    let served = ServedPeer::new(theirs.clone(), slow);
    let verifier = verifier(TestChain::new(ours));
    let claimed = state_of(theirs.last().unwrap());
    let pings: Vec<_> = (0..12_u8)
        .map(|subnet| {
            let peer = peer_in_subnet(subnet);
            let (served, verifier, claimed) = (&served, &verifier, &claimed);
            async move {
                verifier
                    .verify(
                        served,
                        &peer,
                        claimed,
                        Deadline::after(Duration::from_secs(60)),
                    )
                    .await
            }
        })
        .collect();
    let outcomes = futures_util::future::join_all(pings).await;
    assert!(
        outcomes
            .iter()
            .all(|outcome| matches!(outcome, Outcome::Verified(_)))
    );
    assert_eq!(served.fetched().len(), 12);
    let peak = served.peak_fetches();
    assert!((1..=SEGMENT_FETCHES).contains(&peak), "peak {peak}");
}

#[tokio::test(start_paused = true)]
async fn a_segment_fetch_that_waits_for_a_place_past_the_deadline_is_left_for_a_later_round() {
    start();
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    let slow = Behaviour {
        delay: Duration::from_secs(4),
        ..Behaviour::default()
    };
    let served = ServedPeer::new(theirs.clone(), slow);
    let verifier = verifier(TestChain::new(ours));
    let claimed = state_of(theirs.last().unwrap());
    let pings: Vec<_> = (0..u8::try_from(SEGMENT_FETCHES + 2).unwrap())
        .map(|subnet| {
            let peer = peer_in_subnet(subnet);
            let (served, verifier, claimed) = (&served, &verifier, &claimed);
            async move {
                verifier
                    .verify(
                        served,
                        &peer,
                        claimed,
                        Deadline::after(Duration::from_secs(7)),
                    )
                    .await
            }
        })
        .collect();
    let outcomes = futures_util::future::join_all(pings).await;
    // The probes end at 4 s; the first four fetches take the places and hold them to 8 s, so the
    // two that wait for a place find the deadline of 7 s passed before one is free: they are left
    // for a later round, and the peer is not at fault.
    let stopped = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, Outcome::Stopped(VerificationStopped::Later)))
        .count();
    assert_eq!(stopped, 2, "{outcomes:?}");
    assert!(served.peak_fetches() <= SEGMENT_FETCHES);
}

/// Four peers in four subnets stall the segment fetch (the probes are answered, the blocks never
/// are) and a fifth, honest peer wants a verification with the same ping time. The stallers hold
/// their places no longer than the hold limit; the honest verification that waited for a place
/// is left for a later round and its peer is kept; the stallers, which did not answer in the
/// time they had, are refused. Asked again, the honest peer verifies.
#[tokio::test(start_paused = true)]
async fn a_stalling_peer_set_cannot_starve_an_honest_verification() {
    start();
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    let stalling = Behaviour {
        stall_fetch: true,
        ..Behaviour::default()
    };
    let verifier = verifier(TestChain::new(ours));
    let claimed = state_of(theirs.last().unwrap());
    let stallers: Vec<_> = (0..4)
        .map(|_| ServedPeer::new(theirs.clone(), stalling))
        .collect();
    let honest = ServedPeer::new(theirs.clone(), Behaviour::default());
    let mut jobs = Vec::new();
    for (subnet, staller) in (0_u8..).zip(&stallers) {
        let (verifier, claimed) = (&verifier, &claimed);
        jobs.push(Box::pin(async move {
            let peer = peer_in_subnet(subnet);
            verifier
                .verify(
                    staller,
                    &peer,
                    claimed,
                    Deadline::after(Duration::from_secs(30)),
                )
                .await
        })
            as std::pin::Pin<
                Box<dyn std::future::Future<Output = Outcome> + '_>,
            >);
    }
    let (verifier_ref, claimed_ref, honest_ref) = (&verifier, &claimed, &honest);
    jobs.push(Box::pin(async move {
        let peer = peer_in_subnet(50);
        verifier_ref
            .verify(
                honest_ref,
                &peer,
                claimed_ref,
                Deadline::after(Duration::from_secs(3)),
            )
            .await
    }));
    let outcomes = futures_util::future::join_all(jobs).await;
    for staller in &outcomes[..4] {
        assert_eq!(
            *staller,
            Outcome::Refused(Refusal::NoBlocks),
            "{outcomes:?}"
        );
    }
    assert_eq!(
        outcomes[4],
        Outcome::Stopped(VerificationStopped::Later),
        "{outcomes:?}"
    );
    // The places are free again and the honest peer verifies at the next round.
    let peer = peer_in_subnet(50);
    let again = verifier
        .verify(
            &honest,
            &peer,
            &claimed,
            Deadline::after(Duration::from_secs(5)),
        )
        .await;
    assert!(matches!(again, Outcome::Verified(_)), "{again:?}");
}

/// Peers of one /24 subnet hold at most SEGMENT_PER_SUBNET of the places at a time: the others
/// are left for a later round at once, so a few addresses cannot hold every place.
#[tokio::test(start_paused = true)]
async fn one_subnet_cannot_hold_all_the_places_of_the_segment_fetches() {
    start();
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 12, 3, |_| None);
    let slow = Behaviour {
        delay: Duration::from_secs(1),
        ..Behaviour::default()
    };
    let served = ServedPeer::new(theirs.clone(), slow);
    let verifier = verifier(TestChain::new(ours));
    let claimed = state_of(theirs.last().unwrap());
    let pings: Vec<_> = (0..SEGMENT_FETCHES + 2)
        .map(|host| {
            let peer = SharedPeer::new(Peer::new(
                IpAddr::from([10, 0, 7, u8::try_from(host).unwrap()]),
                4001,
            ));
            let (served, verifier, claimed) = (&served, &verifier, &claimed);
            async move {
                verifier
                    .verify(
                        served,
                        &peer,
                        claimed,
                        Deadline::after(Duration::from_secs(60)),
                    )
                    .await
            }
        })
        .collect();
    let outcomes = futures_util::future::join_all(pings).await;
    let verified = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, Outcome::Verified(_)))
        .count();
    let later = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, Outcome::Stopped(VerificationStopped::Later)))
        .count();
    assert_eq!(verified, SEGMENT_PER_SUBNET, "{outcomes:?}");
    assert_eq!(
        later,
        SEGMENT_FETCHES + 2 - SEGMENT_PER_SUBNET,
        "{outcomes:?}"
    );
    assert!(served.peak_fetches() <= SEGMENT_PER_SUBNET);
}

#[tokio::test]
async fn a_round_with_no_seated_validator_is_this_nodes_fault_and_blames_no_one() {
    start();
    let ours = chain(9, 0);
    let theirs = fork(&ours, 5, 10, 3, |_| None);
    let served = ServedPeer::new(theirs.clone(), Behaviour::default());
    let (peer, verifier) = (peer(), verifier(TestChain::new(ours).seating(0)));
    assert_eq!(
        verify(&verifier, &served, &peer, &theirs).await,
        Outcome::Stopped(VerificationStopped::Lookup)
    );
    assert!(peer.snapshot().violations.is_empty());
}
