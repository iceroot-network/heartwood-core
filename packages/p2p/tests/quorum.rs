//! The forging gate: the relay's count of the seated validators it finds online, and the quorum
//! details it serves the forger.
//!
//! A validator is online when its forger is linked to the relay, or a peer presented an attestation
//! of it that still counts (valid in the node's round and verified by the key the state holds).
//! Each validator counts once. Signatures here are real signatures by the validators' own keys.

#![cfg(all(feature = "node", feature = "difftest"))]

mod attestation_support;

use attestation_support::{KeyedChain, address, attest, height_of_round, peer, seed_bytes};
use heartwood_p2p::attestation::AttestationStore;
use heartwood_p2p::network_state::{Analysis, AnalyzeInput, analyze, validators_on_this_node};
use heartwood_p2p::peer::{FastVerification, Peer};
use heartwood_p2p_wire::internal::NetworkStateStatus;
use heartwood_primitives::Address;
use heartwood_primitives::mldsa;

/// The tip's height in the tests: the first height of round 2.
fn tip() -> u32 {
    height_of_round(2)
}

/// A relay at `tip()` with validators 0 to 52 seated, and a store that holds the current
/// attestation of each of `attested` (the ones peers present).
struct Case {
    chain: KeyedChain,
    store: AttestationStore,
    seated: Vec<Address>,
}

impl Case {
    fn new(attested: impl IntoIterator<Item = u8>) -> Case {
        mldsa::selftest::run().expect("the start-up self-test passes");
        let chain = KeyedChain::at(tip()).with_seated(0..53);
        let store = AttestationStore::new();
        for index in attested {
            let bytes = attest(
                &chain.identity(),
                address(index),
                2,
                "0.4.2",
                seed_bytes(index, 0),
            );
            store.offer(&chain, &bytes).expect("a valid attestation");
        }
        let seated = chain.seated();
        Case {
            chain,
            store,
            seated,
        }
    }

    fn analyze(&self, peers: &[Peer], attested: &[Address], cold_start: bool) -> Analysis {
        self.analyze_with(peers, attested, cold_start, None)
    }

    fn analyze_with(
        &self,
        peers: &[Peer],
        attested: &[Address],
        cold_start: bool,
        minimum_validator_reach: Option<u32>,
    ) -> Analysis {
        self.analyze_held(
            peers,
            (cold_start, false),
            minimum_validator_reach,
            attested,
        )
    }

    fn analyze_held(
        &self,
        peers: &[Peer],
        (cold_start, held): (bool, bool),
        minimum_validator_reach: Option<u32>,
        attested: &[Address],
    ) -> Analysis {
        analyze(&AnalyzeInput {
            chain: &self.chain,
            peers,
            store: &self.store,
            attested,
            active_next_round: &self.seated,
            port: 4001,
            now_ms: 0,
            cold_start,
            held,
            minimum_validator_reach,
        })
    }
}

fn addresses(range: std::ops::Range<u8>) -> Vec<Address> {
    range.map(address).collect()
}

#[test]
fn twenty_seven_of_fifty_three_open_the_gate_and_twenty_six_do_not() {
    let case = Case::new(0..27);
    let at = tip();
    let open = case.analyze(&[peer(1, at, &addresses(0..27))], &[], false);
    assert_eq!(open.state.status, NetworkStateStatus::Default);
    assert_eq!(open.state.quorum_details.has_quorum, 27);
    assert!(open.state.quorum_details.can_forge(53));

    let case = Case::new(0..26);
    let closed = case.analyze(&[peer(1, at, &addresses(0..26))], &[], false);
    assert_eq!(
        closed.state.status,
        NetworkStateStatus::BelowMinimumValidators
    );
    assert_eq!(
        closed.state.quorum_details.has_quorum, 0,
        "no counts below the reach"
    );
}

#[test]
fn a_validator_counts_once_however_many_peers_present_it() {
    // 26 distinct validators, each presented by two peers: 52 presentations, 26 validators.
    let case = Case::new(0..26);
    let at = tip();
    let shown = addresses(0..26);
    let peers = [
        peer(1, at, &shown),
        peer(2, at, &shown),
        peer(3, at, &shown),
    ];
    let analysis = case.analyze(&peers, &[], false);
    assert_eq!(
        analysis.state.status,
        NetworkStateStatus::BelowMinimumValidators
    );
    // The twenty-seventh, on one peer, opens the gate: 27 validators, not 79 presentations.
    let case = Case::new(0..27);
    let mut last = shown.clone();
    last.push(address(26));
    let peers = [peer(1, at, &shown), peer(2, at, &shown), peer(3, at, &last)];
    let analysis = case.analyze(&peers, &[], false);
    assert_eq!(analysis.state.status, NetworkStateStatus::Default);
    assert_eq!(analysis.state.quorum_details.has_quorum, 27);
    assert_eq!(
        analysis.state.quorum_details.validators.has_quorum.len(),
        27
    );
}

#[test]
fn a_forger_that_lists_a_key_many_times_counts_once() {
    let case = Case::new([]);
    let listed: Vec<Address> = std::iter::repeat_n(address(5), 40).collect();
    assert_eq!(
        validators_on_this_node(&listed, &case.seated),
        vec![address(5)]
    );
    let analysis = case.analyze(&[], &listed, false);
    assert_eq!(analysis.on_this_node, vec![address(5)]);
    assert_eq!(
        analysis.state.status,
        NetworkStateStatus::BelowMinimumValidators
    );
    let all: Vec<Address> = (0..27).flat_map(|i| [address(i), address(i)]).collect();
    let analysis = case.analyze(&[], &all, false);
    assert_eq!(analysis.state.status, NetworkStateStatus::Default);
    assert_eq!(analysis.state.quorum_details.has_quorum, 27);
}

#[test]
fn only_seated_validators_count() {
    // Validators 0 to 52 are seated; 60 to 69 are not seated this round.
    let case = Case::new(0..26);
    let mut shown = addresses(0..26);
    shown.extend(addresses(60..70));
    let analysis = case.analyze(&[peer(1, tip(), &shown)], &[address(70)], false);
    assert_eq!(
        analysis.state.status,
        NetworkStateStatus::BelowMinimumValidators
    );
    assert!(
        analysis.on_this_node.is_empty(),
        "an unseated forger is not on this node"
    );
}

#[test]
fn a_presentation_without_a_held_attestation_counts_for_nothing() {
    // The peers say validators 0 to 29 are online, but the store holds the attestations of 0 to 9.
    let case = Case::new(0..10);
    let analysis = case.analyze(&[peer(1, tip(), &addresses(0..30))], &[], false);
    assert_eq!(
        analysis.state.status,
        NetworkStateStatus::BelowMinimumValidators
    );
}

#[test]
fn attestations_lapse_with_the_window_whatever_the_peers_still_say() {
    let case = Case::new(0..30);
    let shown = addresses(0..30);
    let open = case.analyze(&[peer(1, tip(), &shown)], &[], false);
    assert_eq!(open.state.status, NetworkStateStatus::Default);
    // The relay moves to round 3: attestations of round 2 are still valid.
    let later = KeyedChain::at(height_of_round(3)).with_seated(0..53);
    let at_three = analyze(&AnalyzeInput {
        chain: &later,
        peers: &[peer(1, height_of_round(3), &shown)],
        store: &case.store,
        attested: &[],
        active_next_round: &case.seated,
        port: 4001,
        now_ms: 0,
        cold_start: false,
        held: false,
        minimum_validator_reach: None,
    });
    assert_eq!(at_three.state.status, NetworkStateStatus::Default);
    // In round 4 they are not, though the peers still present the validators: the held
    // attestations have lapsed, and a validator that went silent no longer counts.
    let latest = KeyedChain::at(height_of_round(4)).with_seated(0..53);
    let at_four = analyze(&AnalyzeInput {
        chain: &latest,
        peers: &[peer(1, height_of_round(4), &shown)],
        store: &case.store,
        attested: &[],
        active_next_round: &case.seated,
        port: 4001,
        now_ms: 0,
        cold_start: false,
        held: false,
        minimum_validator_reach: None,
    });
    assert_eq!(
        at_four.state.status,
        NetworkStateStatus::BelowMinimumValidators
    );
}

#[test]
fn the_cold_start_answers_before_the_count() {
    let case = Case::new(0..40);
    let analysis = case.analyze(&[peer(1, tip(), &addresses(0..40))], &[], true);
    assert_eq!(analysis.state.status, NetworkStateStatus::ColdStart);
    assert_eq!(analysis.state.quorum_details.has_quorum, 0);
    let none = case.analyze(&[], &[], true);
    assert_eq!(none.state.status, NetworkStateStatus::ColdStart);
}

#[test]
fn a_relay_below_its_anchor_answers_that_forging_is_not_allowed() {
    let case = Case::new(0..40);
    let peers = [peer(1, tip(), &addresses(0..40))];
    let held = case.analyze_held(&peers, (false, true), None, &[]);
    assert_eq!(
        held.state.status,
        NetworkStateStatus::BelowMinimumValidators
    );
    assert_eq!(held.state.quorum_details.has_quorum, 0);
    assert!(held.state.quorum_details.validators.no_response.is_empty());
    // The cold start answers first; a relay that holds nothing back opens the gate as before.
    let cold = case.analyze_held(&peers, (true, true), None, &[]);
    assert_eq!(cold.state.status, NetworkStateStatus::ColdStart);
    let open = case.analyze_held(&peers, (false, false), None, &[]);
    assert_eq!(open.state.status, NetworkStateStatus::Default);
}

#[test]
fn the_option_sets_the_reach() {
    let case = Case::new(0..5);
    let peers = [peer(1, tip(), &addresses(0..5))];
    let above = case.analyze_with(&peers, &[], false, Some(6));
    assert_eq!(
        above.state.status,
        NetworkStateStatus::BelowMinimumValidators
    );
    let reached = case.analyze_with(&peers, &[], false, Some(5));
    assert_eq!(reached.state.status, NetworkStateStatus::Default);
    // The quorum check is separate: five of five at our height, but the forger's check
    // (`can_forge`) needs the half plus one of the seats or all that are counted.
    assert!(reached.state.quorum_details.can_forge(53));
}

#[test]
fn the_quorum_details_split_the_validators_by_their_best_peer() {
    let case = Case::new(0..30);
    let at = tip();
    let forked = {
        let mut forked = peer(3, at, &addresses(10..15));
        forked.fast_verification = Some(FastVerification {
            my_height: at,
            their_height: at,
            highest_common_height: Some(at - 20),
        });
        forked
    };
    let peers = [
        peer(1, at, &addresses(0..10)),
        // Behind: validators 15 to 19, and also 0 to 2, which the first peer shows at our height.
        peer(2, at - 3, &[addresses(15..20), addresses(0..3)].concat()),
        forked,
        // Ahead: 20 to 29.
        peer(4, at + 5, &addresses(20..30)),
    ];
    let analysis = case.analyze(&peers, &[], false);
    let details = &analysis.state.quorum_details;
    assert_eq!(analysis.state.status, NetworkStateStatus::Default);
    assert_eq!(details.has_quorum, 10, "0 to 9 at our height, 0 to 2 once");
    assert_eq!(details.no_quorum, 20);
    assert_eq!(details.over_height, 10);
    assert_eq!(details.forked, 5);
    assert_eq!(details.over_height_block_headers.len(), 1);
    assert!(details.over_height_block_headers.contains_key("10.0.0.4"));
    assert_eq!(details.different_slot, 0);
    assert_eq!(details.forging_not_allowed, 0);
    assert_eq!(details.validators.has_quorum.len(), 10);
    assert_eq!(details.validators.no_quorum.len(), 20);
    assert_eq!(
        details.validators.no_response.len(),
        23,
        "30 to 52 gave nothing"
    );
    assert!(
        details
            .validators
            .no_response
            .contains(&"validator_30".to_owned())
    );
    // 10 of the 30 counted are at our height: the quorum check of the forger refuses.
    assert!(!details.can_forge(53));
}

#[test]
fn a_local_forger_counts_at_our_height() {
    let case = Case::new([]);
    let on_node: Vec<Address> = addresses(0..27);
    let analysis = case.analyze(&[], &on_node, false);
    assert_eq!(analysis.state.status, NetworkStateStatus::Default);
    assert_eq!(analysis.state.quorum_details.has_quorum, 27);
    assert!(analysis.state.quorum_details.can_forge(53));
    assert_eq!(analysis.on_this_node.len(), 27);
}

#[test]
fn a_relay_with_no_peers_and_no_forger_forges_nothing() {
    let case = Case::new([]);
    let analysis = case.analyze(&[], &[], false);
    assert_eq!(
        analysis.state.status,
        NetworkStateStatus::BelowMinimumValidators
    );
    assert!(!analysis.state.quorum_details.can_forge(53));
    assert_eq!(analysis.state.node_height, Some(tip()));
}
