//! The node's judgement of attestation objects and its store: the round window, the key active
//! for the round, the newest object per validator, what a status reply carries, and the
//! `attestation_accept` records of the specification vectors (class I11).
//!
//! Every signature here is a real signature by a key the test holds; the cases of a signature by
//! a key that is not the validator's are valid signatures under the wrong key, and no byte of a
//! signature is ever altered.

#![cfg(all(feature = "node", feature = "difftest"))]

mod attestation_support;

use std::fs;
use std::path::PathBuf;

use attestation_support::{KeyedChain, address, attest, height_of_round, seed, seed_bytes};
use heartwood_p2p::attestation::{
    AttestationStore, Ignored, UNSEATED_RESERVE, Verified, accept_posted, node_round, record,
    reply_limit, verified,
};
use heartwood_p2p::view::{ChainView, OnlineSink};
use heartwood_primitives::mldsa::{self, AnyPublicKey};
use heartwood_primitives::{Address, SchemeId, hex};
use serde_json::Value;
use std::sync::Mutex;

fn start() {
    mldsa::selftest::run().expect("the start-up self-test passes");
}

/// A chain in `round` with validators 0 to 9 seated.
fn chain(round: u32) -> KeyedChain {
    start();
    KeyedChain::in_round(round).with_seated(0..10)
}

fn object(chain: &KeyedChain, validator: u8, round: u32, version: &str) -> Vec<u8> {
    attest(
        &chain.identity(),
        address(validator),
        round,
        version,
        seed_bytes(validator, 0),
    )
}

#[test]
fn the_node_round_is_the_round_of_the_tip() {
    for (height, round) in [(1, 1), (53, 1), (54, 2), (56, 2), (106, 2), (107, 3)] {
        assert_eq!(
            node_round(&KeyedChain::at(height)),
            round,
            "height {height}"
        );
    }
    assert_eq!(height_of_round(3), 107);
    assert_eq!(reply_limit(&KeyedChain::at(5)), 53);
}

#[test]
fn an_attestation_counts_in_its_round_and_the_next_and_in_no_other() {
    let store = AttestationStore::new();
    for (node, round, counted) in [
        (2, 2, true),
        (3, 2, true),
        (4, 2, false),
        (1, 2, false),
        (2, 3, false),
        (3, 1, false),
    ] {
        let chain = chain(node);
        let found = store.offer(&chain, &object(&chain, 1, round, "0.4.2"));
        match counted {
            true => assert_eq!(
                found,
                Ok(Verified {
                    validator: address(1),
                    round,
                    version: "0.4.2".into()
                }),
                "node {node}, round {round}"
            ),
            false => assert_eq!(
                found,
                Err(Ignored::OutsideWindow),
                "node {node}, round {round}"
            ),
        }
    }
}

#[test]
fn plain_and_release_versions_are_signed_and_forwarded_as_v2_attestations() {
    use heartwood_p2p_wire::attestation::{BODY_PREFIX_LEN, WITNESS_LEN};

    let chain = chain(2);
    let tagged = "0.1.0+hw.v0.1.0-testnet.7";
    // The activation tag of a later release is forwarded the same way: the store judges and
    // carries the signed bytes and reads none of the text.
    let announcing = "0.3.0+at.36000.3.r.testnet.1";
    for version in ["0.1.0", tagged, announcing] {
        let mut bytes = object(&chain, 1, 2, version);
        // The v2 length still covers one version, immediately followed by the witness.
        let end = BODY_PREFIX_LEN + version.len();
        assert_eq!(usize::from(bytes[BODY_PREFIX_LEN - 1]), version.len());
        assert_eq!(&bytes[BODY_PREFIX_LEN..end], version.as_bytes());
        assert_eq!(bytes.len(), end + WITNESS_LEN);

        let relay = AttestationStore::new();
        let posted = accept_posted(&chain, &relay, &Recorded::default(), &bytes).unwrap();
        assert_eq!(posted.version, version);
        let forwarded = relay.objects(&chain, &chain.seated(), 10);
        assert_eq!(forwarded.as_slice(), std::slice::from_ref(&bytes));
        let peer = AttestationStore::new();
        assert_eq!(verified(&chain, &peer, &forwarded).fresh, vec![posted]);

        if version == tagged {
            bytes[end - 1] = b'8';
            assert_eq!(peer.offer(&chain, &bytes), Err(Ignored::BadSignature));
            assert_eq!(peer.objects(&chain, &chain.seated(), 10), forwarded);
        }
    }
}

#[test]
fn the_largest_round_does_not_overflow_the_window() {
    let store = AttestationStore::new();
    let chain = chain(2);
    let found = store.offer(&chain, &object(&chain, 1, u32::MAX, "1"));
    assert_eq!(found, Err(Ignored::OutsideWindow));
}

#[test]
fn a_name_that_is_no_registered_validator_is_ignored() {
    let store = AttestationStore::new();
    let chain = chain(2);
    let stranger = attest(&chain.identity(), address(99), 2, "1", seed_bytes(99, 0));
    assert_eq!(store.offer(&chain, &stranger), Err(Ignored::NoKey));
    assert!(store.is_empty());
}

#[test]
fn a_valid_signature_by_a_key_that_is_not_the_validators_is_ignored() {
    let store = AttestationStore::new();
    let chain = chain(2);
    // Validator 3's node key (role 1) and another validator's consensus key both sign validly.
    for signer in [seed_bytes(3, 1), seed_bytes(4, 0)] {
        let wrong = attest(&chain.identity(), address(3), 2, "1", signer);
        assert_eq!(store.offer(&chain, &wrong), Err(Ignored::BadSignature));
    }
    assert!(store.is_empty());
}

#[test]
fn an_attestation_of_another_chain_is_ignored() {
    let store = AttestationStore::new();
    let chain = chain(2);
    let mut other = chain.identity();
    other.chain_id = 27_669;
    let foreign = attest(&other, address(3), 2, "1", seed_bytes(3, 0));
    assert_eq!(store.offer(&chain, &foreign), Err(Ignored::BadSignature));
    let mut other = chain.identity();
    other.genesis_hash = [0x11; 32];
    let foreign = attest(&other, address(3), 2, "1", seed_bytes(3, 0));
    assert_eq!(store.offer(&chain, &foreign), Err(Ignored::BadSignature));
}

#[test]
fn a_malformed_object_is_malformed() {
    let store = AttestationStore::new();
    let chain = chain(2);
    let good = object(&chain, 1, 2, "0.4.2");
    assert!(store.offer(&chain, &good).is_ok());
    for length in [0, 1, 37, 38, good.len() - 1] {
        assert_eq!(
            store.offer(&chain, &good[..length]),
            Err(Ignored::Malformed),
            "cut to {length}"
        );
    }
    let mut longer = good.clone();
    longer.push(0);
    assert_eq!(store.offer(&chain, &longer), Err(Ignored::Malformed));
}

#[test]
fn a_key_replaced_at_the_start_of_the_round_does_not_count_for_the_previous_round() {
    let store = AttestationStore::new();
    let old = seed(5, 0).public_key();
    let new: AnyPublicKey = seed(5, 2).public_key();
    // Validator 5 changes its consensus key from round 3.
    let chain3 = chain(3).with_key(address(5), 3, new.clone());
    let chain2 = chain(2).with_key(address(5), 3, new.clone());
    let by_old = |chain: &KeyedChain, round| object(chain, 5, round, "1");
    let by_new = attest(&chain3.identity(), address(5), 2, "1", seed_bytes(5, 2));

    // In round 2 the old key is the key: the attestation of round 2 counts.
    assert!(store.offer(&chain2, &by_old(&chain2, 2)).is_ok());
    assert_eq!(chain2.consensus_key_for_round(&address(5), 2), Some(old));
    // In round 3 the attestation of round 2 by the old key is of the previous round and the key was
    // replaced at the start of round 3: it does not count, and it is not a valid held one.
    let fresh = AttestationStore::new();
    assert_eq!(
        fresh.offer(&chain3, &by_old(&chain3, 2)),
        Err(Ignored::KeyReplaced)
    );
    // The held attestation lapses with the key.
    assert!(!store.counts(&chain3, &address(5)));
    assert!(store.counts(&chain2, &address(5)));
    // A signature by the new key for round 2 is not valid: the key active for round 2 is the old.
    assert_eq!(fresh.offer(&chain3, &by_new), Err(Ignored::KeyReplaced));
    // An attestation of round 3 by the new key counts in round 3.
    let current = attest(&chain3.identity(), address(5), 3, "1", seed_bytes(5, 2));
    assert!(fresh.offer(&chain3, &current).is_ok());
    // A pending key signs only from the round it becomes active in: the new key for round 2, in
    // round 2, is wrong.
    let early = attest(&chain2.identity(), address(5), 2, "1", seed_bytes(5, 2));
    assert_eq!(
        AttestationStore::new().offer(&chain2, &early),
        Err(Ignored::BadSignature)
    );
}

#[test]
fn the_store_keeps_the_newest_attestation_per_validator() {
    let store = AttestationStore::new();
    let chain = chain(3);
    let (older, newer) = (object(&chain, 1, 2, "0.4.1"), object(&chain, 1, 3, "0.4.2"));
    assert!(store.offer(&chain, &older).is_ok());
    assert!(store.offer(&chain, &newer).is_ok());
    assert_eq!(store.len(), 1);
    // An older one arriving later is still valid, and does not replace the newer.
    assert_eq!(store.offer(&chain, &older).map(|found| found.round), Ok(2));
    assert_eq!(
        store.objects(&chain, &chain.seated(), 10),
        vec![newer.clone()]
    );
    // The same round again does not replace what is held while that still counts: a captured
    // object of the round cannot change what the node holds or records.
    let again = object(&chain, 1, 3, "0.4.3");
    assert_eq!(
        store.offer_kept(&chain, &again).map(|(_, kept)| kept),
        Ok(false)
    );
    assert_eq!(
        store.objects(&chain, &chain.seated(), 10),
        vec![newer.clone()]
    );
    assert_eq!(
        store.offer_kept(&chain, &newer).map(|(_, kept)| kept),
        Ok(false)
    );
    // A newer round is kept.
    let chain4 = self::chain(4);
    let latest = object(&chain4, 1, 4, "0.4.4");
    assert_eq!(
        store.offer_kept(&chain4, &latest).map(|(_, kept)| kept),
        Ok(true)
    );
}

#[test]
fn attestations_leave_the_store_when_they_stop_counting() {
    let store = AttestationStore::new();
    let chain2 = chain(2);
    for validator in 0..4 {
        assert!(
            store
                .offer(&chain2, &object(&chain2, validator, 2, "1"))
                .is_ok()
        );
    }
    assert_eq!(store.objects(&chain2, &chain2.seated(), 10).len(), 4);
    assert_eq!(store.objects(&chain(3), &chain(3).seated(), 10).len(), 4);
    assert!(store.counts(&chain(3), &address(0)));
    assert!(!store.counts(&chain(4), &address(0)));
    assert!(store.objects(&chain(4), &chain(4).seated(), 10).is_empty());
    assert!(store.is_empty());
}

#[test]
fn a_status_carries_the_seated_validators_first_then_the_highest_rounds() {
    let store = AttestationStore::new();
    // Validators 0 to 9 are seated; 20 to 22 are registered but not seated.
    let chain = KeyedChain::in_round(3).with_seated(0..10).with_seated([]);
    let chain = (20..23).fold(chain, |chain, index| {
        chain.with_key(address(index), 1, seed(index, 0).public_key())
    });
    start();
    for (validator, round) in [(20, 3), (21, 3), (1, 2), (2, 3), (3, 2), (4, 3)] {
        let bytes = object(&chain, validator, round, "1");
        assert!(store.offer(&chain, &bytes).is_ok(), "validator {validator}");
    }
    let served = store.objects(&chain, &chain.seated(), 4);
    let order: Vec<Address> = served
        .iter()
        .map(|bytes| {
            let found = verified(
                &chain,
                &AttestationStore::new(),
                std::slice::from_ref(bytes),
            );
            found.verified[0].validator
        })
        .collect();
    // Seated first (2 and 4 at round 3, then 1 and 3 at round 2), the unseated ones last.
    assert_eq!(order, vec![address(2), address(4), address(1), address(3)]);
    assert_eq!(store.objects(&chain, &chain.seated(), 100).len(), 6);
    assert!(store.objects(&chain, &chain.seated(), 0).is_empty());
}

#[test]
fn a_reply_is_read_for_at_most_the_seats_and_a_validator_counts_once() {
    start();
    let store = AttestationStore::new();
    let chain = KeyedChain::in_round(2).with_seated(0..60);
    let mut objects: Vec<Vec<u8>> = (0..60)
        .map(|validator| object(&chain, validator, 2, "1"))
        .collect();
    // A second, newer object of validator 0 inside the first 53.
    objects[1] = object(&chain, 0, 1, "1");
    let found = verified(&chain, &store, &objects);
    assert_eq!(found.ignored, 7, "the seven beyond the 53 seats");
    assert_eq!(found.malformed, 0);
    assert_eq!(
        found.verified.len(),
        52,
        "validator 0 once, and its newest round"
    );
    assert_eq!(found.verified[0].validator, address(0));
    assert_eq!(found.verified[0].round, 2);
    assert!(!store.counts(&chain, &address(59)));
    assert!(store.counts(&chain, &address(52)));
}

#[test]
fn a_reply_counts_its_malformed_objects_and_ignores_the_rest_in_silence() {
    start();
    let store = AttestationStore::new();
    let chain = chain(2);
    let objects = vec![
        object(&chain, 1, 2, "1"),
        vec![1, 2, 3],
        object(&chain, 2, 9, "1"),
        attest(&chain.identity(), address(50), 2, "1", seed_bytes(50, 0)),
    ];
    let found = verified(&chain, &store, &objects);
    assert_eq!(
        (found.verified.len(), found.malformed, found.ignored),
        (1, 1, 2)
    );
}

/// An online record that keeps what it is told.
#[derive(Default)]
struct Recorded(Mutex<Vec<(Address, u32, String)>>);

impl OnlineSink for Recorded {
    fn set_version(&self, validator: Address, round: u32, version: String) {
        self.0.lock().unwrap().push((validator, round, version));
    }
}

#[test]
fn a_posted_attestation_that_verifies_is_kept_and_recorded_online() {
    let (store, online) = (AttestationStore::new(), Recorded::default());
    let chain = chain(2);
    let good = object(&chain, 4, 2, "0.4.2");
    let found = accept_posted(&chain, &store, &online, &good).unwrap();
    assert_eq!((found.validator, found.round), (address(4), 2));
    assert_eq!(
        store.objects(&chain, &chain.seated(), 10),
        vec![good.clone()]
    );
    // Nothing is recorded for what is ignored.
    let wrong_key = attest(&chain.identity(), address(5), 2, "1", seed_bytes(6, 0));
    assert_eq!(
        accept_posted(&chain, &store, &online, &wrong_key),
        Err(Ignored::BadSignature)
    );
    assert_eq!(
        accept_posted(&chain, &store, &online, &object(&chain, 6, 9, "1")),
        Err(Ignored::OutsideWindow)
    );
    // Posting the same object again records nothing more; a bad signature is refused every time.
    assert!(accept_posted(&chain, &store, &online, &good).is_ok());
    for _ in 0..3 {
        assert_eq!(
            accept_posted(&chain, &store, &online, &wrong_key),
            Err(Ignored::BadSignature)
        );
    }
    assert_eq!(
        *online.0.lock().unwrap(),
        vec![(address(4), 2, "0.4.2".to_owned())]
    );
    assert_eq!(online.0.lock().unwrap().len(), 1);
    record(&online, &found);
    assert_eq!(online.0.lock().unwrap().len(), 2);
}

#[test]
fn verifying_attestations_leaves_the_transaction_counter_and_sampling_unchanged() {
    let store = AttestationStore::new();
    let chain = chain(2);
    mldsa::reset_sampling();
    // Three accepted attestations and one valid signature under a key that is not the validator's.
    for validator in 1..4 {
        let found = store.offer(&chain, &object(&chain, validator, 2, "0.4.2"));
        assert!(found.is_ok(), "validator {validator}");
    }
    let wrong_key = attest(&chain.identity(), address(5), 2, "1", seed_bytes(6, 0));
    assert_eq!(store.offer(&chain, &wrong_key), Err(Ignored::BadSignature));
    // The counter that picks which transactions are cross-checked did not move.
    assert_eq!(mldsa::accepted_transactions(), 0);
}

/// The validators of a network that is full: 53 seated (0 to 52) and 24 registered and not seated
/// (60 to 83), more than a reply reserves for them (16), all attesting in `round`.
const SEATED: u8 = 53;
const FIRST_UNSEATED: u8 = 60;
const UNSEATED: u8 = 24;

/// A chain in `round` with the full population registered.
fn full_chain(round: u32) -> KeyedChain {
    start();
    let chain = KeyedChain::in_round(round).with_seated(0..SEATED);
    (FIRST_UNSEATED..FIRST_UNSEATED + UNSEATED).fold(chain, |chain, index| {
        chain.with_key(address(index), 1, seed(index, 0).public_key())
    })
}

/// The objects of the full population, each attesting in the round `round_of` names.
fn population(chain: &KeyedChain, round_of: impl Fn(u8) -> u32) -> Vec<(u8, u32, Vec<u8>)> {
    (0..SEATED)
        .chain(FIRST_UNSEATED..FIRST_UNSEATED + UNSEATED)
        .map(|validator| {
            let round = round_of(validator);
            (validator, round, object(chain, validator, round, "1"))
        })
        .collect()
}

#[test]
fn a_debug_print_of_a_store_shows_a_marker_and_never_the_rotation_key() {
    let store = AttestationStore::keyed_with_secret([7; 32], [9; 32]);
    let printed = format!("{store:?}");
    assert!(printed.contains("<redacted>"), "{printed}");
    // The key is a hash of the node id and the secret: none of its bytes, as text or as digits.
    let key = heartwood_primitives::hash::sha256_concat([&[7_u8; 32][..], &[9_u8; 32][..]]);
    assert!(!printed.contains(&hex::encode(&key)), "{printed}");
    assert!(!printed.contains(&format!("{key:?}")), "{printed}");
}

/// A store keyed by `node`, holding `objects` as `chain` judges them.
fn store_of(node: u8, chain: &KeyedChain, objects: &[(u8, u32, Vec<u8>)]) -> AttestationStore {
    let store = AttestationStore::keyed([node; 32]);
    for (validator, _, bytes) in objects {
        assert!(store.offer(chain, bytes).is_ok(), "validator {validator}");
    }
    store
}

/// The validators a reply names, in its order.
fn named(reply: &[Vec<u8>]) -> Vec<u8> {
    reply
        .iter()
        .map(|bytes| {
            let body = heartwood_p2p_wire::attestation::decode(bytes).unwrap().body;
            (0..=255)
                .find(|index| address(*index) == Address::from_bytes(body.validator))
                .unwrap()
        })
        .collect()
}

fn is_unseated(index: u8) -> bool {
    index >= FIRST_UNSEATED
}

/// The reply as it was before the unseated reservation: seated first, then the highest rounds,
/// then by address, at most `limit`.
fn reference(objects: &[(u8, u32, Vec<u8>)], seated: &[Address], limit: usize) -> Vec<Vec<u8>> {
    let mut all: Vec<&(u8, u32, Vec<u8>)> = objects.iter().collect();
    all.sort_by_key(|(validator, round, _)| {
        (
            !seated.contains(&address(*validator)),
            std::cmp::Reverse(*round),
            address(*validator),
        )
    });
    all.into_iter()
        .take(limit)
        .map(|(_, _, bytes)| bytes.clone())
        .collect()
}

#[test]
fn a_full_reply_reserves_slots_for_the_unseated_and_rotates_what_it_leaves_out() {
    let chain = full_chain(2);
    let objects = population(&chain, |_| 2);
    let seated = chain.seated();
    let limit = reply_limit(&chain);
    assert_eq!(limit, 53);
    let first = store_of(1, &chain, &objects);
    let second = store_of(2, &chain, &objects);
    let reply = first.objects(&chain, &seated, limit);
    assert_eq!(reply.len(), 53, "the total stays at the seats");
    // The reply before the reservation held no unseated attestation at all.
    let before = reference(&objects, &seated, limit);
    assert!(named(&before).iter().all(|n| !is_unseated(*n)));
    let names = named(&reply);
    let reserved = usize::from(UNSEATED).min(UNSEATED_RESERVE);
    assert_eq!(names.iter().filter(|n| is_unseated(**n)).count(), reserved);
    assert_eq!(reserved, 16);
    let dropped =
        |names: &[u8]| -> Vec<u8> { (0..SEATED).filter(|n| !names.contains(n)).collect() };
    assert_eq!(dropped(&names).len(), reserved);
    // Another node leaves out other seated validators and offers other unseated ones.
    let other = named(&second.objects(&chain, &seated, limit));
    assert_ne!(dropped(&names), dropped(&other), "two node ids");
    assert_ne!(
        names
            .iter()
            .filter(|n| is_unseated(**n))
            .collect::<Vec<_>>(),
        other
            .iter()
            .filter(|n| is_unseated(**n))
            .collect::<Vec<_>>(),
    );
    // The same node a round later does the same.
    let later = full_chain(3);
    let again = named(&first.objects(&later, &later.seated(), limit));
    assert_eq!(again.len(), 53);
    assert_ne!(dropped(&names), dropped(&again), "two rounds");
    // A reply is the same each time it is asked for.
    assert_eq!(reply, first.objects(&chain, &seated, limit));
    // Over the rounds that attestations of one round count in, and the rotation of the node's
    // rounds after, every unseated validator is offered.
    let offered: Vec<u8> = (2..8)
        .flat_map(|round| {
            let at = full_chain(round);
            let one = at.seated();
            // The attestations of round 2 count in rounds 2 and 3 only, so the later rounds are
            // asked of stores that hold attestations of their own round.
            let held = population(&at, |_| round);
            named(&store_of(1, &at, &held).objects(&at, &one, limit))
        })
        .filter(|n| is_unseated(*n))
        .collect();
    for index in FIRST_UNSEATED..FIRST_UNSEATED + UNSEATED {
        assert!(
            offered.contains(&index),
            "validator {index} is never offered"
        );
    }
}

#[test]
fn stores_keyed_by_two_node_ids_choose_other_attestations_in_the_same_round() {
    use heartwood_p2p::node_id::NodeId;
    let chain = full_chain(2);
    let objects = population(&chain, |_| 2);
    let seated = chain.seated();
    // The key a node gives its store: the id of its transport key.
    let keyed = |index: u8| {
        let store = AttestationStore::keyed(NodeId::of(&seed(index, 3).public_key()).0);
        for (_, _, bytes) in &objects {
            assert!(store.offer(&chain, bytes).is_ok());
        }
        named(&store.objects(&chain, &seated, 53))
    };
    // Five nodes, each keyed by its own id, serve the same attestations in the same round.
    let nodes: Vec<Vec<u8>> = (50..55).map(|index| keyed(index * 2)).collect();
    let unseated = |names: &[u8]| -> Vec<u8> {
        let mut found: Vec<u8> = names.iter().copied().filter(|n| is_unseated(*n)).collect();
        found.sort_unstable();
        found
    };
    let dropped =
        |names: &[u8]| -> Vec<u8> { (0..SEATED).filter(|n| !names.contains(n)).collect() };
    let pairs = || (0..nodes.len()).flat_map(|a| ((a + 1)..nodes.len()).map(move |b| (a, b)));
    for names in &nodes {
        assert_eq!(names.len(), 53);
    }
    for (a, b) in pairs() {
        assert_ne!(
            dropped(&nodes[a]),
            dropped(&nodes[b]),
            "nodes {a} and {b}: seated left out"
        );
    }
    // Which sixteen of 24 unseated a node offers: two nodes may agree by chance, not all of them.
    let offers: Vec<Vec<u8>> = nodes.iter().map(|names| unseated(names)).collect();
    assert!(
        pairs().any(|(a, b)| offers[a] != offers[b]),
        "the unseated chosen"
    );
    assert!(offers.iter().any(|offer| *offer != offers[0]));
}

#[test]
fn one_node_id_with_other_secrets_chooses_other_attestations() {
    let chain = full_chain(2);
    let objects = population(&chain, |_| 2);
    let seated = chain.seated();
    let serve = |secret: u8| {
        let store = AttestationStore::keyed_with_secret([9; 32], [secret; 32]);
        for (_, _, bytes) in &objects {
            assert!(store.offer(&chain, bytes).is_ok());
        }
        named(&store.objects(&chain, &seated, 53))
    };
    let replies: Vec<Vec<u8>> = (1..=5).map(serve).collect();
    assert_eq!(replies[0], serve(1), "one secret, one choice");
    let dropped =
        |names: &[u8]| -> Vec<u8> { (0..SEATED).filter(|n| !names.contains(n)).collect() };
    for a in 0..replies.len() {
        for b in (a + 1)..replies.len() {
            assert_ne!(
                dropped(&replies[a]),
                dropped(&replies[b]),
                "secrets {a} and {b}"
            );
        }
    }
    let offers = |names: &[u8]| -> Vec<u8> {
        let mut found: Vec<u8> = names.iter().copied().filter(|n| is_unseated(*n)).collect();
        found.sort_unstable();
        found
    };
    assert!(
        replies
            .iter()
            .any(|names| offers(names) != offers(&replies[0]))
    );
    // And the same secret with another node id differs from the first.
    let other = AttestationStore::keyed_with_secret([8; 32], [1; 32]);
    for (_, _, bytes) in &objects {
        assert!(other.offer(&chain, bytes).is_ok());
    }
    assert_ne!(
        dropped(&named(&other.objects(&chain, &seated, 53))),
        dropped(&replies[0])
    );
}

/// The validators of a crowded network: 53 seated, and forty registered and not seated (60 to
/// 99).
const CROWD: u8 = 40;

fn crowded_chain(round: u32) -> KeyedChain {
    start();
    (FIRST_UNSEATED..FIRST_UNSEATED + CROWD).fold(
        KeyedChain::in_round(round).with_seated(0..SEATED),
        |chain, index| chain.with_key(address(index), 1, seed(index, 0).public_key()),
    )
}

#[test]
fn a_hosted_entrant_is_offered_first_whatever_ground_unseated_attestations_are_held() {
    let secret = [3; 32];
    let node = [6; 32];
    for round in [2_u32, 3] {
        let chain = crowded_chain(round);
        let seated = chain.seated();
        // The rank the node's key gives each candidate in this round: the Sybils are the thirty
        // nine that rank first, the entrant is the one that ranks last of the forty.
        let probe = AttestationStore::keyed_with_secret(node, secret);
        let mut ranked: Vec<u8> = (FIRST_UNSEATED..FIRST_UNSEATED + CROWD).collect();
        ranked.sort_by_key(|index| probe.rank(&address(*index), u64::from(round)));
        let sybils = ranked[..usize::from(CROWD) - 1].to_vec();
        let entrant = ranked[usize::from(CROWD) - 1];
        let fill = |store: &AttestationStore, hosted: bool| {
            for validator in 0..SEATED {
                let bytes = object(&chain, validator, 2, "1");
                assert!(store.offer(&chain, &bytes).is_ok());
            }
            for validator in &sybils {
                let bytes = object(&chain, *validator, 2, "1");
                assert!(store.offer(&chain, &bytes).is_ok());
            }
            let bytes = object(&chain, entrant, 2, "1");
            let found = if hosted {
                store.offer_local(&chain, &bytes)
            } else {
                store.offer_kept(&chain, &bytes)
            };
            assert!(found.is_ok());
        };
        // Learned from a peer, the entrant loses the lottery to the ground addresses.
        let relayed = AttestationStore::keyed_with_secret(node, secret);
        fill(&relayed, false);
        let reply = named(&relayed.objects(&chain, &seated, 53));
        assert_eq!(reply.len(), 53);
        assert!(
            !reply.contains(&entrant),
            "round {round}: not offered by rank"
        );
        assert_eq!(reply.iter().filter(|n| is_unseated(**n)).count(), 16);
        // Posted over the node's own link, it is offered, and the other fifteen slots follow rank.
        let hosted = AttestationStore::keyed_with_secret(node, secret);
        fill(&hosted, true);
        let reply = named(&hosted.objects(&chain, &seated, 53));
        assert_eq!(reply.len(), 53);
        assert!(
            reply.contains(&entrant),
            "round {round}: hosted entrant offered"
        );
        for sybil in &sybils[..15] {
            assert!(
                reply.contains(sybil),
                "round {round}: rank still fills the rest"
            );
        }
        assert_eq!(reply.iter().filter(|n| is_unseated(**n)).count(), 16);
    }
}

#[test]
fn the_seated_attestations_of_the_lowest_rounds_give_way_first() {
    let chain = full_chain(2);
    // Validators 10 to 13 attested a round ago: those are the first the full reply leaves out (it
    // leaves out sixteen seated ones for the unseated).
    let objects = population(
        &chain,
        |validator| if (10..14).contains(&validator) { 1 } else { 2 },
    );
    let reply = named(&store_of(7, &chain, &objects).objects(&chain, &chain.seated(), 53));
    assert_eq!(reply.len(), 53);
    for index in 10..14 {
        assert!(!reply.contains(&index), "validator {index} is kept");
    }
    assert_eq!(reply.iter().filter(|n| is_unseated(**n)).count(), 16);
}

#[test]
fn without_unseated_attestations_or_with_room_the_reply_is_what_it_was() {
    let chain = full_chain(2);
    let seated = chain.seated();
    let all = population(&chain, |validator| 2 - u32::from(validator % 3 == 0));
    // No unseated: 53 seated, and 54 seated of which one cannot be carried.
    let seated_only: Vec<_> = all
        .iter()
        .filter(|(v, _, _)| !is_unseated(*v))
        .cloned()
        .collect();
    for node in [1, 2, 3] {
        let store = store_of(node, &chain, &seated_only);
        assert_eq!(
            store.objects(&chain, &seated, 53),
            reference(&seated_only, &seated, 53),
            "node {node}, 53 seated"
        );
        assert_eq!(
            store.objects(&chain, &seated, 52),
            reference(&seated_only, &seated, 52),
            "node {node}, one more than the reply holds"
        );
    }
    // The same with a secret in the key, and with the validators marked as hosted here.
    for secret in [1, 2] {
        let store = AttestationStore::keyed_with_secret([4; 32], [secret; 32]);
        for (_, _, bytes) in &seated_only {
            assert!(store.offer_local(&chain, bytes).is_ok());
        }
        assert_eq!(
            store.objects(&chain, &seated, 53),
            reference(&seated_only, &seated, 53),
            "secret {secret}"
        );
    }
    // 29 seated and 24 unseated: all 53, seated first, then by round and address.
    let room = SEATED - UNSEATED;
    let fits: Vec<_> = all
        .iter()
        .filter(|(v, _, _)| *v < room || is_unseated(*v))
        .cloned()
        .collect();
    assert_eq!(fits.len(), 53);
    for node in [1, 2] {
        let reply = store_of(node, &chain, &fits).objects(&chain, &seated, 53);
        assert_eq!(reply.len(), 53);
        assert_eq!(reply, reference(&fits, &seated, 53), "node {node}");
    }
    // A reply that cannot reserve (fewer than eight slots) is what it was.
    let store = store_of(1, &chain, &all);
    assert_eq!(
        store.objects(&chain, &seated, 7),
        reference(&all, &seated, 7)
    );
}

/// The seats a reply keeps for the unseated at `limit`: a third of the reply and sixteen, none
/// under eight.
fn cap_of(limit: usize) -> usize {
    match limit {
        0..=7 => 0,
        _ => 16.min(limit / 3),
    }
}

#[test]
fn the_places_for_the_unseated_follow_the_limit_and_the_number_held() {
    let chain = crowded_chain(2);
    let seated = chain.seated();
    for held in [0_u8, 1, 7, 16, 17, 40] {
        let objects: Vec<_> = (0..SEATED)
            .chain(FIRST_UNSEATED..FIRST_UNSEATED + held)
            .map(|validator| (validator, 2, object(&chain, validator, 2, "1")))
            .collect();
        let store = store_of(3, &chain, &objects);
        let held = usize::from(held);
        for limit in [0_usize, 7, 8, 24, 53, 100] {
            let reply = named(&store.objects(&chain, &seated, limit));
            let case = format!("limit {limit}, {held} unseated held");
            let total = usize::from(SEATED) + held;
            assert_eq!(reply.len(), limit.min(total), "{case}");
            let unseated = reply.iter().filter(|n| is_unseated(**n)).count();
            if total <= limit {
                assert_eq!(unseated, held, "{case}: room for all");
                continue;
            }
            // A reply that cannot carry everything keeps min(held, cap) places for the unseated,
            // and the seated ones that are left take the rest.
            let kept = held.min(cap_of(limit));
            let room = limit.saturating_sub(usize::from(SEATED));
            assert_eq!(unseated, kept.max(room).min(held), "{case}: unseated");
            assert_eq!(reply.len() - unseated, limit - unseated, "{case}: seated");
            if limit == 53 {
                // What the forging gate counts through one peer: seated attestations, 27 needed.
                assert!(reply.len() - unseated >= 37, "{case}: the gate's count");
            }
        }
    }
}

#[test]
fn the_reader_takes_any_mix_up_to_the_limit() {
    // A reader has no rule on the mix: a reply of the earlier four unseated places and one of the
    // sixteen both read whole, with nothing ignored or refused.
    let chain = crowded_chain(2);
    let seated = chain.seated();
    let limit = reply_limit(&chain);
    for held in [4_u8, 16] {
        let objects: Vec<_> = (0..SEATED)
            .chain(FIRST_UNSEATED..FIRST_UNSEATED + 40)
            .map(|validator| (validator, 2, object(&chain, validator, 2, "1")))
            .collect();
        let store = store_of(5, &chain, &objects);
        let reply = store.objects(&chain, &seated, limit);
        // Cut the reply to `held` unseated by hand: the earlier node's composition.
        let names = named(&reply);
        let mut cut = Vec::new();
        let mut unseated = 0;
        for (bytes, name) in reply.iter().zip(&names) {
            if is_unseated(*name) {
                unseated += 1;
                if unseated > usize::from(held) {
                    continue;
                }
            }
            cut.push(bytes.clone());
        }
        // Fill up to the limit with seated objects the reply left out.
        for validator in 0..SEATED {
            if cut.len() == limit {
                break;
            }
            if !names.contains(&validator) {
                cut.push(object(&chain, validator, 2, "1"));
            }
        }
        assert_eq!(cut.len(), limit);
        let read = verified(&chain, &AttestationStore::new(), &cut);
        assert_eq!(read.ignored, 0, "{held} unseated");
        assert_eq!(read.malformed, 0, "{held} unseated");
        assert_eq!(read.verified.len(), limit, "{held} unseated");
    }
}

#[test]
fn a_reply_never_exceeds_its_limit_and_costs_at_most_that_many_signature_checks() {
    let chain = full_chain(2);
    let objects = population(&chain, |_| 2);
    let seated = chain.seated();
    let store = store_of(5, &chain, &objects);
    mldsa::reset_sampling();
    for limit in [0, 1, 7, 8, 9, 16, 40, 52, 53, 54, 100] {
        let reply = store.objects(&chain, &seated, limit);
        assert!(reply.len() <= limit, "limit {limit}");
        assert_eq!(reply.len(), limit.min(objects.len()), "limit {limit}");
        // The reply names each validator once, and the unseated never exceed their reservation
        // while seated ones are left out for them.
        let names = named(&reply);
        let mut once = names.clone();
        once.sort_unstable();
        once.dedup();
        assert_eq!(once.len(), names.len(), "limit {limit}");
        let unseated = names.iter().filter(|n| is_unseated(**n)).count();
        assert!(unseated <= UNSEATED_RESERVE.max(limit.saturating_sub(usize::from(SEATED))));
        // A receiver reads the first `reply_limit` objects: all of them, so no more than that
        // many signatures are checked, and each by the verifier of the node's own state.
        let receiver = AttestationStore::new();
        mldsa::reset_call_counts();
        let read = verified(&chain, &receiver, &reply);
        let looked_at = reply.len().min(reply_limit(&chain));
        // The signature checks counted at the verifier: one per object read, never more than the
        // limit of the reply.
        let checks = usize::try_from(mldsa::call_counts().dispatch_authoritative).unwrap();
        assert_eq!(checks, looked_at, "limit {limit}: signature checks");
        assert!(checks <= limit, "limit {limit}: signature checks");
        assert_eq!(read.ignored, reply.len() - looked_at, "limit {limit}");
        assert_eq!(read.malformed, 0, "limit {limit}");
        assert_eq!(read.verified.len(), looked_at, "limit {limit}");
        assert!(read.fresh.len() <= looked_at, "limit {limit}");
    }
    assert_eq!(mldsa::accepted_transactions(), 0);
}

#[test]
fn a_receiver_that_reads_a_status_as_before_accepts_the_new_reply() {
    use heartwood_crypto::blocks::{decode_header, encode_header};
    use heartwood_p2p_wire::codecs::peer::{
        StatusReply, get_status_decode_response, get_status_encode_response,
    };
    let chain = full_chain(2);
    let objects = population(&chain, |_| 2);
    let store = store_of(9, &chain, &objects);
    let seats = reply_limit(&chain);
    let reply = store.objects(&chain, &chain.seated(), seats);
    let header = encode_header(&chain.last_block().header).unwrap();
    let bytes = get_status_encode_response(&StatusReply {
        header: header.clone(),
        attestations: reply.clone(),
    });
    // The reading of the receiver: the codec, then at most `seats` objects, each a well-formed
    // attestation, then the header.
    let decoded = get_status_decode_response(&bytes).unwrap();
    assert_eq!(decoded.attestations, reply);
    assert!(decoded.attestations.len() <= seats);
    assert!(
        decoded
            .attestations
            .iter()
            .all(|object| heartwood_p2p_wire::attestation::decode(object).is_ok())
    );
    assert!(decode_header(&decoded.header, |version, _| version == 1, true).is_ok());
    // And it takes the unseated ones into its record.
    let receiver = AttestationStore::new();
    let read = verified(&chain, &receiver, &decoded.attestations);
    assert_eq!(read.verified.len(), seats);
    assert_eq!(
        read.verified
            .iter()
            .filter(|found| (FIRST_UNSEATED..FIRST_UNSEATED + UNSEATED)
                .any(|index| address(index) == found.validator))
            .count(),
        16
    );
}

/// The scenario records of class I11: the chain is the development chain after block 56, which the
/// node answers with the consensus keys of its validators; the node's round is the record's.
#[test]
fn the_acceptance_records_of_the_vectors() {
    start();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/id");
    let fixtures: Value =
        serde_json::from_str(&fs::read_to_string(root.join("fixtures/signatures.json")).unwrap())
            .unwrap();
    let key = |label: &str| -> AnyPublicKey {
        let text = fixtures["keys"][label]
            .as_str()
            .unwrap_or_else(|| panic!("{label}"));
        AnyPublicKey::from_bytes(SchemeId::MlDsa65, &hex::decode(text).unwrap()).unwrap()
    };
    let records: Vec<Value> = fs::read_to_string(root.join("I11.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|record: &Value| record["op"] == "attestation_accept")
        .collect();
    assert_eq!(records.len(), 8);
    for record in records {
        let input = &record["input"];
        let node_round = u32::try_from(input["node_round"].as_u64().unwrap()).unwrap();
        // The chain: the fake's genesis hash is not the vectors'; the registered validators are the
        // 53 of the development chain, each with its consensus key.
        let mut chain = KeyedChain::in_round(node_round);
        for index in 0..53 {
            let account = Address::from_public_key(&key(&format!("dev/val/{index}/account")));
            chain = chain.with_key(account, 1, key(&format!("dev/val/{index}/consensus")));
        }
        let object = hex::decode(input["object"].as_str().unwrap()).unwrap();
        // The vectors sign under the development chain's genesis hash; the fake chain's differs, so
        // judge the object against a chain whose identity is the vectors'.
        let judged = judge_with_vector_identity(&chain, &object);
        let expected = record["output"]["outcome"].as_str().unwrap();
        assert_eq!(
            judged.is_ok(),
            expected == "counted",
            "{}: {judged:?}",
            record["note"]
        );
    }
}

/// `chain` with the identity of the vectors' development chain (id 27668 and its genesis hash).
fn judge_with_vector_identity(chain: &KeyedChain, object: &[u8]) -> Result<Verified, Ignored> {
    use attestation_support::WithIdentity;
    let genesis = "4d207400b1cf522fcaab1a76275b706839729266d07457e1b69cd7664be1b537";
    let identity = heartwood_primitives::ChainIdentity {
        chain_id: 27_668,
        genesis_hash: <[u8; 32]>::try_from(hex::decode(genesis).unwrap().as_slice()).unwrap(),
        hrp: heartwood_primitives::Hrp::Tice,
    };
    let view = WithIdentity::new(chain, identity);
    AttestationStore::new().offer(&view, object)
}

/// The activation of the tests' tag, by a stand-in for the online record's grammar.
fn tag_of(text: &str) -> Option<(u32, u16)> {
    text.ends_with("+at.36000.3").then_some((36_000, 3))
}

#[test]
fn only_a_seats_own_verified_attestation_reaches_the_record_of_announced_activations() {
    use heartwood_p2p::activation_record::{ActivationRecord, AnnouncingOnline, Attested};
    use std::sync::Arc;

    let held = chain(2).with_key(address(20), 1, seed(20, 0).public_key());
    let chain: Arc<KeyedChain> = Arc::new(held);
    let activations = Arc::new(ActivationRecord::new());
    let online = Arc::new(Recorded::default());
    let sink = AnnouncingOnline {
        online: online.clone(),
        record: Arc::clone(&activations),
        chain: chain.clone(),
        activation_of: tag_of,
    };
    let text = "0.3.0+at.36000.3";
    let store = AttestationStore::new();
    // A valid signature under a key that is not the validator's: refused, nothing noted.
    let forged = attest(&chain.identity(), address(2), 2, text, seed_bytes(4, 0));
    assert_eq!(
        accept_posted(chain.as_ref(), &store, &sink, &forged),
        Err(Ignored::BadSignature)
    );
    assert_eq!(activations.attested(&address(2)), None);
    // A registered validator that holds no seat is online, and counts for nothing.
    let unseated = object(&chain, 20, 2, text);
    accept_posted(chain.as_ref(), &store, &sink, &unseated).unwrap();
    assert_eq!(activations.attested(&address(20)), None);
    assert!(activations.announced(chain.as_ref()).is_empty());
    // One peer's status reply that carries the ten seats' own attestations: all ten count.
    let objects: Vec<Vec<u8>> = (0..10).map(|n| object(&chain, n, 2, text)).collect();
    let verdicts = verified(chain.as_ref(), &store, &objects);
    for found in &verdicts.fresh {
        record(&sink, found);
    }
    let announced = activations.announced(chain.as_ref());
    assert_eq!(
        announced
            .iter()
            .map(|a| (a.height, a.protocol_version, a.seats, a.of))
            .collect::<Vec<_>>(),
        [(36_000, 3, 10, 53)]
    );
    assert_eq!(online.0.lock().unwrap().len(), 11);
    // The previous round's object presented again is not the newest: nothing changes.
    let older = object(&chain, 1, 1, "0.3.0");
    assert_eq!(
        store
            .offer_kept(chain.as_ref(), &older)
            .map(|(_, kept)| kept),
        Ok(false)
    );
    assert_eq!(
        activations.attested(&address(1)),
        Some(Attested {
            round: 2,
            activation: Some((36_000, 3))
        })
    );
}

/// The keeper is given the record's snapshots in the order the record changed, however many
/// threads change it: a slow write of an older snapshot never lands after a newer one.
#[test]
fn the_record_of_announced_activations_is_kept_in_the_order_it_changes() {
    use heartwood_p2p::activation_record::{ActivationRecord, AnnouncingOnline};
    use std::sync::Arc;
    use std::time::Duration;

    const ROUNDS: u32 = 40;
    let chain: Arc<KeyedChain> = Arc::new(chain(2));
    // What the keeper was given, by the sum of the rounds the snapshot holds: it only grows.
    let seen = Arc::new(Mutex::new(Vec::<u32>::new()));
    let keeper = {
        let seen = Arc::clone(&seen);
        Box::new(move |kept: &heartwood_p2p::activation_record::Kept| {
            let total = kept.attested.iter().map(|(_, word)| word.round).sum();
            std::thread::sleep(Duration::from_micros(200));
            seen.lock().unwrap().push(total);
        })
    };
    let activations = Arc::new(ActivationRecord::new().kept(keeper));
    let sink = AnnouncingOnline {
        online: Arc::new(Recorded::default()),
        record: Arc::clone(&activations),
        chain: chain.clone(),
        activation_of: tag_of,
    };
    std::thread::scope(|scope| {
        for validator in 0..8 {
            let sink = &sink;
            scope.spawn(move || {
                for round in 1..=ROUNDS {
                    sink.set_version(address(validator), round, "0.3.0+at.36000.3".to_owned());
                }
            });
        }
    });
    let seen = seen.lock().unwrap();
    assert!(seen.windows(2).all(|pair| pair[0] <= pair[1]), "{seen:?}");
    assert_eq!(seen.last().copied(), Some(8 * ROUNDS));
}
