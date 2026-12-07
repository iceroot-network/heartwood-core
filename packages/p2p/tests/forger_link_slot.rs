//! The admission of a forger link on a chain whose rounds are counted by slot: round numbers can
//! skip, so the block after the tip can open a round two or more numbers past the tip's, and a key
//! carried by the tip's block is due only there. The link is admitted with the key active for the
//! node's round, or with a key pending for the round a following block opens, however far on. By
//! height the window stays the node's round and the next.
//!
//! Every key is a valid key of the validator and nothing is altered; a key that no validator
//! registered is a valid key too.

#![cfg(all(feature = "node", feature = "difftest"))]

mod attestation_support;

use attestation_support::{KeyedChain, address, seed};
use heartwood_p2p::attestation::node_round;
use heartwood_p2p::handshake::{ChainKeys, RegisteredKeys};
use heartwood_p2p::node_id::NodeId;
use heartwood_p2p::server::forger_link::{Admission, Refusal};
use heartwood_primitives::mldsa::{self, AnyPublicKey};

fn start() {
    mldsa::selftest::run().expect("the start-up self-test passes");
}

fn key(index: u8, role: u8) -> AnyPublicKey {
    seed(index, role).public_key()
}

/// Validator 0 seated with its first key from round 1 and a second key that is the one for round
/// `from`.
fn with_second_key(chain: KeyedChain, from: u32) -> KeyedChain {
    chain
        .with_seated([0, 2])
        .with_key(address(0), from, key(0, 1))
}

fn admit(chain: &KeyedChain, key: &AnyPublicKey) -> Result<(bool, u32), Refusal> {
    Admission::new()
        .admit(chain, Vec::new, NodeId::of(key), true)
        .map(|link| (link.active, link.round))
}

#[test]
fn by_slot_a_key_pending_across_an_empty_round_is_admitted_as_pending() {
    start();
    // The tip is in round 2. The second key is carried by the tip's block, the last of round 2, so
    // it is due only in round 4 (round 3 stayed empty): the block after the tip, in round 4,
    // is signed with it.
    let chain = with_second_key(KeyedChain::by_slot_at(100), 4);
    assert_eq!(node_round(&chain), 2);
    assert_eq!(admit(&chain, &key(0, 0)), Ok((true, 2)));
    assert_eq!(admit(&chain, &key(0, 1)), Ok((false, 2)));
    // The same key one round further on is not yet asked of the node.
    let chain = with_second_key(KeyedChain::by_slot_at(100), 5);
    assert_eq!(admit(&chain, &key(0, 1)), Err(Refusal::UnknownKey));
}

#[test]
fn by_slot_a_key_pending_for_the_next_round_is_admitted_and_a_stranger_is_not() {
    start();
    let chain = with_second_key(KeyedChain::by_slot_at(100), 3);
    assert_eq!(admit(&chain, &key(0, 1)), Ok((false, 2)));
    assert_eq!(admit(&chain, &key(100, 0)), Err(Refusal::UnknownKey));
}

#[test]
fn by_height_the_window_is_still_the_round_and_the_next() {
    start();
    // 53 seats: the tip at height 54 is in round 2 by height.
    let chain = with_second_key(KeyedChain::at(54), 4);
    assert_eq!(node_round(&chain), 2);
    assert_eq!(admit(&chain, &key(0, 1)), Err(Refusal::UnknownKey));
    let chain = with_second_key(KeyedChain::at(54), 3);
    assert_eq!(admit(&chain, &key(0, 1)), Ok((false, 2)));
}

#[test]
fn the_link_is_judged_again_with_the_same_window() {
    start();
    let chain = with_second_key(KeyedChain::by_slot_at(100), 4);
    let link = Admission::new()
        .admit(&chain, Vec::new, NodeId::of(&key(0, 1)), true)
        .unwrap();
    let again = Admission::new().recheck(&chain, &link).unwrap();
    assert!(!again.active);
    let late = with_second_key(KeyedChain::by_slot_at(100), 6);
    assert_eq!(
        Admission::new().recheck(&late, &link).unwrap_err(),
        Refusal::NotInForce
    );
    // The hello of a forger link names the same keys.
    let keys = ChainKeys(&chain).link_keys(&address(0));
    assert!(keys.contains(&key(0, 0)) && keys.contains(&key(0, 1)));
}
