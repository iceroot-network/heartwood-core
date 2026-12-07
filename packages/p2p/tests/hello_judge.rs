//! The hello of a node over the chain it holds: the hello it states, and the judgement of a peer's
//! hello and validator claim against the chain's registrations (`docs/spec/wire.md`, "The hello"
//! and "Validator check"). Every hello here is a well-formed one with values the node refuses;
//! no byte of a hello is cut or changed.

#![cfg(all(feature = "node", feature = "difftest"))]

mod attestation_support;

use attestation_support::{KeyedChain, address, devnet, height_of_round, seed};
use heartwood_p2p::handshake::{HelloIdentity, HelloRefusal, JudgeError, LinkKind, judge_hello};
use heartwood_p2p::node_id::NodeId;
use heartwood_p2p::testing::server::FakeChain;
use heartwood_p2p::view::ChainView;
use heartwood_p2p_wire::hello::{self, Hello};
use heartwood_primitives::mldsa::AnyPublicKey;
use serde_json::json;

/// The node key number `n`; an even seed index, so that two numbers never give one seed (the
/// support's seeds drop the lowest bit of the index).
fn key(n: u8) -> AnyPublicKey {
    seed(n.wrapping_mul(2), 3).public_key()
}

fn identity_of(key: &AnyPublicKey) -> HelloIdentity {
    HelloIdentity::new(NodeId::of(key), 27_668, "0.4.2")
}

/// The hello of the node `key` over `chain`, as bytes.
fn hello_of(chain: &dyn ChainView, key: &AnyPublicKey) -> Hello {
    identity_of(key).local(chain).expect("a hello").hello
}

fn judge(
    chain: &dyn ChainView,
    hello: &Hello,
    authenticated: &AnyPublicKey,
    kind: LinkKind,
) -> Result<(), JudgeError> {
    let bytes = hello::encode(hello).unwrap();
    let ours = identity_of(&key(1));
    judge_hello(&ours, chain, &bytes, NodeId::of(authenticated), kind).map(|_| ())
}

#[test]
fn a_node_states_the_chain_it_holds_and_its_own_id() {
    let chain = KeyedChain::at(10);
    let hello = hello_of(&chain, &key(1));
    let identity = chain.identity();
    assert_eq!(hello.chain_id, identity.chain_id);
    assert_eq!(hello.genesis_hash, identity.genesis_hash);
    assert_eq!(hello.node_id, NodeId::of(&key(1)).0);
    // No milestone sets a protocol version and none is scheduled: version 1, nothing announced.
    assert_eq!(
        (hello.protocol_version, hello.next, hello.validator),
        (1, None, None)
    );
    assert_eq!(
        (hello.p2p_port, hello.api_port, hello.indexer_port),
        (27_668, 0, 0)
    );
    assert_eq!(hello.version, "0.4.2");
}

#[test]
fn the_protocol_version_is_the_latest_entry_at_or_below_the_tip_and_the_next_the_first_above() {
    let (_, network) = devnet();
    let entries = json!({"milestones": [
        {"height": 1, "activeValidators": 53, "blockTime": 8, "protocolVersion": 1},
        {"height": 1000, "protocolVersion": 2},
        {"height": 2000, "blockTime": 7},
        {"height": 3000, "protocolVersion": 3},
    ]});
    let milestones =
        || heartwood_crypto::Milestones::load(&entries.to_string(), network.hrp).unwrap();
    let at = |height| FakeChain::at(height, milestones(), network.clone()).unwrap();
    let states = |height| {
        let hello = hello_of(&at(height), &key(1));
        (hello.protocol_version, hello.next)
    };
    assert_eq!(states(10), (1, Some((1000, 2))));
    assert_eq!(states(999), (1, Some((1000, 2))));
    assert_eq!(states(1000), (2, Some((3000, 3))));
    // An entry that sets no version (height 2000) is passed over: version 2 holds on.
    assert_eq!(states(2500), (2, Some((3000, 3))));
    assert_eq!(states(3000), (3, None));
}

#[test]
fn a_node_without_a_genesis_hash_states_no_hello() {
    let (milestones, mut network) = devnet();
    network.genesis_hash = None;
    let chain = FakeChain::at(10, milestones, network).unwrap();
    assert!(identity_of(&key(1)).local(&chain).is_none());
}

#[test]
fn a_version_outside_the_layout_states_no_hello() {
    let chain = KeyedChain::at(10);
    for version in ["", &"v".repeat(33), "caf\u{e9}"] {
        let identity = HelloIdentity::new(NodeId::of(&key(1)), 1, version);
        assert!(identity.local(&chain).is_none(), "{version:?}");
    }
}

#[test]
fn a_peer_of_the_same_chain_with_its_own_key_is_accepted() {
    let chain = KeyedChain::at(10);
    let hello = hello_of(&chain, &key(2));
    assert_eq!(judge(&chain, &hello, &key(2), LinkKind::Peer), Ok(()));
}

#[test]
fn each_value_that_differs_is_refused_with_its_code() {
    let chain = KeyedChain::at(10);
    let good = hello_of(&chain, &key(2));
    let refused = |change: &dyn Fn(&mut Hello)| {
        let mut hello = good.clone();
        change(&mut hello);
        judge(&chain, &hello, &key(2), LinkKind::Peer)
    };
    assert_eq!(
        refused(&|h| h.chain_id += 1),
        Err(JudgeError::Refused(HelloRefusal::ChainId))
    );
    assert_eq!(
        refused(&|h| h.genesis_hash[0] ^= 1),
        Err(JudgeError::Refused(HelloRefusal::Genesis))
    );
    assert_eq!(
        refused(&|h| h.protocol_version = 2),
        Err(JudgeError::Refused(HelloRefusal::IncompatibleProtocol))
    );
    // A hello that names another node's id than the key the transport authenticated.
    assert_eq!(
        refused(&|h| h.node_id = NodeId::of(&key(9)).0),
        Err(JudgeError::Refused(HelloRefusal::NodeId))
    );
}

#[test]
fn a_hello_that_does_not_parse_is_bad_hello() {
    let chain = KeyedChain::at(10);
    let ours = identity_of(&key(1));
    // A hello with no bytes at all is the dialer that sends none.
    let judged = judge_hello(&ours, &chain, &[], NodeId::of(&key(2)), LinkKind::Peer);
    assert_eq!(
        judged.map(|_| ()),
        Err(JudgeError::Refused(HelloRefusal::BadHello))
    );
}

#[test]
fn a_node_that_cannot_state_its_hello_judges_none() {
    let (milestones, mut network) = devnet();
    network.genesis_hash = None;
    let chain = FakeChain::at(10, milestones, network).unwrap();
    let hello = hello::encode(&hello_of(&KeyedChain::at(10), &key(2))).unwrap();
    let ours = identity_of(&key(1));
    let judged = judge_hello(&ours, &chain, &hello, NodeId::of(&key(2)), LinkKind::Peer);
    assert_eq!(judged.map(|_| ()), Err(JudgeError::NoChain));
}

#[test]
fn a_peer_that_claims_a_validator_presents_a_node_key_the_validator_registered() {
    let validator = address(1);
    let chain = KeyedChain::at(10).with_node_key(validator, key(2));
    let claim = |key: &AnyPublicKey| Hello {
        validator: Some(*validator.as_bytes()),
        ..hello_of(&chain, key)
    };
    // Its registered node key: accepted. Another valid key: refused.
    assert_eq!(
        judge(&chain, &claim(&key(2)), &key(2), LinkKind::Peer),
        Ok(())
    );
    assert_eq!(
        judge(&chain, &claim(&key(3)), &key(3), LinkKind::Peer),
        Err(JudgeError::Refused(HelloRefusal::ValidatorKey))
    );
    // A validator the chain does not know has no key to match.
    let stranger = Hello {
        validator: Some([0xee; 32]),
        ..hello_of(&chain, &key(2))
    };
    assert_eq!(
        judge(&chain, &stranger, &key(2), LinkKind::Peer),
        Err(JudgeError::Refused(HelloRefusal::ValidatorKey))
    );
    // A peer that claims no validator is not asked for a registered key.
    let plain = hello_of(&chain, &key(3));
    assert_eq!(judge(&chain, &plain, &key(3), LinkKind::Peer), Ok(()));
}

#[test]
fn a_forger_link_presents_the_consensus_key_active_for_the_round_or_pending_for_the_next() {
    let validator = address(1);
    let round = 5;
    let (active, pending, old) = (seed(1, 0).public_key(), key(7), key(8));
    let chain = KeyedChain::in_round(round)
        .with_seated([1])
        .with_key(validator, 2, old.clone())
        .with_key(validator, round, active.clone())
        .with_key(validator, round + 1, pending.clone());
    assert_eq!(height_of_round(round), 213);
    let claim = |key: &AnyPublicKey| Hello {
        validator: Some(*validator.as_bytes()),
        ..hello_of(&chain, key)
    };
    let link = |key: &AnyPublicKey| judge(&chain, &claim(key), key, LinkKind::ForgerLink);
    assert_eq!(link(&active), Ok(()));
    assert_eq!(link(&pending), Ok(()));
    // A key the round replaced is no link's key, and a node key is none either.
    assert_eq!(
        link(&old),
        Err(JudgeError::Refused(HelloRefusal::ValidatorKey))
    );
    assert_eq!(
        link(&key(9)),
        Err(JudgeError::Refused(HelloRefusal::ValidatorKey))
    );
}
