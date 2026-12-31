//! The hello checks: the order of the refusals, the protocol compatibility rule and the validator
//! claim. Every hello here is a well-formed one with values the node refuses; no byte of a hello
//! is cut or changed.

use heartwood_primitives::mldsa::MlDsaSeed;
use zeroize::Zeroizing;

use super::*;

const CHAIN: u64 = 27_668;
const GENESIS: [u8; 32] = [0xbf; 32];

fn key(n: u8) -> AnyPublicKey {
    MlDsaSeed::from_bytes(Zeroizing::new([n; 32])).public_key()
}

fn hello_of(key: &AnyPublicKey) -> Hello {
    Hello {
        chain_id: CHAIN,
        genesis_hash: GENESIS,
        protocol_version: 1,
        next: None,
        node_id: NodeId::of(key).0,
        validator: None,
        p2p_port: 27_668,
        api_port: 27_669,
        indexer_port: 27_670,
        version: "0.4.2".to_owned(),
    }
}

fn local() -> LocalHello {
    LocalHello {
        hello: hello_of(&key(1)),
    }
}

/// The peer `n`: its key and the hello it sends.
fn peer(n: u8) -> (AnyPublicKey, Hello) {
    let key = key(n);
    let hello = hello_of(&key);
    (key, hello)
}

#[test]
fn a_hello_of_the_same_chain_and_the_key_it_was_sent_with_is_accepted() {
    let (key, hello) = peer(2);
    let bytes = hello::encode(&hello).unwrap();
    let accepted = accept_hello(None, &local(), &bytes, NodeId::of(&key)).unwrap();
    assert_eq!(accepted.node_id, NodeId::of(&key));
    assert_eq!(accepted.validator, None);
    assert!(!accepted.unknown_activation);
    assert_eq!(accepted.remote, hello);
    // The node's own hello is written in the same layout.
    assert_eq!(
        local().to_bytes().unwrap(),
        hello::encode(&local().hello).unwrap()
    );
}

#[test]
fn each_value_that_differs_is_refused_with_its_own_code() {
    let (key, good) = peer(2);
    let id = NodeId::of(&key);
    let refused = |change: &dyn Fn(&mut Hello)| {
        let mut hello = good.clone();
        change(&mut hello);
        check_hello(None, &local(), &hello, id).unwrap_err()
    };
    assert_eq!(refused(&|h| h.chain_id = CHAIN + 1), HelloRefusal::ChainId);
    assert_eq!(refused(&|h| h.genesis_hash[0] ^= 1), HelloRefusal::Genesis);
    assert_eq!(
        refused(&|h| h.protocol_version = 2),
        HelloRefusal::IncompatibleProtocol
    );
    // A hello that names another node's id than the key the transport authenticated.
    assert_eq!(
        refused(&|h| h.node_id = NodeId::of(&key_other()).0),
        HelloRefusal::NodeId
    );
    // The software version and the ports are no part of the judgement.
    let mut other = good.clone();
    other.version = "9.9.9".to_owned();
    other.api_port = 0;
    assert!(check_hello(None, &local(), &other, id).is_ok());
}

fn key_other() -> AnyPublicKey {
    key(9)
}

#[test]
fn the_refusals_come_in_the_order_of_the_specifications_table() {
    let (key, mut hello) = peer(2);
    let id = NodeId::of(&key);
    hello.node_id = NodeId::of(&key_other()).0;
    hello.protocol_version = 2;
    assert_eq!(
        check_hello(None, &local(), &hello, id),
        Err(HelloRefusal::IncompatibleProtocol)
    );
    hello.genesis_hash = [0; 32];
    assert_eq!(
        check_hello(None, &local(), &hello, id),
        Err(HelloRefusal::Genesis)
    );
    hello.chain_id = 1;
    assert_eq!(
        check_hello(None, &local(), &hello, id),
        Err(HelloRefusal::ChainId)
    );
}

fn with_versions(version: u16, next: Option<(u32, u16)>) -> Hello {
    Hello {
        protocol_version: version,
        next,
        ..hello_of(&key(1))
    }
}

#[test]
fn protocol_versions_are_compatible_when_equal_or_one_side_is_about_to_pass_the_other() {
    let compatible = |a: &Hello, b: &Hello| {
        let both = (super::compatible(a, b), super::compatible(b, a));
        assert_eq!(both.0, both.1, "the rule is symmetric");
        both.0
    };
    let plain = |v| with_versions(v, None);
    assert!(compatible(&plain(1), &plain(1)));
    assert!(!compatible(&plain(1), &plain(2)));
    // One side announces version 2: it is about to pass what the other has passed.
    assert!(compatible(&with_versions(1, Some((1000, 2))), &plain(2)));
    // The announced version is not the other side's.
    assert!(!compatible(&with_versions(1, Some((1000, 3))), &plain(2)));
    assert!(!compatible(&with_versions(1, Some((1000, 2))), &plain(3)));
    // Equal versions are compatible whatever either side announces.
    assert!(compatible(&with_versions(1, Some((1000, 2))), &plain(1)));
    // Both announce: equal versions are compatible, different ones are not from the hellos alone
    // (a node's own milestones may still admit them: `compatible_on`).
    assert!(compatible(
        &with_versions(1, Some((1000, 2))),
        &with_versions(1, Some((900, 2)))
    ));
    assert!(!compatible(
        &with_versions(1, Some((1000, 2))),
        &with_versions(2, Some((2000, 3)))
    ));
}

/// Milestones that set protocol 1 from height 1, 2 from 1000 and 3 from 2000, with an entry at
/// 1500 that sets no version.
fn two_steps() -> Milestones {
    let text = serde_json::json!({"milestones": [
        {"height": 1, "activeValidators": 53, "blockTime": 8, "protocolVersion": 1},
        {"height": 1000, "protocolVersion": 2},
        {"height": 1500, "blockTime": 7},
        {"height": 2000, "protocolVersion": 3},
    ]});
    Milestones::load(&text.to_string(), heartwood_crypto::managers::Hrp::Tice).unwrap()
}

#[test]
fn a_node_admits_every_pair_its_own_milestones_state_at_some_tip_and_no_other() {
    let schedule = two_steps();
    let states = [(1, Some((1000, 2))), (2, Some((2000, 3))), (3, None)];
    for (protocol, next) in states {
        assert!(
            states_at_some_tip(&schedule, protocol, next),
            "{protocol} {next:?}"
        );
    }
    let foreign = [
        (1, None),
        (2, None),
        (1, Some((2000, 3))),
        (2, Some((1500, 3))),
        (2, Some((2000, 4))),
        (3, Some((3000, 4))),
        (4, None),
        (1, Some((1, 2))),
    ];
    for (protocol, next) in foreign {
        assert!(
            !states_at_some_tip(&schedule, protocol, next),
            "{protocol} {next:?}"
        );
    }
    // Any two states of the schedule are compatible both ways for a node that knows it, and
    // the two that both announce a step are not from the hellos alone.
    for (a, b) in states
        .iter()
        .flat_map(|a| states.iter().map(move |b| (a, b)))
    {
        let (a, b) = (with_versions(a.0, a.1), with_versions(b.0, b.1));
        assert!(compatible_on(Some(&schedule), &a, &b));
        assert!(compatible_on(Some(&schedule), &b, &a));
    }
    let (behind, ahead) = (
        with_versions(1, Some((1000, 2))),
        with_versions(2, Some((2000, 3))),
    );
    assert!(!compatible_on(None, &behind, &ahead));
    // A step of the schedule is no unknown activation; one it does not hold is.
    let (key, mut hello) = peer(2);
    hello.next = Some((2000, 3));
    let id = NodeId::of(&key);
    let accepted = check_hello(Some(&schedule), &local(), &hello, id).unwrap();
    assert!(!accepted.unknown_activation);
    assert!(
        check_hello(None, &local(), &hello, id)
            .unwrap()
            .unknown_activation
    );
    hello.next = Some((2500, 3));
    let accepted = check_hello(Some(&schedule), &local(), &hello, id).unwrap();
    assert!(accepted.unknown_activation);
}

/// Milestones that set protocol 1 from height 1 and 2 from 1000: a release that knows only the
/// first of the steps of [`two_steps`].
fn first_step_only() -> Milestones {
    let text = serde_json::json!({"milestones": [
        {"height": 1, "activeValidators": 53, "blockTime": 8, "protocolVersion": 1},
        {"height": 1000, "protocolVersion": 2},
    ]});
    Milestones::load(&text.to_string(), heartwood_crypto::managers::Hrp::Tice).unwrap()
}

#[test]
fn an_ordinary_peer_at_this_nodes_own_next_step_is_admitted_and_no_later_one() {
    let schedule = first_step_only();
    // Behind the step it knows, the node states (1, next 1000 -> 2); its peers are past that step
    // and announce one it does not know, or none.
    let behind = with_versions(1, Some((1000, 2)));
    for next in [Some((2000, 3)), Some((5000, 7)), None] {
        let past = with_versions(2, next);
        assert!(at_own_next_step(behind.next, &past));
        assert!(compatible_on(Some(&schedule), &behind, &past), "{next:?}");
        // A forger link (no schedule) keeps the hellos' own rule: only the peer that announces
        // nothing meets it.
        assert_eq!(
            compatible_on(None, &behind, &past),
            next.is_none(),
            "{next:?}"
        );
    }
    // A version above the one of the node's own next step: not admitted this way.
    for next in [None, Some((3000, 4))] {
        let later = with_versions(3, next);
        assert!(!at_own_next_step(behind.next, &later));
        assert!(!compatible_on(Some(&schedule), &behind, &later), "{next:?}");
    }
    // Past its own step the node announces nothing: no next step admits anything more.
    let past_own = with_versions(2, None);
    assert!(!at_own_next_step(past_own.next, &with_versions(3, None)));
    assert!(!compatible_on(
        Some(&schedule),
        &past_own,
        &with_versions(3, None)
    ));
    // The peer's announcement the node does not know stays a warning.
    let (key, mut hello) = peer(2);
    (hello.protocol_version, hello.next) = (2, Some((2000, 3)));
    let ours = LocalHello { hello: behind };
    let accepted = check_hello(Some(&schedule), &ours, &hello, NodeId::of(&key)).unwrap();
    assert!(accepted.unknown_activation);
    assert_eq!(
        check_hello(None, &ours, &hello, NodeId::of(&key)),
        Err(HelloRefusal::IncompatibleProtocol)
    );
}

#[test]
fn an_announced_activation_this_node_does_not_know_is_a_warning_and_nothing_else() {
    let (key, mut hello) = peer(2);
    let id = NodeId::of(&key);
    // Nothing announced: nothing to warn of.
    assert!(
        !check_hello(None, &local(), &hello, id)
            .unwrap()
            .unknown_activation
    );
    // The peer announces version 2 at height 1000 and this node knows nothing of it: the
    // versions the two state are equal, so the hello is accepted, with a warning.
    hello.next = Some((1000, 2));
    let accepted = check_hello(None, &local(), &hello, id).unwrap();
    assert!(accepted.unknown_activation);
    // This node announces the same activation: known.
    let mut ours = local();
    ours.hello.next = Some((1000, 2));
    let accepted = check_hello(None, &ours, &hello, id).unwrap();
    assert!(!accepted.unknown_activation);
    // This node is already at version 2: the peer announces what it has passed.
    let mut ahead = local();
    ahead.hello.protocol_version = 2;
    let accepted = check_hello(None, &ahead, &hello, id).unwrap();
    assert!(!accepted.unknown_activation);
    // The peer announces another height for version 2 than this node does: unknown, still allowed
    // by the compatibility rule.
    let mut elsewhere = local();
    elsewhere.hello.next = Some((900, 2));
    elsewhere.hello.protocol_version = 1;
    assert!(
        check_hello(None, &elsewhere, &hello, id)
            .unwrap()
            .unknown_activation
    );
}

/// Registrations held in a table.
struct Registered {
    nodes: Vec<(Address, AnyPublicKey)>,
    links: Vec<(Address, AnyPublicKey)>,
}

impl RegisteredKeys for Registered {
    fn node_keys(&self, validator: &Address) -> Vec<AnyPublicKey> {
        (self.nodes.iter())
            .filter(|(owner, _)| owner == validator)
            .map(|(_, key)| key.clone())
            .collect()
    }

    fn link_keys(&self, validator: &Address) -> Vec<AnyPublicKey> {
        (self.links.iter())
            .filter(|(owner, _)| owner == validator)
            .map(|(_, key)| key.clone())
            .collect()
    }
}

fn accepted_naming(validator: Option<Address>, key: &AnyPublicKey) -> Accepted {
    let mut hello = hello_of(key);
    hello.validator = validator.map(|v| *v.as_bytes());
    check_hello(None, &local(), &hello, NodeId::of(key)).unwrap()
}

#[test]
fn a_claimed_validator_must_have_registered_the_key_the_peer_presented() {
    let (a, b) = (
        Address::from_bytes([0x61; 32]),
        Address::from_bytes([0x62; 32]),
    );
    let (relay, forger_a, stranger) = (key(3), key(4), key(5));
    // A relay hosts two validators that share its one node key.
    let registered = Registered {
        nodes: vec![(a, relay.clone()), (b, relay.clone())],
        links: vec![(a, forger_a.clone())],
    };
    let check = |validator, kind, presented: &AnyPublicKey| {
        check_validator_by_id(
            &accepted_naming(validator, presented),
            kind,
            NodeId::of(presented),
            &registered,
        )
    };
    // The shared relay key passes for whichever hosted validator the hello names.
    assert_eq!(check(Some(a), LinkKind::Peer, &relay), Ok(()));
    assert_eq!(check(Some(b), LinkKind::Peer, &relay), Ok(()));
    // A hello that names no validator has no claim to judge.
    assert_eq!(check(None, LinkKind::Peer, &stranger), Ok(()));
    // Another key, a validator nobody registered anything for, and the other kind's key.
    assert_eq!(
        check(Some(a), LinkKind::Peer, &stranger),
        Err(HelloRefusal::ValidatorKey)
    );
    assert_eq!(
        check(
            Some(Address::from_bytes([0x63; 32])),
            LinkKind::Peer,
            &relay
        ),
        Err(HelloRefusal::ValidatorKey)
    );
    assert_eq!(
        check(Some(a), LinkKind::Peer, &forger_a),
        Err(HelloRefusal::ValidatorKey)
    );
    // A forger link presents the consensus key, and a node key does not do.
    assert_eq!(check(Some(a), LinkKind::ForgerLink, &forger_a), Ok(()));
    assert_eq!(
        check(Some(a), LinkKind::ForgerLink, &relay),
        Err(HelloRefusal::ValidatorKey)
    );
    assert_eq!(
        check(Some(b), LinkKind::ForgerLink, &forger_a),
        Err(HelloRefusal::ValidatorKey)
    );
}

#[test]
fn the_node_id_of_a_forger_link_is_the_id_of_its_consensus_key() {
    // The hello of a link carries the id of the consensus key the link presented; the same check
    // as for a node key refuses a hello that names another id.
    let (consensus, _) = (key(4), ());
    let mut hello = hello_of(&consensus);
    hello.validator = Some([0x61; 32]);
    assert!(check_hello(None, &local(), &hello, NodeId::of(&consensus)).is_ok());
    assert_eq!(
        check_hello(None, &local(), &hello, NodeId::of(&key(3))),
        Err(HelloRefusal::NodeId)
    );
}

const ALL: [HelloRefusal; 6] = [
    HelloRefusal::BadHello,
    HelloRefusal::ChainId,
    HelloRefusal::Genesis,
    HelloRefusal::IncompatibleProtocol,
    HelloRefusal::NodeId,
    HelloRefusal::ValidatorKey,
];

#[test]
fn a_code_names_its_refusal_and_back_and_any_other_text_names_none() {
    for refusal in ALL {
        assert_eq!(HelloRefusal::from_code(refusal.code()), Some(refusal));
    }
    for text in [
        "",
        "hello_too_slow",
        "no_hello",
        "bad_frame",
        "Chain_Id_Mismatch",
        "chain_id_mismatch ",
    ] {
        assert_eq!(HelloRefusal::from_code(text), None, "{text:?}");
    }
}

#[test]
fn every_refusal_but_bad_hello_is_answered_with_its_code_alone() {
    for refusal in ALL {
        let answer = refusal_answer(7, refusal);
        if refusal == HelloRefusal::BadHello {
            assert_eq!(answer, None);
            continue;
        }
        let answer = answer.expect("an answer");
        // A reply to the hello: its id, the error status, the code as the whole payload.
        assert_eq!(answer.kind, heartwood_p2p_wire::nes::Kind::Hello);
        assert_eq!((answer.id, answer.status_code), (7, HELLO_REFUSED_STATUS));
        assert_eq!(answer.payload, refusal.code().as_bytes());
        assert!(answer.path.is_empty() && answer.socket.is_empty());
        // It is an ordinary frame of the codec, and the dialer reads the refusal back from it.
        let bytes = answer.encode().expect("a frame");
        let parsed = Message::parse(&bytes).expect("it parses");
        assert!(parsed.check_place(false).is_ok());
        let text = String::from_utf8(parsed.payload).expect("ASCII");
        assert_eq!(refusal_of_reply(parsed.status_code, &text), Some(refusal));
    }
}

#[test]
fn a_reply_that_is_not_an_answered_code_under_the_status_reads_as_a_plain_failure() {
    let chain = HelloRefusal::ChainId.code();
    assert_eq!(
        refusal_of_reply(HELLO_REFUSED_STATUS, chain),
        Some(HelloRefusal::ChainId)
    );
    // Another status, whatever the payload.
    for status in [400, 404, 499, 500] {
        assert_eq!(refusal_of_reply(status, chain), None, "{status}");
    }
    // The status with any other payload: unknown, free text, a code that is not answered.
    for text in [
        "",
        "refused",
        "bad_hello",
        "hello_too_slow",
        "chain_id_mismatch: other chain",
    ] {
        assert_eq!(
            refusal_of_reply(HELLO_REFUSED_STATUS, text),
            None,
            "{text:?}"
        );
    }
}
