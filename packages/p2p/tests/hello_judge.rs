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
fn the_election_step_admits_a_catching_up_node_and_refuses_an_old_or_prerelease_hello() {
    use heartwood_crypto::managers::config::election_milestone;
    let (_, network) = devnet();
    let first = json!({
        "height": 1, "activeValidators": 53, "blockTime": 8,
        "finality.roundsBySlot": true, "finality.fieldsFrom": true, "finality.rulesFrom": true,
        "protocolVersion": 2, "p2p.minimumVersions": [">=0.1.0"],
    });
    let chain = |height, scheduled| {
        let mut entries = vec![first.clone()];
        if scheduled {
            entries.push(election_milestone(10));
        }
        let text = json!({"milestones": entries});
        let file = heartwood_crypto::Milestones::load(&text.to_string(), network.hrp).unwrap();
        FakeChain::at(height, file, network.clone()).unwrap()
    };
    let (old, before, after) = (chain(9, false), chain(9, true), chain(10, true));
    let peer = key(2);
    let make = |view: &FakeChain, version: &str| {
        HelloIdentity::new(NodeId::of(&peer), 27_668, version)
            .local(view)
            .unwrap()
            .hello
    };
    let old_hello = make(&old, "0.1.0");
    let ready = make(&before, "0.2.0");
    let upgraded = make(&after, "0.2.0");
    let refused = Err(JudgeError::Refused(HelloRefusal::IncompatibleProtocol));
    assert_eq!(ready.next, Some((10, 3)));
    assert_eq!(upgraded.next, None);
    assert_eq!(judge(&old, &ready, &peer, LinkKind::Peer), Ok(()));
    assert_eq!(judge(&before, &old_hello, &peer, LinkKind::Peer), Ok(()));
    assert_eq!(judge(&after, &ready, &peer, LinkKind::Peer), Ok(()));
    assert_eq!(judge(&before, &upgraded, &peer, LinkKind::Peer), Ok(()));
    assert_eq!(judge(&after, &old_hello, &peer, LinkKind::Peer), refused);
    assert_eq!(judge(&old, &upgraded, &peer, LinkKind::Peer), refused);
    for version in ["0.1.0", "0.2.0-testnet.1"] {
        for view in [&before, &after] {
            let low = make(view, version);
            assert_eq!(judge(&after, &low, &peer, LinkKind::Peer), refused);
        }
    }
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

/// Judge `hello` over `chain` as an ordinary peer's, keeping what the acceptance gives.
fn judged(
    chain: &dyn ChainView,
    hello: &Hello,
    authenticated: &AnyPublicKey,
) -> Result<heartwood_p2p::handshake::Accepted, JudgeError> {
    let bytes = hello::encode(hello).unwrap();
    let ours = identity_of(&key(1));
    judge_hello(
        &ours,
        chain,
        &bytes,
        NodeId::of(authenticated),
        LinkKind::Peer,
    )
}

/// The testnet's schedule (protocol 2 from height 1, 3 from 36,000) and one more step to 4.
const TESTNET_AND_ONE: [(u32, u16); 3] = [(1, 2), (36_000, 3), (200_000, 4)];
/// Two steps ahead of a node at version 1.
const TWO_STEPS: [(u32, u16); 3] = [(1, 1), (100, 2), (200, 3)];

/// Whether the nodes at `a` and `b` on `table` accept each other's hello, each over its own chain
/// (the inbound judgement runs the hello check and the recheck of an open session), and neither
/// warns of the other's announced step, which both schedules hold.
fn admitted_both_ways(table: &[(u32, u16)], a: u32, b: u32) -> bool {
    let (peer_a, peer_b) = (key(2), key(3));
    let (chain_a, chain_b) = (
        KeyedChain::at_versions(a, table),
        KeyedChain::at_versions(b, table),
    );
    let (hello_a, hello_b) = (hello_of(&chain_a, &peer_a), hello_of(&chain_b, &peer_b));
    [
        judged(&chain_a, &hello_b, &peer_b),
        judged(&chain_b, &hello_a, &peer_a),
    ]
    .into_iter()
    .all(|judged| judged.is_ok_and(|accepted| !accepted.unknown_activation))
}

#[test]
fn a_node_syncing_from_genesis_is_admitted_by_peers_past_a_later_scheduled_step() {
    // A new store states (2, next 36,000 -> 3); an up-to-date node (3, next 200,000 -> 4), and
    // (4, none) after it. All run the same schedule: the new store is only earlier on it.
    for synced in [36_000, 103_000, 199_999, 200_000, 250_000] {
        for fresh in [1, 10, 35_999] {
            assert!(
                admitted_both_ways(&TESTNET_AND_ONE, fresh, synced),
                "a node at {fresh} and one at {synced}"
            );
        }
    }
}

#[test]
fn every_tip_of_one_schedule_admits_every_other_tip_both_ways() {
    let tips = [1, 50, 99, 100, 101, 150, 199, 200, 201, 300];
    for a in tips {
        for b in tips {
            assert!(admitted_both_ways(&TWO_STEPS, a, b), "{a} and {b}");
        }
    }
}

#[test]
fn a_protocol_state_the_schedule_does_not_hold_is_still_refused() {
    let refused = Err(JudgeError::Refused(HelloRefusal::IncompatibleProtocol));
    let peer = key(2);
    let with = |chain: &KeyedChain, protocol_version, next| Hello {
        protocol_version,
        next,
        ..hello_of(chain, &peer)
    };
    // A version the schedule never reaches, and a step at another height or of another version.
    let foreign = [
        (4, None),
        (3, Some((300, 4))),
        (2, Some((250, 3))),
        (1, Some((100, 3))),
    ];
    let mut at_next_step = 0;
    for tip in [1, 99, 100, 150, 199, 200, 300] {
        let chain = KeyedChain::at_versions(tip, &TWO_STEPS);
        let own = hello_of(&chain, &peer);
        for (protocol, next) in foreign {
            let remote = with(&chain, protocol, next);
            let judged = judge(&chain, &remote, &peer, LinkKind::Peer);
            // The schedule adds nothing for them: what the hellos alone admit (equal versions, or
            // one side about to pass the other's version) is admitted as before, and so is a peer
            // at the version of this node's own next step, whatever it announces after it; the
            // rest is refused.
            let alone = heartwood_p2p::handshake::compatible(&own, &remote);
            let next_step = own.next.is_some_and(|(_, version)| version == protocol);
            at_next_step += usize::from(next_step && !alone);
            let expected = if alone || next_step { Ok(()) } else { refused };
            assert_eq!(judged, expected, "{tip}: ({protocol}, {next:?})");
        }
    }
    // (2, next 250 -> 3) before the step to 2 and (3, next 300 -> 4) between the steps.
    assert_eq!(at_next_step, 5);
    // A release that never learned the step to 3 states (2, none): refused once this node is past
    // the step, as before; an old release does not pass for a node that is only behind.
    let past = KeyedChain::at_versions(250, &TWO_STEPS);
    let old = KeyedChain::at_versions(250, &TWO_STEPS[..2]);
    assert_eq!(
        judge(&past, &hello_of(&old, &peer), &peer, LinkKind::Peer),
        refused
    );
    assert_eq!(
        judge(&old, &hello_of(&past, &peer), &peer, LinkKind::Peer),
        refused
    );
    // Before the step the same old release still meets an up-to-date node: equal versions.
    let before = KeyedChain::at_versions(150, &TWO_STEPS);
    let old_before = KeyedChain::at_versions(150, &TWO_STEPS[..2]);
    assert_eq!(
        judge(
            &before,
            &hello_of(&old_before, &peer),
            &peer,
            LinkKind::Peer
        ),
        Ok(())
    );
}

#[test]
fn a_forger_link_is_judged_by_the_two_hellos_alone() {
    // A forger finds the relay's version from the refusal of its first guess, and its link has its
    // own rule for the next block: the relay's milestones admit nothing more on that link.
    let (relay, forger) = (
        KeyedChain::at_versions(150, &TWO_STEPS),
        KeyedChain::at_versions(50, &TWO_STEPS),
    );
    let link = key(2);
    let guess = hello_of(&forger, &link);
    assert_eq!(judge(&relay, &guess, &link, LinkKind::Peer), Ok(()));
    assert_eq!(
        judge(&relay, &guess, &link, LinkKind::ForgerLink),
        Err(JudgeError::Refused(HelloRefusal::IncompatibleProtocol))
    );
}

#[test]
fn an_in_sync_pair_keeps_each_other_across_the_first_of_two_scheduled_steps() {
    // At the first step the node that applied it states (2, next 200 -> 3) while its neighbour
    // one block behind still states (1, next 100 -> 2): the block the neighbour needs is on the
    // other side of that hello.
    for (behind, ahead) in [(99, 100), (98, 101), (199, 200)] {
        assert!(
            admitted_both_ways(&TWO_STEPS, behind, ahead),
            "a node at {behind} and one at {ahead}"
        );
    }
}

/// The report's two steps: protocol 2 from height 68 and 3 from 86, as an up-to-date release
/// schedules them, and the release that knows only the first.
const BOTH_STEPS: [(u32, u16); 3] = [(1, 1), (68, 2), (86, 3)];
const FIRST_STEP: [(u32, u16); 2] = [(1, 1), (68, 2)];

/// The ten nodes of the table: the up-to-date release at a tip before, on and after each step, and
/// the release that knows only the first step before it, on it and past both.
const NODES: [(&[(u32, u16)], u32); 10] = [
    (&BOTH_STEPS, 1),
    (&BOTH_STEPS, 67),
    (&BOTH_STEPS, 68),
    (&BOTH_STEPS, 85),
    (&BOTH_STEPS, 86),
    (&BOTH_STEPS, 100),
    (&FIRST_STEP, 1),
    (&FIRST_STEP, 67),
    (&FIRST_STEP, 68),
    (&FIRST_STEP, 100),
];

#[test]
fn a_node_that_knows_only_the_first_of_two_steps_meets_every_node_but_one_past_the_second() {
    let peer = key(2);
    let refused = Err(JudgeError::Refused(HelloRefusal::IncompatibleProtocol));
    let first_only = |table: &[(u32, u16)]| table.len() == FIRST_STEP.len();
    let mut pairs = 0;
    for (i, &(table_a, tip_a)) in NODES.iter().enumerate() {
        for &(table_b, tip_b) in &NODES[i..] {
            pairs += 1;
            let (a, b) = (
                KeyedChain::at_versions(tip_a, table_a),
                KeyedChain::at_versions(tip_b, table_b),
            );
            for ((judge_table, judge_tip, chain), (peer_table, peer_tip, other)) in [
                ((table_a, tip_a, &a), (table_b, tip_b, &b)),
                ((table_b, tip_b, &b), (table_a, tip_a, &a)),
            ] {
                let what = format!(
                    "a node of {} steps at {judge_tip} judging one of {} at {peer_tip}",
                    judge_table.len() - 1,
                    peer_table.len() - 1
                );
                let hello = hello_of(other, &peer);
                // Refused: a peer past the second step, by the release that does not know it; and
                // that release past the first step, by a node past the second.
                let past_second = |table: &[(u32, u16)], tip: u32| !first_only(table) && tip >= 86;
                let refuse = (first_only(judge_table) && past_second(peer_table, peer_tip))
                    || (past_second(judge_table, judge_tip)
                        && first_only(peer_table)
                        && peer_tip >= 68);
                match judged(chain, &hello, &peer) {
                    Ok(accepted) => {
                        assert!(!refuse, "{what}: admitted");
                        // The step to 3 at 86 is an activation the first release does not know: it
                        // warns of it, and of nothing else.
                        let warns = first_only(judge_table)
                            && !first_only(peer_table)
                            && (68..86).contains(&peer_tip);
                        assert_eq!(accepted.unknown_activation, warns, "{what}");
                    }
                    Err(error) => {
                        assert!(refuse, "{what}: {error:?}");
                        assert_eq!(Err::<(), _>(error), refused, "{what}");
                    }
                }
            }
        }
    }
    assert_eq!(pairs, 55);
    // The first release behind its step admits the peers between the steps as ordinary peers
    // only: on a forger link the hellos alone decide, and they differ in version.
    for tip in [1, 67] {
        let behind = KeyedChain::at_versions(tip, &FIRST_STEP);
        for peer_tip in [68, 85] {
            let between = hello_of(&KeyedChain::at_versions(peer_tip, &BOTH_STEPS), &peer);
            assert_eq!(judge(&behind, &between, &peer, LinkKind::Peer), Ok(()));
            assert_eq!(
                judge(&behind, &between, &peer, LinkKind::ForgerLink),
                refused,
                "{tip} and {peer_tip}"
            );
        }
    }
}
