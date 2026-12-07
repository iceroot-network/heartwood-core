//! The test-only misbehaviour mode, built only with the `malicious` feature: the plan file's
//! schema and the devnet fence, and the double sign made of legal parts.
//!
//! The forger signs two blocks for one slot of a chain by slot whose finality fields are lifted. Both
//! are made by the production builders and signed through the normal signing call, with the header
//! fields an honest forger writes (`MHPF`, `MHP` and the set hash, from the relay's view), and they
//! differ in their transactions. The relay is the stand-in of `support/lifted_chain.rs`, which hands
//! every posted block to the block processor. No byte of a block is altered after it is made, and
//! the second block is proven valid by a processor that has not seen the first.

#![cfg(feature = "malicious")]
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

use std::path::PathBuf;

use common::Scratch;
use heartwood_crypto::blocks::{BlockHeader, decode_block, validator_set_hash};
use heartwood_finality::{Contradiction, HeaderVotes, contradicting};
use heartwood_forger::forger_service::AttemptEnd;
use heartwood_forger::malicious::{HostChoice, Misbehaviour, Plan, PlanError, Selector};
use heartwood_primitives::{Address, Hrp, KeyId, hex};
use lifted_chain::{LiftedRelay, World, chain_of, first_start_service, hold_all, records_in};

/// A directory of the test's own, removed first so that a rerun starts clean.
fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hw-malicious-{name}-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// ---------------------------------------------------------------------------------------------
// The plan file

#[test]
fn a_plan_parses_the_double_sign_and_both_selectors() {
    let json = r#"{"entries":[
        {"rounds":[1,2],"validators":"all","act":{"doubleSign":{"secondTo":"sameHost"}}},
        {"rounds":[3,3],"delegates":{"keys":["02ab","02CD"]},"act":{"doubleSign":{"secondTo":"sameHost"}}}
    ]}"#;
    let plan: Plan = serde_json::from_str(json).expect("the plan parses");
    assert_eq!(plan.entries.len(), 2);
    assert_eq!(plan.entries[0].rounds, 1..=2);
    assert!(matches!(
        plan.entries[0].act,
        Misbehaviour::DoubleSign {
            second_to: HostChoice::SameHost
        }
    ));
    assert!(matches!(&plan.entries[1].validators, Selector::Keys(keys) if keys.len() == 2));
}

#[test]
fn the_plan_schema_is_strict_about_names_and_rounds() {
    // A misbehaviour the plan does not carry, and a round range read backwards.
    let unknown = r#"{"entries":[{"rounds":[1,1],"validators":"all","act":"withhold"}]}"#;
    assert!(serde_json::from_str::<Plan>(unknown).is_err());
    let backwards = r#"{"entries":[{"rounds":[3,2],"validators":"all","act":{"doubleSign":{"secondTo":"sameHost"}}}]}"#;
    assert!(serde_json::from_str::<Plan>(backwards).is_err());
}

#[test]
fn a_plan_that_names_a_host_the_client_cannot_send_to_is_refused() {
    // The relay client sends to the host it has selected, so the plan cannot ask for another.
    for host in ["otherHost", "everyHost"] {
        let json = format!(
            r#"{{"entries":[{{"rounds":[1,1],"validators":"all","act":{{"doubleSign":{{"secondTo":"{host}"}}}}}}]}}"#
        );
        assert!(serde_json::from_str::<Plan>(&json).is_err(), "{host}");
    }
}

#[test]
fn a_plan_loads_only_on_a_devnet() {
    let dir = temp_dir("guard");
    // No file: the honest forger, on any network.
    assert!(Plan::load(&dir, "mainnet").unwrap().is_none());
    let json = r#"{"entries":[{"rounds":[1,1],"validators":"all","act":{"doubleSign":{"secondTo":"sameHost"}}}]}"#;
    std::fs::write(dir.join("malicious.json"), json).unwrap();
    let plan = Plan::load(&dir, "devnet-x").unwrap().expect("a plan");
    assert_eq!(plan.entries.len(), 1);
    assert!(matches!(
        Plan::load(&dir, "mainnet"),
        Err(PlanError::Network { .. })
    ));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn the_plan_acts_for_the_rounds_and_the_validators_it_names() {
    let one = Address::from_bytes([1; 32]);
    let two = Address::from_bytes([2; 32]);
    let plan: Plan = serde_json::from_str(&format!(
        r#"{{"entries":[{{"rounds":[3,4],"validators":{{"keys":["{}"]}},"act":{{"doubleSign":{{"secondTo":"sameHost"}}}}}}]}}"#,
        hex::encode(one.as_bytes()).to_uppercase()
    ))
    .unwrap();
    assert!(plan.act(3, &one).is_some());
    assert!(plan.act(4, &one).is_some());
    assert!(plan.act(2, &one).is_none());
    assert!(plan.act(5, &one).is_none());
    assert!(plan.act(3, &two).is_none());
}

// ---------------------------------------------------------------------------------------------
// The double sign

/// The slot the double sign is in: round 3 of four seats, after two honest rounds.
const SLOT: u32 = 10;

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

/// A plan that double signs in round 3 for the validator `who` (none: every validator of the round,
/// whose slots 8 to 11 are then all double signed).
fn plan_for(who: Option<&Address>) -> Plan {
    let validators = match who {
        Some(account) => format!(r#"{{"keys":["{}"]}}"#, hex::encode(account.as_bytes())),
        None => r#""all""#.to_owned(),
    };
    serde_json::from_str(&format!(
        r#"{{"entries":[{{"rounds":[3,3],"validators":{validators},"act":{{"doubleSign":{{"secondTo":"sameHost"}}}}}}]}}"#
    ))
    .expect("a plan")
}

/// A forger that holds every validator, with `plan` if there is one.
fn forger(
    world: &World,
    name: &str,
    plan: Option<Plan>,
) -> (heartwood_forger::ForgerService<LiftedRelay>, Scratch) {
    let dir = Scratch::new(name);
    let service = first_start_service(
        &world.net,
        &world.relay,
        &world.clock,
        &dir,
        hold_all(&world.net, None),
    );
    let service = match plan {
        Some(plan) => service
            .with_plan(plan)
            .expect("the service is not shared yet"),
        None => service,
    };
    (service, dir)
}

/// Honest slots 1 to 9, one transfer in each, so that every validator has forged and the view's
/// figures are above zero.
async fn honest_rounds(world: &World, service: &heartwood_forger::ForgerService<LiftedRelay>) {
    for slot in 1..SLOT {
        let pool = world.transfer(slot as usize % 3, 1_000 + u128::from(slot));
        world.relay.set_pool(&[pool]);
        world.forged(service, slot).await;
    }
}

fn decode(bytes: &[u8]) -> heartwood_crypto::blocks::Block<'_> {
    decode_block(bytes, |_, _| true, true).expect("a block")
}

fn votes(header: &BlockHeader, id: heartwood_crypto::blocks::BlockId) -> HeaderVotes {
    HeaderVotes {
        height: header.height,
        producer: Address::from_bytes(header.producer),
        max_height_previously_forged: header.max_height_previously_forged,
        max_height_prevoted: header.max_height_prevoted,
        block_id: id,
    }
}

/// In its slot the validator signs a second block with other transactions, both with the fields an
/// honest forger writes. The first is posted first and taken; the second is posted too, and the
/// relay's processor, which has the first, refuses it. A processor that has not seen the first
/// takes the second. The two headers contradict (`finality.md` section 8).
#[tokio::test]
async fn in_its_slot_the_validator_signs_two_honest_format_blocks_with_other_transactions() {
    let world = World::new(true);
    let producer = world.producer_of(SLOT);
    let (service, dir) = forger(&world, "mal-double", Some(plan_for(Some(&producer))));
    honest_rounds(&world, &service).await;
    let honest = world.relay.posted();
    assert_eq!(honest.len(), 9);

    let pool = [world.transfer(0, 7_001), world.transfer(1, 7_002)];
    world.relay.set_pool(&pool);
    let end = world.attempt(&service, SLOT).await;
    let Ok(AttemptEnd::Forged { height, id }) = end else {
        panic!("slot {SLOT}: {end:?}");
    };
    let posted = world.relay.posted();
    assert_eq!(posted.len(), 11, "the honest block and the second block");

    let (first, second) = (decode(&posted[9]), decode(&posted[10]));
    assert_eq!(first.id, id);
    assert_ne!(first.id, second.id);
    let (a, b) = (&first.header, &second.header);
    // One slot: one height, one parent, one producer, one timestamp.
    assert_eq!(
        (a.height, a.previous_block, a.producer, a.timestamp),
        (height, b.previous_block, b.producer, b.timestamp)
    );
    assert_eq!(Address::from_bytes(a.producer), producer);
    // The transactions differ: the second leaves out the last of the first.
    assert_eq!(
        (first.transactions.len(), second.transactions.len()),
        (2, 1)
    );
    assert_ne!(a.payload_root, b.payload_root);
    // The fields are the honest ones, in both blocks: the producer's previous block on the chain,
    // the view's expected prevoted height, the round's set hash.
    let previous = (1..height)
        .rev()
        .find(|h| world.relay.producer(*h) == producer)
        .expect("an earlier block of the producer");
    assert_eq!(a.max_height_previously_forged, previous);
    assert_eq!(
        a.max_height_prevoted,
        world.relay.expected_at.lock().unwrap()[&height]
    );
    assert_eq!(a.validator_set_hash, set_hash_of(&world, SLOT));
    assert!(a.max_height_previously_forged > 0 && a.max_height_prevoted > 0);
    assert_ne!(a.validator_set_hash, [0; 32]);
    assert_eq!(
        (
            a.max_height_previously_forged,
            a.max_height_prevoted,
            a.validator_set_hash
        ),
        (
            b.max_height_previously_forged,
            b.max_height_prevoted,
            b.validator_set_hash
        )
    );
    // The relay that has the first block refuses the second (the height is taken).
    {
        let outcomes = world.relay.outcomes.lock().unwrap();
        assert_eq!(outcomes.len(), 11);
        assert!(outcomes[..10].iter().all(Result::is_ok));
        assert!(outcomes[10].is_err(), "{:?}", outcomes[10]);
    }
    // Neither block is invalid by itself: a processor at the same tip that has seen only the
    // second takes it (its signature, its fields and its transactions pass), and so does one that
    // has seen only the first.
    for bytes in [&posted[9], &posted[10]] {
        let fork = LiftedRelay::new(&world.net, &world.clock);
        for earlier in &honest {
            fork.take_block(earlier);
        }
        fork.take_block(bytes);
        let outcomes = fork.outcomes.lock().unwrap();
        assert_eq!(outcomes.len(), 10);
        assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
    }
    // The pair is double forging in the sense of the contradiction predicate.
    assert_eq!(
        contradicting(&votes(a, first.id), &votes(b, second.id)),
        Some(Contradiction::DoubleForge)
    );
    // The record holds the honest block only: the second skipped it.
    let records = records_in(&world.net, &dir);
    let record = records.get(&producer).expect("a record");
    assert_eq!((record.last.id, record.last.height), (first.id, height));
}

/// The plan acts in its round only: before it, and for other validators in it, the forger posts the
/// one block it always posts.
#[tokio::test]
async fn outside_its_round_and_for_other_validators_the_plan_does_nothing() {
    let world = World::new(true);
    let other = Address::from_bytes([9; 32]);
    let (service, _dir) = forger(&world, "mal-outside", Some(plan_for(Some(&other))));
    honest_rounds(&world, &service).await;
    assert_eq!(world.relay.posted().len(), 9);
    let pool = [world.transfer(0, 7_001), world.transfer(1, 7_002)];
    world.relay.set_pool(&pool);
    let end = world.attempt(&service, SLOT).await;
    assert!(matches!(end, Ok(AttemptEnd::Forged { .. })), "{end:?}");
    assert_eq!(world.relay.posted().len(), 10);
    world.accepted(10);
}

/// A slot whose first block holds no transaction has nothing to differ by: the forger posts the
/// honest block alone.
#[tokio::test]
async fn a_slot_without_a_transaction_gives_the_honest_block_alone() {
    let world = World::new(true);
    let producer = world.producer_of(SLOT);
    let (service, _dir) = forger(&world, "mal-empty", Some(plan_for(Some(&producer))));
    honest_rounds(&world, &service).await;
    world.relay.set_pool(&[]);
    let end = world.attempt(&service, SLOT).await;
    assert!(matches!(end, Ok(AttemptEnd::Forged { .. })), "{end:?}");
    assert_eq!(world.relay.posted().len(), 10);
    world.accepted(10);
}

/// With no plan the forger is the honest one: the same slot gives the one block, and the next slot
/// follows it.
#[tokio::test]
async fn without_a_plan_the_slot_gives_one_block_and_the_chain_goes_on() {
    let world = World::new(true);
    let (service, _dir) = forger(&world, "mal-honest", None);
    honest_rounds(&world, &service).await;
    let pool = [world.transfer(0, 7_001), world.transfer(1, 7_002)];
    world.relay.set_pool(&pool);
    assert_eq!(world.forged(&service, SLOT).await, 11);
    assert_eq!(world.relay.posted().len(), 10);
    world.relay.set_pool(&[world.transfer(2, 7_003)]);
    assert_eq!(world.forged(&service, SLOT + 1).await, 12);
    world.accepted(11);
}
