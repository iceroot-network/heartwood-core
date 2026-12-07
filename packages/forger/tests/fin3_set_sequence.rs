//! The forger on a chain that enforces finality from height 1 (`finality.rulesFrom`, an election
//! check every round): the set hash of every header it signs carries the set sequence the relay's
//! finality view gives, so after a gated set change takes effect (sequence 1) its blocks still pass
//! the processor's set-hash rule, the entering validator's included.
//!
//! The relay is the stand-in of `support/lifted_chain.rs`: its round answer and its view come from
//! the state machine the processor applies every block to, and its view carries the state's tally
//! and the set sequence of the round of the clock's slot. A validator is registered by the
//! production builders and voted into the top four, and the forger holds its fresh key from the
//! start. Every block is built from legal inputs through the production path; no byte of a block
//! or a view is altered.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../blockchain/tests/common/mod.rs"]
mod common;
#[path = "support/lifted_chain.rs"]
mod lifted_chain;

use std::sync::Arc;

use common::Scratch;
use heartwood_crypto::blocks::validator_set_hash;
use heartwood_forger::attestation::Schedule;
use heartwood_forger::forger_service::{ForgeValidator, ValidatorKey};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, AnySecretKey, KeyId};
use lifted_chain::{HeldKey, World, chain_of, first_start_service, hold_all, register_validator};

/// The set hash of the block at `height` as the processor took it: its round's seats with their
/// keys, and the set sequence of that round, read from the state after the block.
fn expected_after(world: &World) -> [u8; 32] {
    world.relay.with_state(|state| {
        let seats: Vec<(Address, KeyId)> = (state.round_keys().expect("a key table").seats())
            .iter()
            .map(|seat| (seat.validator, seat.consensus_key))
            .collect();
        let chain = chain_of(&world.net);
        let sequence = state.set_sequence();
        validator_set_hash(chain.chain_id, &chain.genesis_hash, sequence, &seats)
    })
}

#[tokio::test]
async fn after_a_gated_change_the_forger_s_blocks_carry_the_new_set_sequence_and_are_taken() {
    let world = World::enforced(1);
    let net = &world.net;
    let consensus = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let node = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let entering = net.others[0].address;
    let register = world.relay.with_state(|state| {
        register_validator(net, state, &net.others[0], "extraseat", (&consensus, &node))
    });
    let mut validators = hold_all(net, None);
    validators.push(ForgeValidator {
        address: entering,
        keys: vec![ValidatorKey::new(
            Arc::new(HeldKey { secret: consensus }),
            Schedule::new(0),
        )],
    });
    let dir = Scratch::new("fin3-set-sequence");
    let service = first_start_service(net, &world.relay, &world.clock, &dir, validators);

    // (slot, the view's set sequence before the block, the sequence of the block's round after it)
    let mut seen = Vec::new();
    let mut producers_after = Vec::new();
    for slot in 1..=60u32 {
        let txs = match slot {
            1 => vec![register.clone()],
            2 => vec![world.relay.with_state(|state| {
                net.signed(state, &net.others[1], &|builder| {
                    builder.vote(&[("extraseat", 10_000)]).expect("a vote")
                })
            })],
            _ => Vec::new(),
        };
        world.relay.set_pool(&txs);
        let given = world.relay.set_sequence_at(slot);
        let height = world.forged(&service, slot).await;
        let header = world.relay.header(height);
        assert_eq!(
            header.validator_set_hash,
            expected_after(&world),
            "slot {slot}"
        );
        let after = world.relay.with_state(|state| state.set_sequence());
        assert_eq!(
            given, after,
            "slot {slot}: the view gave the block's sequence"
        );
        if after > 0 {
            producers_after.push(Address::from_bytes(header.producer));
        }
        seen.push((slot, given, after));
    }
    world.accepted(60);
    let first = seen
        .iter()
        .position(|(.., after)| *after == 1)
        .expect("the change takes effect within the chain");
    // The first check is in round 2 (slots 4 to 7); the change waits for its block to be final.
    assert!(
        seen[first].0 >= 8,
        "the effect comes at a later round start"
    );
    assert!(seen[..first].iter().all(|(.., after)| *after == 0));
    assert!(seen[first..].iter().all(|(.., after)| *after == 1));
    assert!(
        producers_after.contains(&entering),
        "the entering validator forges with its own key"
    );
}
