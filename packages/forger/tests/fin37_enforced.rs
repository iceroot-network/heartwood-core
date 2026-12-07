//! The production forger on a chain whose milestone file enforces finality from the lift
//! (`finality.fieldsFrom` and `finality.rulesFrom` in the first entry): every block it signs carries
//! the previous height its validator signed and the expected prevoted height of the relay's view,
//! so header rules 2 and 3 hold on every block and the processor, which refuses a block that breaks
//! either where finality is enforced, takes the whole chain.
//!
//! The relay is the stand-in of `support/lifted_chain.rs`, whose processor reads the chain it holds
//! as the chain a block extends; its view is the finality crate's tally of that chain. Every block is
//! built from legal inputs through the production path; no byte of a block or a view is altered.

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

use std::collections::BTreeMap;

use common::Scratch;
use heartwood_primitives::Address;
use lifted_chain::{World, first_start_service, hold_all};

/// Five rounds of four slots with single and double missed slots: the forger holding every
/// validator, started without records under the first-start flag, forges every other slot; each
/// block names its producer's previous block on the chain and the expected prevoted height, and the
/// processor of the enforcing network takes every one; a height above the genesis block is final.
#[tokio::test]
async fn the_forger_s_chain_is_taken_whole_where_finality_is_enforced() {
    let world = World::lift_enforced();
    assert!(world.net.milestones.enforces_finality_rules_at(2));
    let dir = Scratch::new("fin37-enforced-forger");
    let service = first_start_service(
        &world.net,
        &world.relay,
        &world.clock,
        &dir,
        hold_all(&world.net, None),
    );
    let missed = [3, 9, 10, 14];
    let slots: Vec<u32> = (1..20).filter(|slot| !missed.contains(slot)).collect();
    let mut previous: BTreeMap<Address, u32> = BTreeMap::new();
    for (n, slot) in slots.iter().enumerate() {
        world
            .relay
            .set_pool(&[world.transfer(n % 3, 1_000 + n as u128)]);
        let height = world.forged(&service, *slot).await;
        let header = world.relay.header(height);
        let producer = Address::from_bytes(header.producer);
        assert_eq!(
            header.max_height_previously_forged,
            previous.get(&producer).copied().unwrap_or(0),
            "height {height}"
        );
        assert_eq!(
            header.max_height_prevoted,
            world.relay.expected_at.lock().unwrap()[&height],
            "height {height}"
        );
        previous.insert(producer, height);
    }
    world.accepted(slots.len());
    assert_eq!(world.relay.tip_height() as usize, slots.len() + 1);
    // On a chain that enforces finality the relay's view reads the state's own tally.
    let finalized = world
        .relay
        .with_state(|state| state.finalized_height())
        .expect("the state keeps a tally");
    assert!(finalized > 1, "a height above the genesis block is final");
}
