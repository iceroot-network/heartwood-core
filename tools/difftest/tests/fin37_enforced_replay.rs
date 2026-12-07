//! The forge replay of an enforcing chain against the finality reference: the production forger
//! (`heartwood_forger::ForgerService`, holding every validator, started without records under the
//! first-start flag) forges a chain by slot whose milestones lift the finality fields at height 1
//! and enforce finality from the lift (`finality.rulesFrom`), with missed slots, over the forger's
//! test relay (`packages/forger/tests/support`), which hands every block to the block processor
//! with the chain it holds as the chain a block extends, and answers the finality view from the
//! finality crate's tally of its chain. The chain's headers are then handed to the finality
//! reference (`tools/finality-ref`, through `difftest finality compare`), which must find at every
//! block the expected prevoted height the forger wrote, and the two tallies must agree at every
//! height.
//!
//! The processor takes every block, so header rules 1 to 4 hold on every one where finality is
//! enforced: an honest chain is unaffected by the refusals of rules 2 and 3. Nothing here is
//! crafted: the blocks are the forger's, signed with the network's registered keys, and the view is
//! the tally's.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../../packages/blockchain/tests/common/mod.rs"]
mod common;
#[path = "../../../packages/forger/tests/support/lifted_chain.rs"]
mod lifted_chain;

use std::collections::BTreeMap;

use common::Scratch;
use heartwood_difftest::lockstep::finality_cmd::{
    Chain, Step, compare, reference_request, run_reference,
};
use heartwood_primitives::Address;
use lifted_chain::{World, finality_params, first_start_service, hold_all};

/// Ten rounds of four slots, with single slots missed in several rounds and runs of two and three
/// missed slots in others, on the enforcing network: the chain is forged through the production path,
/// taken whole by the processor and replayed by the reference.
#[tokio::test]
async fn where_finality_is_enforced_the_forger_s_chain_is_taken_and_agrees_with_the_reference() {
    let world = World::lift_enforced();
    assert!(world.net.milestones.enforces_finality_rules_at(2));
    let dir = Scratch::new("fin37-enforced-replay");
    let service = first_start_service(
        &world.net,
        &world.relay,
        &world.clock,
        &dir,
        hold_all(&world.net, None),
    );
    let missed = [3, 6, 7, 13, 18, 25, 26, 27, 33];
    let slots: Vec<u32> = (1..40).filter(|slot| !missed.contains(slot)).collect();
    for slot in &slots {
        world.forged(&service, *slot).await;
    }
    world.accepted(slots.len());
    let tip = world.relay.tip_height();
    assert_eq!(tip as usize, slots.len() + 1);

    // The validators by number, in the order of their accounts (the comparison's accounts keep
    // the order of the numbers).
    let mut accounts: Vec<Address> = world
        .net
        .validators
        .iter()
        .map(|v| v.account.address)
        .collect();
    accounts.sort();
    let number = |account: &Address| -> u32 {
        u32::try_from(
            accounts
                .iter()
                .position(|a| a == account)
                .expect("a validator")
                + 1,
        )
        .expect("a number")
    };
    let mut previous: BTreeMap<Address, u32> = BTreeMap::new();
    let mut steps = Vec::new();
    for height in 2..=tip {
        let header = world.relay.header(height);
        let producer = Address::from_bytes(header.producer);
        // The forger's previous forged height is the producer's previous block on this chain (0
        // for its first: it starts with no record and no block).
        assert_eq!(
            header.max_height_previously_forged,
            previous.get(&producer).copied().unwrap_or(0),
            "height {height}"
        );
        assert_ne!(header.validator_set_hash, [0; 32], "height {height}");
        previous.insert(producer, height);
        steps.push(Step::Apply {
            producer: number(&producer),
            mhpf: header.max_height_previously_forged,
            mhp: header.max_height_prevoted,
        });
    }
    let chain = Chain {
        name: "enforced-forge-replay".to_owned(),
        params: finality_params(),
        anchor: 1,
        members: (1..=u32::try_from(accounts.len()).expect("seats")).collect(),
        steps,
        rounds: Vec::new(),
    };

    // The reference's tally: before each header its expected prevoted height is the one the
    // header carries.
    let reference =
        run_reference(&reference_request(std::slice::from_ref(&chain))).expect("the reference");
    let after = &reference[0];
    assert_eq!(after.len(), chain.steps.len());
    let mut expected = chain.anchor;
    for (i, (step, state)) in chain.steps.iter().zip(after).enumerate() {
        let Step::Apply { mhp, .. } = step else {
            panic!("a chain without seat changes");
        };
        let state = state.as_ref().expect("the reference applies the header");
        assert_eq!(*mhp, expected, "height {}", i + 2);
        assert!(state.mhp_ok, "height {}", i + 2);
        expected = state.expected;
    }
    // The finality crate and the reference agree at every height (with the last steps taken back
    // and applied again), every header carries the expected height, and a height above the
    // genesis block is final.
    let note = compare(&chain).expect("the two tallies agree");
    eprintln!("enforced forge replay: {note}");
    assert!(
        note.contains(", 0 headers without the expected MHP"),
        "{note}"
    );
    assert!(!note.contains("nothing finalized"), "{note}");
    assert!(expected > 1, "the expected prevoted height moved: {note}");
}
