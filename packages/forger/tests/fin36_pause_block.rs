//! A block of a paused round that carries a kind off the pause list, through the production forger
//! and the real processor (`docs/finality.md` section 13).
//!
//! The network enforces finality from height 1 with the stall alert at 1 round and the pause at 2.
//! The forger holds two of the four validators, so no height ever reaches the prevotes that finalize
//! it, the finalized height stays at the anchor and the chain is paused from round 3. In the free
//! rounds the forger's blocks carry no transaction and the processor takes them. In the first
//! paused round the relay's pool holds one valid transfer, a kind off the pause list: the
//! production assembler puts it in the block, the production signer signs it, and the processor
//! refuses transaction 0 with `paused`; the tip does not move. A block of the next held slot, with
//! the pool emptied, is taken: the refusal is of the kind and not of the round.
//!
//! The list of transactions is a plain list of valid transactions, and no byte of a block is
//! changed after it was signed: the test code chooses the pool and the clock and nothing else.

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

use common::Scratch;
use heartwood_blockchain::ProcessError;
use heartwood_blockchain::chain_state::round_rules;
use heartwood_forger::forger_service::AttemptEnd;
use heartwood_state::finality::stall::Pause;
use lifted_chain::{World, first_start_service, hold_all};

/// The round the clock's slot is in, on the chain at its tip.
fn round_of(world: &World, slot: u32) -> u32 {
    let rules = world.relay.with_state(|state| {
        round_rules(&world.net.milestones, state.height() + 1).expect("round rules")
    });
    rules
        .scheme()
        .round_of_slot(slot, u32::from(rules.seats()))
        .expect("a round")
}

#[tokio::test]
async fn a_paused_block_that_carries_a_kind_off_the_pause_list_is_refused_by_the_processor() {
    let world = World::stalling(1);
    assert!(world.net.milestones.enforces_finality_rules_at(2));
    let dir = Scratch::new("fin36-pause-block");
    let held = hold_all(&world.net, None).into_iter().take(2).collect();
    let service = first_start_service(&world.net, &world.relay, &world.clock, &dir, held);
    let ours = [
        world.net.validators[0].account.address,
        world.net.validators[1].account.address,
    ];

    let mut free_blocks = 0;
    let mut refused = None;
    for slot in 1..60 {
        if !ours.contains(&world.producer_of(slot)) {
            continue;
        }
        let round = round_of(&world, slot);
        let pause = world.relay.with_state(|state| state.pause_at(round));
        if pause == Pause::Free {
            // Free rounds: an empty block is taken.
            world.forged(&service, slot).await;
            free_blocks += 1;
            continue;
        }
        match refused {
            None => {
                // The first paused round: a valid transfer in the pool, a kind off the list.
                let tip = world.relay.tip_height();
                world.relay.set_pool(&[world.transfer(0, 1_000)]);
                let end = world.attempt(&service, slot).await;
                assert!(
                    matches!(end, Ok(AttemptEnd::Forged { height, .. }) if height == tip + 1),
                    "slot {slot}: {end:?}"
                );
                let outcomes = world.relay.outcomes.lock().unwrap();
                let last = outcomes.last().expect("the processor was given the block");
                assert!(
                    matches!(
                        last,
                        Err(ProcessError::Transaction {
                            index: 0,
                            code: "paused"
                        })
                    ),
                    "slot {slot}: {last:?}"
                );
                drop(outcomes);
                assert_eq!(
                    world.relay.tip_height(),
                    tip,
                    "the refused block is not taken"
                );
                refused = Some(slot);
            }
            Some(_) => {
                // The next held slot of a paused round, nothing in the pool: the block is taken.
                world.relay.set_pool(&[]);
                world.forged(&service, slot).await;
                break;
            }
        }
    }
    assert!(free_blocks > 0, "the free rounds carried blocks");
    assert!(refused.is_some(), "the chain reached a paused round");
    assert_eq!(
        world.relay.with_state(|state| state.finalized_height()),
        Some(1),
        "the finalized height never advanced"
    );
}
