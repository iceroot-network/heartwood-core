//! The signing step of P-F4's model against the forger service itself: on the lifted chain of
//! `support/lifted_chain.rs` (every block built by the production forger, taken by the block
//! processor), the same relay answers are given to the service and to the model's signing step
//! (`support/pf4_model.rs`, the crate's own record store and rule functions in the slot loop's
//! order) and the two must agree on every attempt: signed or not, the refusal, the two heights of
//! the header and the record that is written. Relay answers are plain values (a prevoted height
//! below the recorded one, at or above the height, none at all; a latest block hidden or
//! invented, answered the same by both routes); the forger is stopped and started again at random.
//! No byte of a block or a view is altered. Over everything the service signed, no pair of one
//! validator's headers contradicts.
//!
//! Runs: `PF4_SERVICE_RUNS` (default 6) worlds of `PF4_SERVICE_SLOTS` (default 60) slots each.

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
#[path = "support/pf4_model.rs"]
mod pf4_model;

use common::Scratch;
use heartwood_crypto::blocks::header_id;
use heartwood_finality::HeaderVotes;
use heartwood_forger::forger_service::{AttemptEnd, SignFailure};
use heartwood_forger::signing_record_by_validator::ValidatorRecords;
use heartwood_primitives::Address;
use lifted_chain::{World, chain_of, first_start_service, hold_all, records_in};
use pf4_model::{Header, Inputs, Rng, Rules, Step, case_seed, contradicting_pairs, sign};

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// What one attempt's answers are.
#[derive(Debug, Clone, Copy)]
enum Answer {
    Honest,
    BelowRecord,
    AtHeight,
    Off,
    Above,
    LatestHidden,
    LatestInvented,
}

fn answer(r: &mut Rng) -> Answer {
    match r.below(100) {
        0..=49 => Answer::Honest,
        50..=61 => Answer::BelowRecord,
        62..=69 => Answer::AtHeight,
        70..=77 => Answer::Off,
        78..=85 => Answer::Above,
        86..=92 => Answer::LatestHidden,
        _ => Answer::LatestInvented,
    }
}

/// The signing step's outcomes the service and the model must share.
fn agree(step: &Step, end: &Result<AttemptEnd, String>, case: &str) {
    let service = match end {
        Ok(end) => end,
        // A relay answer the service cannot use ends the attempt with an error: nothing signed.
        Err(_) => {
            assert!(
                !matches!(step, Step::Signed(..) | Step::Resent(_)),
                "{case}: {step:?} but {end:?}"
            );
            return;
        }
    };
    match (step, service) {
        (Step::Signed(signed, _), AttemptEnd::Forged { height, .. }) => {
            assert_eq!(signed.height, *height, "{case}");
        }
        (Step::Resent(signed), AttemptEnd::Resent { height, .. }) => {
            assert_eq!(signed.height, *height, "{case}");
        }
        (Step::Skipped(skip), AttemptEnd::Unsigned(SignFailure::Skipped(found))) => {
            assert_eq!(skip, found, "{case}");
        }
        (
            Step::ViewNotBelowHeight,
            AttemptEnd::Unsigned(SignFailure::ViewNotBelowHeight { .. }),
        )
        | (Step::NoView, AttemptEnd::Unsigned(SignFailure::NoView)) => {}
        (Step::Restart(refusal), AttemptEnd::Unsigned(SignFailure::Restart(found))) => {
            assert_eq!(refusal, found, "{case}");
        }
        (
            Step::Slot,
            AttemptEnd::Unsigned(SignFailure::Refused { .. } | SignFailure::OutOfWindow { .. }),
        ) => {}
        // A validator with no record whose relay shows a block of it: the service rebuilds the
        // record from the chain and refuses with its own reason, the model with the restart
        // rule's. Neither signs.
        (Step::Restart(_), AttemptEnd::Unsigned(_) | AttemptEnd::OutOfSync) => {}
        (step, end) => panic!("{case}: the model says {step:?}, the service {end:?}"),
    }
}

#[tokio::test]
async fn the_models_signing_step_and_the_service_agree_on_every_attempt() {
    let runs = env_u64("PF4_SERVICE_RUNS", 6);
    let slots = env_u64("PF4_SERVICE_SLOTS", 60);
    let (mut signed, mut resent, mut refused, mut restarts, mut skipped) =
        (0u32, 0u32, 0u32, 0u32, 0u32);
    for run in 0..runs {
        let seed = case_seed(0x5E57, run);
        let mut r = Rng(seed);
        let world = World::new(true);
        let dir = Scratch::new(&format!("pf4-service-{run}"));
        let model_dir = Scratch::new(&format!("pf4-service-model-{run}"));
        let validators = hold_all(&world.net, None);
        let mut service = Some(first_start_service(
            &world.net,
            &world.relay,
            &world.clock,
            &dir,
            validators,
        ));
        let mut model: ValidatorRecords =
            ValidatorRecords::open(&model_dir.dir, &chain_of(&world.net))
                .expect("the model's records");
        let mut headers: Vec<Header> = Vec::new();
        let mut mint = 0u64;
        for slot in 1..=slots {
            if r.chance(120) {
                drop(service.take());
                service = Some(first_start_service(
                    &world.net,
                    &world.relay,
                    &world.clock,
                    &dir,
                    hold_all(&world.net, None),
                ));
                drop(model);
                model = ValidatorRecords::open(&model_dir.dir, &chain_of(&world.net))
                    .expect("the model's records");
                restarts += 1;
            }
            let slot = u32::try_from(slot).unwrap();
            let producer: Address = world.producer_of(slot);
            let height = world.relay.tip_height() + 1;
            let truth = world
                .relay
                .latest
                .lock()
                .unwrap()
                .get(&producer)
                .copied()
                .unwrap_or(0);
            let recorded = records_in(&world.net, &dir)
                .get(&producer)
                .map_or(0, |record| record.max_height_prevoted);
            let honest_mhp = world
                .relay
                .tally
                .lock()
                .unwrap()
                .expected_max_height_prevoted();
            let kind = answer(&mut r);
            let (mut own_latest, mut view_mhp) = (truth, Some(honest_mhp));
            match kind {
                Answer::Honest => {}
                Answer::BelowRecord => view_mhp = Some(recorded.saturating_sub(1 + r.below(3))),
                Answer::AtHeight => view_mhp = Some(height + r.below(2)),
                Answer::Off => view_mhp = None,
                Answer::Above => view_mhp = Some((honest_mhp + 1).min(height - 1)),
                Answer::LatestHidden => own_latest = 0,
                Answer::LatestInvented => own_latest = truth + 1 + r.below(4),
            }
            *world.relay.view.expected.lock().unwrap() = view_mhp;
            world
                .relay
                .view
                .off
                .store(view_mhp.is_none(), std::sync::atomic::Ordering::SeqCst);
            world
                .relay
                .latest
                .lock()
                .unwrap()
                .insert(producer, own_latest);
            let step = sign(
                &mut model,
                &chain_of(&world.net),
                producer,
                Rules::HONEST,
                Inputs {
                    slot: i64::from(slot),
                    own_latest,
                    height,
                    view_mhp,
                    first_start: true,
                },
                || {
                    mint += 1;
                    pf4_model::mint_block(seed, mint)
                },
            );
            let end = world.attempt(service.as_ref().unwrap(), slot).await;
            let case = format!("run {run} slot {slot} {kind:?}");
            agree(&step, &end, &case);
            match &step {
                Step::Signed(_, votes) => {
                    signed += 1;
                    let header = world.relay.header(votes.height);
                    let made = HeaderVotes {
                        height: header.height,
                        producer,
                        max_height_previously_forged: header.max_height_previously_forged,
                        max_height_prevoted: header.max_height_prevoted,
                        block_id: header_id(&header).expect("an id"),
                    };
                    assert_eq!(
                        made.max_height_previously_forged, votes.max_height_previously_forged,
                        "{case}"
                    );
                    assert_eq!(
                        made.max_height_prevoted, votes.max_height_prevoted,
                        "{case}"
                    );
                    let on_disk = records_in(&world.net, &dir);
                    let record = on_disk
                        .get(&producer)
                        .expect("a record of the block signed");
                    let modelled = model.get(&producer).expect("the model's record");
                    assert_eq!(
                        (
                            record.last.height,
                            record.last.slot,
                            record.max_height_previously_forged,
                            record.max_height_prevoted
                        ),
                        (
                            modelled.last.height,
                            modelled.last.slot,
                            modelled.max_height_previously_forged,
                            modelled.max_height_prevoted
                        ),
                        "{case}"
                    );
                    headers.push(Header {
                        validator: world.index_of(&producer),
                        votes: made,
                    });
                }
                Step::Resent(_) => resent += 1,
                Step::Skipped(_) => {
                    skipped += 1;
                    refused += 1;
                }
                _ => refused += 1,
            }
            if !matches!(step, Step::Signed(..)) {
                world.relay.latest.lock().unwrap().insert(producer, truth);
            }
        }
        assert!(contradicting_pairs(&headers).is_empty());
    }
    eprintln!(
        "P-F4 service: runs {runs} slots {slots} signed {signed} resent {resent} refused {refused} (skipped {skipped}) restarts {restarts}"
    );
    assert!(signed > 0 && refused > 0 && skipped > 0 && restarts > 0);
}
