//! The first-start rebuild reads the validator's latest block from the relay and writes the record
//! from it. These tests pin what the rebuild does with a block whose witness is the signature of a
//! key the chain lists for the validator: the record is written from the block, before the
//! validator's first signature, on a chain whose header carries the finality fields (the lifted
//! layout) and on one before the lift. They also state, as a premise the assertions check, which key
//! signed the block.
//!
//! The cases of a block signed by a key the forger does not hold are in
//! `tests/rebuild_witness_unlisted.rs`: the rebuild verifies the witness under the keys the forger
//! holds and refuses otherwise.
//!
//! Every block is built by the production path; a block of the chain is signed by the forger, and
//! no byte of a block is altered.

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
#[path = "support/rebuild_witness.rs"]
mod rebuild_witness;

use heartwood_crypto::blocks::decode_block;
use heartwood_crypto::transactions::public_key_of;
use rebuild_witness::{Scene, witness_verifies};

/// The key of the validator is the one the network registered and it signed its latest block. The
/// first-start forger writes the record from that block before the validator signs, and the
/// validator then forges its block.
async fn a_block_signed_by_the_listed_key_rebuilds_the_record_from_it(lifted: bool, name: &str) {
    let scene = Scene::new(lifted, false, name).await;
    let (height, bytes) = scene.latest.clone();
    let header = decode_block(&bytes, |_, _| true, true).unwrap().header;
    assert_eq!(header.finality_fields_are_zero(), !lifted);
    assert!(witness_verifies(
        &scene.world.net,
        &bytes,
        &scene.registered
    ));
    assert!(scene.record().is_none(), "no record before the start");

    let forged = scene.world.forged(&scene.service, scene.slot).await;
    assert!(forged > height);

    // The signer found the rebuilt record on disk at its signature: the validator's block as the
    // chain holds it, with the heights of its header and no confirmation.
    let seen = scene.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "one signature of the validator");
    let text = seen[0].clone().expect("a record on disk at the signature");
    let rebuilt =
        heartwood_forger::signing_record_by_validator::SigningRecordByValidator::from_text(
            text.as_bytes(),
        )
        .expect("a record");
    assert_eq!(rebuilt.last.height, height);
    assert_eq!(rebuilt.last.bytes, bytes);
    assert_eq!(rebuilt.key_id, scene.registered.key_id());
    assert_eq!(rebuilt.confirmed_at, None);
    assert_eq!(
        (
            rebuilt.max_height_previously_forged,
            rebuilt.max_height_prevoted
        ),
        (
            header.max_height_previously_forged,
            header.max_height_prevoted
        )
    );
    // Then the record is the new block's, as after any signature.
    let after = scene.record().expect("a record");
    assert_eq!(after.last.height, forged);
    assert_eq!(after.max_height_previously_forged, height);
    scene.world.accepted(4);
}

#[tokio::test]
async fn from_the_lift_a_block_signed_by_the_listed_key_rebuilds_the_record_from_it() {
    a_block_signed_by_the_listed_key_rebuilds_the_record_from_it(true, "rw-listed-lifted").await;
}

#[tokio::test]
async fn before_the_lift_a_block_signed_by_the_listed_key_rebuilds_the_record_from_it() {
    a_block_signed_by_the_listed_key_rebuilds_the_record_from_it(false, "rw-listed-before").await;
}

/// The validator named a replacement key in its block of slot 1, which signed with the key it
/// registered; the replacement is enacted by the start of round 2. The chain lists both keys for
/// the validator, the registered key for round 1 and the replacement from round 2. The first-start
/// forger signs round 2 with the replacement and rebuilds the record from the block of round 1,
/// which the replaced key signed: the record is written from it, under the key in force.
async fn a_block_signed_by_the_replaced_key_rebuilds_the_record_from_it(lifted: bool, name: &str) {
    let scene = Scene::new(lifted, true, name).await;
    let replacement = scene.replacement.clone().expect("a replacement");
    let (height, bytes) = scene.latest.clone();
    let header = decode_block(&bytes, |_, _| true, true).unwrap().header;
    assert_eq!(header.finality_fields_are_zero(), !lifted);
    // The premise: the replaced key signed the block, and the replacement did not.
    assert!(witness_verifies(
        &scene.world.net,
        &bytes,
        &scene.registered
    ));
    let replacement_key = public_key_of(&replacement.secret);
    assert!(!witness_verifies(
        &scene.world.net,
        &bytes,
        &replacement_key
    ));
    // The chain lists the replacement for the validator in round 2.
    let round = scene.world.relay.round_at(scene.slot);
    let wallet = round
        .validators
        .iter()
        .find(|wallet| wallet.address(heartwood_primitives::Hrp::Tice).unwrap() == scene.validator)
        .expect("the validator is seated");
    assert_eq!(
        wallet.enacted_consensus_key_id().unwrap(),
        Some(replacement_key.key_id())
    );

    let forged = scene.world.forged(&scene.service, scene.slot).await;
    assert!(forged > height);

    let seen = scene.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "one signature of the validator");
    let text = seen[0].clone().expect("a record on disk at the signature");
    let rebuilt =
        heartwood_forger::signing_record_by_validator::SigningRecordByValidator::from_text(
            text.as_bytes(),
        )
        .expect("a record");
    assert_eq!(rebuilt.last.height, height);
    assert_eq!(rebuilt.last.bytes, bytes);
    // The record names the key in force, which signs next, not the key of the block.
    assert_eq!(rebuilt.key_id, replacement_key.key_id());
    assert_eq!(rebuilt.confirmed_at, None);
    assert_eq!(
        (
            rebuilt.max_height_previously_forged,
            rebuilt.max_height_prevoted
        ),
        (
            header.max_height_previously_forged,
            header.max_height_prevoted
        )
    );
    scene.world.accepted(4);
    // The replacement signed the block of round 2.
    let next = scene.world.relay.blocks.lock().unwrap()[&forged].clone();
    assert!(witness_verifies(&scene.world.net, &next, &replacement_key));
}

#[tokio::test]
async fn from_the_lift_a_block_signed_by_the_replaced_key_rebuilds_the_record_from_it() {
    a_block_signed_by_the_replaced_key_rebuilds_the_record_from_it(true, "rw-replaced-lifted")
        .await;
}

#[tokio::test]
async fn before_the_lift_a_block_signed_by_the_replaced_key_rebuilds_the_record_from_it() {
    a_block_signed_by_the_replaced_key_rebuilds_the_record_from_it(false, "rw-replaced-before")
        .await;
}
