//! The first-start rebuild verifies the witness of the block it reads under the consensus keys the
//! forger holds for the validator (every key it holds, any schedule), never under a key the relay
//! names. These tests state the refusal: the relay serves, as the validator's latest block, a block
//! that the forger crate's block builder made for the validator and that a second, ordinary key
//! signed once (a valid signature by a key the forger does not hold). No byte of the block is
//! altered. The rebuild refuses with `WitnessNotListed`: no record written, nothing signed, the
//! attempt ends unsigned with the reason of a refused first start.
//!
//! The case of a forger that holds only the replacement key, while the block read was signed by the
//! key the replacement replaced, is refused the same way: a first start after a key rotation needs
//! the replaced key still held.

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

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use heartwood_crypto::blocks::decode_block;
use heartwood_crypto::transactions::public_key_of;
use heartwood_forger::first_start::FirstStartRefusal;
use heartwood_forger::forger_service::{AttemptEnd, SignFailure};
use rebuild_witness::{Scene, another_key, witness_verifies};

/// Every path under `root` (files and directories), so that a refusal can be shown to leave the
/// forger's directory as it was, whatever name a write would use.
fn paths_under(root: &Path) -> BTreeSet<PathBuf> {
    let mut found = BTreeSet::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path.clone());
            }
            found.insert(path);
        }
    }
    found
}

/// The validator's latest block is signed by a key that no round of the chain lists for it: the
/// rebuild refuses, writes no record and signs nothing.
async fn a_block_signed_by_an_unlisted_key_is_not_rebuilt_from(
    lifted: bool,
    update: bool,
    name: &str,
) {
    let scene = Scene::new(lifted, update, name).await;
    refused_for_the_block_signed_by_an_unlisted_key(scene, lifted).await;
}

/// The refusal of a block signed by a key the forger does not hold, which the relay serves in place
/// of the validator's latest block.
async fn refused_for_the_block_signed_by_an_unlisted_key(scene: Scene, lifted: bool) {
    let unlisted = another_key();
    let bytes = scene.serve_block_signed_by(&unlisted);
    let header = decode_block(&bytes, |_, _| true, true).unwrap().header;
    assert_eq!(header.finality_fields_are_zero(), !lifted);
    assert_eq!(header.height, scene.latest.0);
    assert_eq!(header.producer, *scene.validator.as_bytes());
    // The premise: the unlisted key signed it, and no key the chain lists for the validator did.
    assert!(witness_verifies(
        &scene.world.net,
        &bytes,
        &public_key_of(&unlisted.secret)
    ));
    assert!(!witness_verifies(
        &scene.world.net,
        &bytes,
        &scene.registered
    ));
    if let Some(replacement) = &scene.replacement {
        assert!(!witness_verifies(
            &scene.world.net,
            &bytes,
            &public_key_of(&replacement.secret)
        ));
    }
    let posted = scene.world.relay.posted().len();
    let before = paths_under(&scene.dir.dir);

    let end = scene.world.attempt(&scene.service, scene.slot).await;
    assert_eq!(
        end.expect("an attempt"),
        AttemptEnd::Unsigned(SignFailure::FirstStart(
            FirstStartRefusal::WitnessNotListed {
                height: scene.latest.0
            }
        ))
    );
    assert!(scene.record().is_none(), "no record is written");
    assert_eq!(
        paths_under(&scene.dir.dir),
        before,
        "nothing is written under the forger's directory"
    );
    assert!(scene.seen.lock().unwrap().is_empty(), "nothing is signed");
    assert_eq!(scene.world.relay.posted().len(), posted);
}

#[tokio::test]
async fn from_the_lift_a_block_signed_by_an_unlisted_key_is_not_rebuilt_from() {
    a_block_signed_by_an_unlisted_key_is_not_rebuilt_from(true, false, "rw-unlisted-lifted").await;
}

#[tokio::test]
async fn before_the_lift_a_block_signed_by_an_unlisted_key_is_not_rebuilt_from() {
    a_block_signed_by_an_unlisted_key_is_not_rebuilt_from(false, false, "rw-unlisted-before").await;
}

/// After a key update the chain lists two keys for the validator; a third key is still unlisted.
#[tokio::test]
async fn from_the_lift_after_a_key_update_a_third_key_is_still_unlisted() {
    a_block_signed_by_an_unlisted_key_is_not_rebuilt_from(true, true, "rw-unlisted-update").await;
}

/// The forger holds only the replacement key; the block it reads was signed by the key the
/// replacement replaced, which the chain lists but the forger no longer holds. The rebuild refuses:
/// the replaced key must still be held for a first start.
#[tokio::test]
async fn from_the_lift_a_block_of_the_replaced_key_is_refused_when_only_the_replacement_is_held() {
    let scene = Scene::new_holding_only_the_replacement(true, "rw-dropped-lifted").await;
    refused_for_the_block_signed_by_the_replaced_key(scene, true).await;
}

#[tokio::test]
async fn before_the_lift_a_block_of_the_replaced_key_is_refused_when_only_the_replacement_is_held()
{
    let scene = Scene::new_holding_only_the_replacement(false, "rw-dropped-before").await;
    refused_for_the_block_signed_by_the_replaced_key(scene, false).await;
}

async fn refused_for_the_block_signed_by_the_replaced_key(scene: Scene, lifted: bool) {
    let (height, bytes) = scene.latest.clone();
    let header = decode_block(&bytes, |_, _| true, true).unwrap().header;
    assert_eq!(header.finality_fields_are_zero(), !lifted);
    // The premise: the chain's own block, signed by the replaced key and not by the replacement.
    assert!(witness_verifies(
        &scene.world.net,
        &bytes,
        &scene.registered
    ));
    let replacement = scene.replacement.clone().expect("a replacement");
    assert!(!witness_verifies(
        &scene.world.net,
        &bytes,
        &public_key_of(&replacement.secret)
    ));
    let posted = scene.world.relay.posted().len();
    let before = paths_under(&scene.dir.dir);

    let end = scene.world.attempt(&scene.service, scene.slot).await;
    assert_eq!(
        end.expect("an attempt"),
        AttemptEnd::Unsigned(SignFailure::FirstStart(
            FirstStartRefusal::WitnessNotListed { height }
        ))
    );
    assert!(scene.record().is_none(), "no record is written");
    assert_eq!(
        paths_under(&scene.dir.dir),
        before,
        "nothing is written under the forger's directory"
    );
    assert!(scene.seen.lock().unwrap().is_empty(), "nothing is signed");
    assert_eq!(scene.world.relay.posted().len(), posted);
}
