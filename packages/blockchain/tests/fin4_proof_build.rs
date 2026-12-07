//! The builder of finality proofs over the store, on a chain by slot of four seats that enforces
//! finality with an election check every round: two validators are elected and seated in turn and a
//! seated validator updates its consensus key. For every final block the builder's proof from the
//! genesis point is verified by the production verifier (`proof::verify`) and gives the builder's
//! finalizing height; a block above the finalized height is not final; a successor proof gives the
//! point at its target, and the next proof from that point verifies too. A store that ran long and
//! dropped its undo records and a store fed the same blocks from the genesis block answer every
//! request with the same bytes, at every depth of that pruning.
//!
//! Every block is made by the production builders and signed with its producer's valid key, and the
//! processor judges each one; nothing here alters a byte.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;
mod fin4_chain;
mod lifted;

use std::sync::Arc;

use fin4_chain::{at, builder, changes_chain, genesis_point, stored, verified};
use heartwood_blockchain::commit::ChainStore;
use heartwood_blockchain::finality_proof::{Built, ProofBuilder};
use heartwood_database::ChainWrite;

/// Every answer of `builder` for the final blocks from the genesis point, with and without the
/// successor extension.
fn answers(store: &ChainStore, builder: &ProofBuilder<'_>) -> Vec<Built> {
    let mut all = Vec::new();
    for height in 2..=builder.finalized {
        for successor in [false, true] {
            all.push(
                builder
                    .build(at(store, 1), at(store, height), successor)
                    .unwrap(),
            );
        }
    }
    all
}

#[test]
fn the_builder_proves_every_final_block_and_the_verifier_agrees() {
    let net = Arc::new(lifted::net_enforced(1));
    let blocks = changes_chain(&net, 60);
    let (_scratch, store, rows, state) = stored(&net, &blocks, "fin4-proof-every");
    assert_eq!(rows.len(), 2);
    let builder = builder(&net, &store, &state);
    let point = genesis_point(&net);
    assert!(
        builder.finalized > rows[1].election_height,
        "both elections are final"
    );
    let mut extended = 0;
    for height in 2..=builder.finalized {
        let target = at(&store, height);
        for successor in [false, true] {
            let Built::Proof {
                target: proven,
                finalizing,
                complete,
                successor: ext,
                bytes,
            } = builder.build(at(&store, 1), target, successor).unwrap()
            else {
                panic!("no proof of the final block {height}");
            };
            assert!(complete && proven == target, "height {height}");
            let checked = verified(&net, &point, target, &bytes, successor);
            assert_eq!(checked.finalizing_height, finalizing, "height {height}");
            assert_eq!(checked.successor.is_some(), ext, "height {height}");
            if let Some(next) = checked.successor.filter(|_| height < builder.finalized) {
                extended += 1;
                // The successor point verifies the next proof, built from that block.
                let later = at(&store, builder.finalized);
                if let Built::Proof {
                    bytes, target: t, ..
                } = builder.build(target, later, false).unwrap()
                {
                    verified(&net, &next, t, &bytes, false);
                }
            }
        }
    }
    assert!(extended > 0, "some successor proofs are extended");
}

#[test]
fn a_block_above_the_finalized_height_is_not_final() {
    let net = Arc::new(lifted::net_enforced(1));
    let blocks = changes_chain(&net, 40);
    let (_scratch, store, _, state) = stored(&net, &blocks, "fin4-proof-above");
    let builder = builder(&net, &store, &state);
    assert!(builder.finalized < state.height());
    for height in builder.finalized + 1..=state.height() {
        let answer = builder
            .build(at(&store, 1), at(&store, height), false)
            .unwrap();
        assert_eq!(answer, Built::NotFinal, "height {height}");
    }
}

#[test]
fn a_resynced_store_and_a_long_running_store_answer_with_the_same_bytes() {
    let net = Arc::new(lifted::net_enforced(1));
    let blocks = changes_chain(&net, 60);
    let (_long, mut running, _, state) = stored(&net, &blocks, "fin4-proof-long");
    let (_fresh, synced, _, _) = stored(&net, &blocks, "fin4-proof-sync");
    let want = answers(&synced, &builder(&net, &synced, &state));
    let tip = state.height();
    for depth in [20, 0] {
        let mut chunk = running.database_mut().begin().expect("a chunk");
        chunk.delete_undo_below(tip - depth).expect("pruned");
        chunk.commit().expect("committed");
        let got = answers(&running, &builder(&net, &running, &state));
        assert!(got == want, "the answers differ at undo depth {depth}");
    }
}
