//! The builder of finality proofs across a recovery record (`docs/finality.md` sections 14.2 and
//! 15, `docs/spec/api.md` 4.28): a network of four seats that enforces finality runs to the end of
//! round 4 (its last slot left empty); a release appends a record of round 5 whose anchor is the
//! finalized height there, and the opener of round 5 (the crossing block, height `r`, right after
//! the header that finalizes the anchor) applies it. A proof is refused with the round of the
//! record exactly when the record's block lies above the trusted block and at or below the header
//! at which the target becomes final; when only the successor extension would cross it, the proof
//! is answered without the extension. Each side of each boundary is tested: the record just below
//! the trusted block, at it, between the two blocks, at the target, between the target and its
//! finalizing header, just above that header, and only in the extension. The record at the
//! finalizing header itself does not occur on a chain: the crossing block re-anchors the tally at
//! the record's anchor and makes no block final, which the test shows. A record decided void (its
//! anchor below the finalized height) refuses nothing.
//!
//! A proof that is answered is verified by the production verifier: from the genesis point below
//! the record, and above it from the point a verifier holds after taking the release's record (the
//! record's set at its set id; no account record changes on this chain). Every block is made by
//! the production builders and signed with its producer's valid key, the processor judges each one
//! and the node's writer stores it; every record is a plain value of a release's milestone file.

#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod common;
mod fin4_chain;
mod lifted;

use common::Net;
use fin4_chain::{at, builder, genesis_point, prove_every_final_block, stored, verified};
use heartwood_blockchain::ChainStore;
use heartwood_blockchain::finality_proof::{Built, ProofBuilder, proof_params};
use heartwood_crypto::blocks::BlockId;
use heartwood_database::ChainRead;
use heartwood_finality::proof::TrustedPoint;
use heartwood_primitives::Address;
use lifted::{Lifted, milestones_enforced_released, net_enforced, producer_in};

/// The election check every 24 rounds: none in the rounds these chains run.
const CADENCE: u32 = 24;
/// The last slot of round 4 (four seats; round `1 + slot / 4`).
const LAST_OF_ROUND_FOUR: u32 = 15;
/// The height of a release's entry that the chains here never reach.
const FAR: u32 = 100_000;
/// The last slot of the chains.
const LAST: u32 = 44;
/// The round of the record.
const ROUND: u32 = 5;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The entry of a release with the record of round 5, set id 2, the anchor `(anchor, id)` and the
/// accounts `validators`, as a later entry of the milestone file.
fn entry((anchor, id): (u32, [u8; 32]), validators: &[Address]) -> String {
    let mut sorted = validators.to_vec();
    sorted.sort();
    let list: Vec<String> = sorted
        .iter()
        .map(|a| format!("\"{}\"", hex(a.as_bytes())))
        .collect();
    format!(
        r#", {{"height": {FAR}, "finality.recovery": {{"round": {ROUND}, "setId": 2,
        "anchor": {{"height": {anchor}, "blockId": "{}"}}, "validators": [{}]}}}}"#,
        hex(&id),
        list.join(", ")
    )
}

/// The chain of a release whose record of round 5 anchors at the finalized height after round 4
/// (applied) or one below it (void), with a block in every slot to [`LAST`] but the last slot of
/// round 4 (so that the crossing block follows the header that finalizes the anchor): the release,
/// the blocks, the finalized height after the block at each height, and the crossing block's
/// height.
fn across(applied: bool) -> (Net, Vec<Vec<u8>>, Vec<u32>, u32) {
    let base = net_enforced(CADENCE);
    let mut chain = Lifted::new(&base);
    for slot in 1..LAST_OF_ROUND_FOUR {
        chain.accept(slot, &[]);
    }
    let finalized = chain.state.finalized_height().expect("a tally");
    let anchor = if applied { finalized } else { finalized - 1 };
    let id = producer_in(&base, &chain.blocks, anchor)
        .expect("a block")
        .id;
    let set: Vec<Address> = base.validators.iter().map(|v| v.account.address).collect();
    let (blocks, crossing) = (chain.blocks.clone(), chain.state.height() + 1);
    let net = base.released(milestones_enforced_released(
        CADENCE,
        &entry((anchor, id), &set),
    ));
    let mut chain = Lifted::new(&net);
    let mut fins = vec![0, 1];
    for bytes in blocks {
        chain
            .apply(bytes)
            .expect("the same block under the release");
        fins.push(chain.state.finalized_height().expect("a tally"));
    }
    for slot in LAST_OF_ROUND_FOUR + 1..=LAST {
        chain.accept(slot, &[]);
        fins.push(chain.state.finalized_height().expect("a tally"));
    }
    assert_eq!(chain.state.height(), LAST);
    let blocks = chain.blocks;
    (net, blocks, fins, crossing)
}

/// The height of the header at which the block at `target` became final on the node's tally.
fn finalizing(fins: &[u32], target: u32) -> u32 {
    (1..fins.len())
        .find(|h| fins[*h] >= target)
        .and_then(|h| u32::try_from(h).ok())
        .expect("a final block")
}

/// The trusted point of a verifier that took the release's record, at the block at `height` above
/// it: the record's set (the genesis validators with their keys, which no update changed) at its
/// set id, the block's round and id; the account records are the genesis block's, which no
/// transaction of this chain changed.
fn point_after_record(net: &Net, store: &ChainStore, height: u32) -> TrustedPoint {
    let params = proof_params(&net.milestones).expect("an enforcing chain");
    let block = (store.database().block_at(height))
        .expect("a read")
        .expect("a block")
        .block;
    let mut point = genesis_point(net);
    point.height = height;
    point.round = params.round_of(block.timestamp);
    point.block_id = BlockId::from_bytes(block.id);
    point.sequence = 2;
    point.set_hash = point.table_hash();
    point
}

#[test]
fn an_applied_record_refuses_a_proof_exactly_between_the_trusted_block_and_the_finalizing_header() {
    let (net, blocks, fins, r) = across(true);
    let (_scratch, store, _, state) = stored(&net, &blocks, "fin4-proof-recovery-applied");
    let decided = store.database().recovery_decisions().expect("read");
    assert_eq!(decided.len(), 1);
    assert!(decided[0].applied && decided[0].round == ROUND && decided[0].height == r);
    let b = builder(&net, &store, &state);
    let anchor = fins[usize::try_from(r - 1).expect("an index")];
    assert!(b.finalized > r + 8, "finality goes on after the record");
    let refused = Built::CrossesRecovery(ROUND);
    let ask = |trusted: u32, target: u32, successor: bool| {
        (b.build(at(&store, trusted), at(&store, target), successor)).expect("a read")
    };
    let genesis = genesis_point(&net);

    // The crossing block makes no block final: no target has its finalizing header at `r`.
    assert_eq!(fins[usize::try_from(r).expect("an index")], anchor);
    assert!((2..=b.finalized).all(|t| finalizing(&fins, t) != r));

    // The record just above the finalizing header: the proof, final at `r - 1`.
    assert_eq!(finalizing(&fins, anchor), r - 1, "{fins:?}");
    let Built::Proof {
        finalizing: f,
        complete: true,
        successor: false,
        bytes,
        ..
    } = ask(1, anchor, false)
    else {
        panic!("no proof of {anchor}");
    };
    assert_eq!(f, r - 1);
    let checked = verified(&net, &genesis, at(&store, anchor), &bytes, false);
    assert_eq!(checked.finalizing_height, r - 1);

    // The record only in the extension: the proof without it.
    let Built::Proof {
        successor: false,
        bytes,
        ..
    } = ask(1, anchor, true)
    else {
        panic!("no proof of {anchor}");
    };
    let checked = verified(&net, &genesis, at(&store, anchor), &bytes, true);
    assert!(checked.successor.is_none());
    // An early block whose extension ends below the record is extended as usual.
    let Built::Proof {
        successor: true,
        bytes,
        ..
    } = ask(1, 2, true)
    else {
        panic!("no extended proof of 2");
    };
    assert!(
        verified(&net, &genesis, at(&store, 2), &bytes, true)
            .successor
            .is_some()
    );
    // Every block final below the record from the genesis point.
    let below = ProofBuilder {
        finalized: anchor,
        ..builder(&net, &store, &state)
    };
    assert!(prove_every_final_block(&net, &store, &below, (1, &genesis)) > 0);

    // The record between the target and its finalizing header, at the target, and between the
    // trusted block and the target.
    for target in anchor + 1..=b.finalized {
        for successor in [false, true] {
            assert_eq!(ask(1, target, successor), refused, "target {target}");
            assert_eq!(ask(anchor, target, successor), refused, "target {target}");
        }
    }
    assert!(
        finalizing(&fins, anchor + 1) > r,
        "a target below the record, final above it"
    );
    assert_eq!(ask(r - 1, r, false), refused);
    assert_eq!(ask(r - 1, b.finalized, true), refused);

    // The record at the trusted block and just below it: every final block above is proven.
    for trusted in [r, r + 1] {
        let point = point_after_record(&net, &store, trusted);
        let extended = prove_every_final_block(&net, &store, &b, (trusted, &point));
        assert!(extended > 0, "trusted {trusted}");
    }
}

#[test]
fn a_void_record_refuses_no_proof() {
    let (net, blocks, _, crossing) = across(false);
    let (_scratch, store, _, state) = stored(&net, &blocks, "fin4-proof-recovery-void");
    let decided = store.database().recovery_decisions().expect("read");
    assert_eq!(decided.len(), 1);
    assert!(!decided[0].applied && decided[0].height == crossing);
    let b = builder(&net, &store, &state);
    assert!(b.finalized > LAST_OF_ROUND_FOUR + 10);
    let extended = prove_every_final_block(&net, &store, &b, (1, &genesis_point(&net)));
    assert!(extended > 0);
}
