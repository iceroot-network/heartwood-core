//! The builder of finality proofs over chains drawn at random from a fixed seed: four seats, an
//! entrant that may update its consensus key, a second candidate that may be voted in and update its
//! own key, seats that miss their slots for a while, and the first entrant leaving the set and
//! entering again. Every final block of each chain is proven from the genesis point, with and
//! without the successor extension, and the production verifier accepts each proof with the
//! builder's finalizing height and extension. The shapes are drawn from the seeds below; the
//! network's accounts and keys are drawn afresh in each run, as in every test of this harness.
//!
//! Every block is made by the production builders and signed with its producer's valid key, and the
//! processor judges each one; nothing here alters a byte.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;
mod fin4_chain;
mod lifted;

use std::sync::Arc;

use fin4_chain::{Shape, assert_clean, builder, genesis_point, shaped_chain, stored, verdicts};
use lifted::net_enforced;

/// A small deterministic generator (SplitMix64).
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number below `n`.
    fn below(&mut self, n: u32) -> u32 {
        u32::try_from(self.next() % u64::from(n)).unwrap()
    }

    /// A number below `n` two times in three, else none.
    fn maybe(&mut self, n: u32) -> Option<u32> {
        (self.below(3) > 0).then(|| self.below(n))
    }
}

/// The shape of seed `seed`. The key update comes before a resignation, so the entrant updates its
/// key while it holds its first seat.
fn shape(seed: u64) -> Shape {
    let mut d = Draw(seed);
    let update = d.maybe(8);
    let vote = d.maybe(12);
    let second_update = d.maybe(8);
    let misses = d.below(3);
    let miss = (0..misses)
        .map(|_| {
            (
                usize::try_from(d.below(3)).unwrap(),
                d.below(16),
                4 + d.below(9),
            )
        })
        .collect();
    let leave = (d.below(3) == 0).then(|| {
        let resign = 8 + d.below(8);
        (resign, resign + 6 + d.below(10))
    });
    Shape {
        last: 100,
        update,
        vote,
        second_update,
        miss,
        leave,
    }
}

fn proven(seed: u64) {
    let net = Arc::new(net_enforced(1));
    let shape = shape(seed);
    let blocks = shaped_chain(&net, &shape);
    let (_scratch, store, rows, state) = stored(&net, &blocks, &format!("fin4-drawn-{seed}"));
    let b = builder(&net, &store, &state);
    let genesis = genesis_point(&net);
    let all = verdicts(&net, &store, &b, (1, &genesis), 2..=b.finalized);
    let what = format!(
        "seed {seed}, {shape:?}, {} elections took effect",
        rows.len()
    );
    assert_clean(&what, &all);
    assert!(all.accepted > 0, "{what}");
}

#[test]
fn drawn_chains_1_and_2_are_proven_at_every_final_block() {
    proven(1);
    proven(2);
}

#[test]
fn drawn_chains_3_and_4_are_proven_at_every_final_block() {
    proven(3);
    proven(4);
}

#[test]
fn drawn_chains_5_and_6_are_proven_at_every_final_block() {
    proven(5);
    proven(6);
}

#[test]
fn drawn_chains_7_and_8_are_proven_at_every_final_block() {
    proven(7);
    proven(8);
}
