//! The builder of finality proofs where a validator enters the set a second time. An entrant adds
//! no votes for the verifier until the header that seats it is final, each time it is seated: a
//! validator that is elected, leaves the set and is elected again is silent after its second
//! entry as after its first. `extraseat` is elected, resigns for a time and leaves, revokes the
//! resignation and is elected again; every final block is proven from the genesis point (before its
//! first entry), with and without the successor extension, and the production verifier accepts each
//! proof with the builder's finalizing height and extension. The same at 53 seats, at every ninth
//! block from the second entry's election on.
//!
//! Every block is made by the production builders and signed with its producer's valid key, and the
//! processor judges each one; nothing here alters a byte.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;
mod fin4_chain;
mod lifted;

use std::sync::Arc;

use fin4_chain::{Shape, assert_clean, builder, genesis_point, shaped_chain, stored, verdicts};
use lifted::{net_enforced, net_enforced_seats};

#[test]
fn a_validator_elected_a_second_time_is_proven_at_every_final_block_from_the_genesis_point() {
    let net = Arc::new(net_enforced(1));
    let shape = Shape {
        last: 110,
        leave: Some((4, 16)),
        ..Shape::default()
    };
    let blocks = shaped_chain(&net, &shape);
    let (_scratch, store, rows, state) = stored(&net, &blocks, "fin4-second-entry");
    let entrant = *net.others[0].address.as_bytes();
    let entries = rows.iter().filter(|r| r.entering == entrant).count();
    assert_eq!(entries, 2, "extraseat entered twice: {rows:?}");
    assert!(
        rows.iter().any(|r| r.leaving == entrant),
        "and left between"
    );
    let b = builder(&net, &store, &state);
    let genesis = genesis_point(&net);
    let all = verdicts(&net, &store, &b, (1, &genesis), 2..=b.finalized);
    assert_clean("from the genesis point", &all);
    assert!(all.accepted > 150, "{all:?}");
}

#[test]
fn the_same_at_53_seats() {
    let net = Arc::new(net_enforced_seats(53, 1));
    let shape = Shape {
        last: 700,
        leave: Some((10, 160)),
        ..Shape::default()
    };
    let blocks = shaped_chain(&net, &shape);
    let (_scratch, store, rows, state) = stored(&net, &blocks, "fin4-second-entry-53");
    let entrant = *net.others[0].address.as_bytes();
    let entered: Vec<_> = rows.iter().filter(|r| r.entering == entrant).collect();
    assert_eq!(entered.len(), 2, "extraseat entered twice: {rows:?}");
    let b = builder(&net, &store, &state);
    let genesis = genesis_point(&net);
    let heights = (entered[1].election_height..=b.finalized).step_by(9);
    let all = verdicts(&net, &store, &b, (1, &genesis), heights);
    assert_clean("53 seats, from the genesis point", &all);
    assert!(all.accepted > 20, "{all:?}");
}
