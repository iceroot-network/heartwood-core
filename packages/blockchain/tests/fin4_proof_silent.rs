//! The builder of finality proofs over validators seated by an election (`docs/finality.md` section
//! 15, the silent seat): such a validator is unbound for a verifier whose point descends from the
//! genesis point, so its updates and record changes are judged by inclusion and possession only, and
//! while a key update of it is in force and its block is not yet final its headers add no votes.
//!
//! - A registered validator rotates its account key while it holds no
//!   seat, is elected and seated, and then registers a second key signed with its rotated key. Every
//!   final block (65) is proven from the genesis point, with and without the successor extension,
//!   and the production verifier accepts each one with the builder's finalizing height.
//! - The same entrant first updates its consensus key, signed with its rotated account key. Its
//!   headers wait for the update's block to be final, so the verifier's finalizing header is never
//!   before the node's and lies after it for some blocks; the builder answers the verifier's.
//!
//! Every block is made by the production builders and signed with its producer's valid key; every
//! transaction is made by the production transaction builder and signed with the account's valid
//! keys; the processor judges each one. Nothing here alters a byte.

#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used
)]

mod common;
mod fin4_chain;
mod lifted;

use std::sync::Arc;

use common::{Actor, Net};
use fin4_chain::{
    TIP_TAIL, at, builder, changes_chain, every_final_block_is_proven_within_the_tail,
    genesis_point, prove_every_final_block, stored, verified,
};
use heartwood_blockchain::finality_proof::Built;
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::RotateTarget;
use heartwood_finality::proof::codec::{Event, Proof};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, Amount, AnySecretKey, KeyRole};
use heartwood_state::State;
use lifted::{Lifted, net_enforced};
use zeroize::Zeroizing;

fn key2(a: u8, b: u8) -> AnySecretKey {
    let mut seed = [0_u8; 32];
    for (i, byte) in (0_u8..).zip(seed.iter_mut()) {
        *byte = i.wrapping_mul(13).wrapping_add(7);
    }
    seed[0] = a;
    seed[1] = b;
    seed[2] = 0xA5;
    AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(seed)))
}

fn proven(
    net: &Net,
    state: &State,
    address: Address,
    role: KeyRole,
    secret: &AnySecretKey,
) -> heartwood_crypto::transactions::types::ProvenKey {
    let nonce = (state.ledger().account(&address)).map_or(0, |a| a.nonce()) + 1;
    Builder::new(
        address,
        nonce,
        Amount::ZERO,
        &net.chain_scope,
        &net.tx_rules,
    )
    .prove(role, secret)
    .expect("a proof")
}

/// The chain: `others[0]` registers, rotates its account key with no seat, is voted for,
/// elected and seated, then registers a second key signed with its rotated key; with `update`, it
/// first updates its consensus key in its first block with a seat, signed with the rotated key.
/// The node's finalized height after each block (from height 2).
fn entrant_chain(net: &Net, update: bool) -> (Vec<Vec<u8>>, Vec<u32>, u32) {
    let mut chain = Lifted::new(net);
    let entrant = net.others[0].address;
    let reg = chain.register(0, "extraseat");
    chain.accept(1, &[reg]);
    let mut fins = vec![chain.state.finalized_height().unwrap()];
    let k = proven(net, &chain.state, entrant, KeyRole::Account, &key2(41, 1));
    let tx = net.signed(&chain.state, &net.others[0], &|b| {
        b.key_rotate(RotateTarget::Account, k.clone())
            .expect("a rotation")
    });
    chain.accept(2, &[tx]);
    fins.push(chain.state.finalized_height().unwrap());
    let vote = chain.vote(1, "extraseat");
    chain.accept(3, &[vote]);
    fins.push(chain.state.finalized_height().unwrap());
    let rotated = Actor {
        secret: key2(41, 1),
        address: entrant,
    };
    let (mut changed, mut updated) = (None, None);
    for slot in 4..=70 {
        let seated = chain.state.round().order().contains(&entrant);
        let txs = if seated && update && updated.is_none() {
            updated = Some(chain.state.height() + 1);
            vec![chain.rotate_signed_by(&entrant, &rotated)]
        } else if seated
            && changed.is_none()
            && (!update || updated.is_some_and(|u| chain.state.height() > u + 6))
        {
            changed = Some(chain.state.height() + 1);
            let second = proven(net, &chain.state, entrant, KeyRole::Second, &key2(42, 1));
            vec![net.signed(&chain.state, &rotated, &|b| {
                b.second_key_register(second.clone()).expect("a second key")
            })]
        } else {
            Vec::new()
        };
        chain.accept(slot, &txs);
        fins.push(chain.state.finalized_height().unwrap());
    }
    (
        chain.blocks,
        fins,
        changed.expect("the entrant took its seat and changed its record"),
    )
}

/// The height of the first block whose node finalized height reaches `target`.
fn node_finalizing(fins: &[u32], target: u32) -> Option<u32> {
    fins.iter()
        .position(|f| *f >= target)
        .map(|i| u32::try_from(i).unwrap() + 2)
}

#[test]
fn an_entrant_that_rotated_its_account_key_before_its_election_is_proven_at_every_final_block() {
    let net = Arc::new(net_enforced(1));
    let (blocks, _, changed) = entrant_chain(&net, false);
    let (_scratch, store, rows, state) = stored(&net, &blocks, "fin4-silent-r1");
    assert!(!rows.is_empty(), "an election took effect");
    let b = builder(&net, &store, &state);
    assert!(b.finalized > changed + 4);
    let genesis = genesis_point(&net);
    let extended = prove_every_final_block(&net, &store, &b, (1, &genesis));
    assert_eq!(
        b.finalized - 1,
        65,
        "the final blocks above the genesis block"
    );
    assert!(extended > 0);
    // the entrant's record change is shown (an event 03 of an unbound seat), and no record is carried
    let Built::Proof { bytes, .. } = b
        .build(at(&store, 1), at(&store, b.finalized), true)
        .unwrap()
    else {
        panic!("a proof of the highest final block");
    };
    let proof = Proof::decode(&bytes).unwrap();
    let shown = (proof.segments.iter().flatten())
        .flat_map(|e| e.events.iter())
        .filter(|e| matches!(e, Event::Record(tx) if tx.transaction.unsigned().sender == *net.others[0].address.as_bytes()))
        .count();
    assert_eq!(shown, 1);
}

#[test]
fn the_entrants_update_signed_with_its_rotated_key_waits_for_its_block_and_the_builder_follows() {
    let net = Arc::new(net_enforced(1));
    let (blocks, fins, _) = entrant_chain(&net, true);
    let (_scratch, store, _, state) = stored(&net, &blocks, "fin4-silent-update");
    let b = builder(&net, &store, &state);
    let genesis = genesis_point(&net);
    prove_every_final_block(&net, &store, &b, (1, &genesis));
    let mut later = 0;
    for target in 2..=b.finalized {
        let Built::Proof {
            finalizing, bytes, ..
        } = b.build(at(&store, 1), at(&store, target), false).unwrap()
        else {
            panic!("a proof of {target}");
        };
        let node = node_finalizing(&fins, target).expect("final at the node");
        assert!(
            finalizing >= node,
            "{target}: the verifier's {finalizing} before the node's {node}"
        );
        assert_eq!(
            verified(&net, &genesis, at(&store, target), &bytes, false).finalizing_height,
            finalizing
        );
        later += usize::from(finalizing > node);
    }
    assert!(later > 0, "some block is final later for the verifier");
}

#[test]
fn every_final_block_of_the_chains_with_elections_is_proven_within_the_tail_of_the_tip() {
    let net = Arc::new(net_enforced(1));
    let blocks = changes_chain(&net, 70);
    let widest = every_final_block_is_proven_within_the_tail(&net, &blocks, "fin4-tail-changes");
    eprintln!("TAIL changes {widest}");
    assert!(
        widest > 0 && widest <= TIP_TAIL,
        "the tail is seen: {widest}"
    );
    for update in [false, true] {
        let (blocks, _, _) = entrant_chain(&net, update);
        let name = format!("fin4-tail-entrant-{update}");
        let widest = every_final_block_is_proven_within_the_tail(&net, &blocks, &name);
        eprintln!("TAIL entrant {update} {widest}");
        assert!(widest <= TIP_TAIL, "{update}: {widest}");
    }
}

/// The chain of a seated entrant and a seat that goes offline: `others[0]` registers, is voted for
/// and elected as in [`changes_chain`]; from the first block of the round in which it is seated,
/// one other seat makes no block for `OFFLINE_SLOTS` slots (no block is made in the slots the round
/// schedules it in) and then returns, and the chain runs `AFTER_SLOTS` more slots. The blocks, the
/// number of blocks made before the seat's first block back, and the seat.
fn offline_seat_chain(net: &Net) -> (Vec<Vec<u8>>, usize, Address) {
    const OFFLINE_SLOTS: u32 = 48;
    const AFTER_SLOTS: u32 = 96;
    let mut chain = Lifted::new(net);
    let entrant = net.others[0].address;
    let reg = chain.register(0, "extraseat");
    chain.accept(1, &[reg]);
    let vote = chain.vote(1, "extraseat");
    chain.accept(2, &[vote]);
    let (mut offline, mut began, mut back) = (None, 0, None);
    for slot in 3..=400 {
        if offline.is_none() && chain.state.round().order().contains(&entrant) {
            let seat = (chain.state.round().order().iter())
                .find(|seat| **seat != entrant)
                .copied()
                .expect("another seat");
            offline = Some(seat);
            began = slot;
        }
        if let Some(seat) = offline {
            if slot < began + OFFLINE_SLOTS && chain.scheduled(slot) == seat {
                continue;
            }
            if back.is_none() && slot >= began + OFFLINE_SLOTS && chain.scheduled(slot) == seat {
                back = Some(chain.blocks.len());
            }
            if back.is_some() && slot > began + OFFLINE_SLOTS + AFTER_SLOTS {
                break;
            }
        }
        chain.accept(slot, &[]);
    }
    (
        chain.blocks,
        back.expect("the seat came back"),
        offline.expect("the entrant took its seat"),
    )
}

/// The chain of [`offline_seat_chain`] (4 seats, one offline for 48 slots after the election takes
/// effect): the tail observed at the node's tips is 41 final blocks, the figure the finality
/// reference gives at 4 seats with missed slots; it is far above [`TIP_TAIL`], which holds only while
/// every seat makes a header each round. After the seat returns the verifier's count catches up.
#[test]
fn an_offline_seat_after_an_election_lengthens_the_tail_and_every_final_block_is_proven_after_it_returns()
 {
    let net = Arc::new(net_enforced(1));
    let (blocks, back, seat) = offline_seat_chain(&net);
    let _ = seat;
    let (mut widest, mut at_return, mut last) = (0_u32, Vec::new(), Vec::new());
    let mut tips = 0_usize;
    fin4_chain::walk_tips(&net, &blocks, "fin4-tail-offline", |tip, store, state| {
        let b = builder(&net, store, state);
        let trusted = at(store, 1);
        let mut waiting = Vec::new();
        for height in (2..=b.finalized).rev() {
            let answer = b.build(trusted, at(store, height), false).expect("a read");
            if !matches!(answer, Built::NotFinal) {
                break;
            }
            waiting.push(height);
        }
        widest = widest.max(u32::try_from(waiting.len()).expect("a count"));
        if usize::try_from(tip).expect("a count") == back {
            at_return = waiting.clone();
        }
        tips = usize::try_from(tip).expect("a count");
        last = waiting;
    });
    eprintln!(
        "TAIL offline seat: widest {widest}, {} waiting at the tip before the seat returned (blocks {back} of {tips}), {} at the last tip",
        at_return.len(),
        last.len()
    );
    assert!(
        widest > TIP_TAIL,
        "the offline seat makes the tail longer than the tail of a healthy chain ({TIP_TAIL}): observed tail {widest}"
    );
    assert!(
        !at_return.is_empty(),
        "final blocks wait at the tip before the seat returns (observed tail {widest})"
    );
    // The verifier's count catches up: at the last tip no more than a healthy chain's tail waits,
    // and every block that waited when the seat returned has its proof.
    assert!(
        u32::try_from(last.len()).expect("a count") <= TIP_TAIL,
        "the count caught up: {} blocks wait at the last tip (observed tail {widest})",
        last.len()
    );
    let lowest_waiting = last.last().copied().unwrap_or(u32::MAX);
    assert!(
        at_return.iter().all(|height| *height < lowest_waiting),
        "every final block that waited when the seat returned is proven (observed tail {widest})"
    );
}

/// The chain of two elections and a key update: `extraseat` and `secondseat` are registered and
/// voted for as in [`changes_chain`]; at `update_slot`, once the first of the two is seated, that
/// validator updates its consensus key in the last block of its round, while the election of the
/// other takes effect at the round start the update takes effect in. The updater is silent from the
/// round the update takes effect until the update's block is final in the verifier's count, and so
/// is the entrant from the header that seats it, so with 4 seats (`N - T` = 1) two silent seats
/// leave 2 voters of `T` = 3.
///
/// Which of the two candidates the first election seats is not fixed: the accounts of the network
/// are drawn at random, and equal weights rank by account. The updater is therefore the one seated
/// first, whichever it is; an updater fixed to `extraseat` made the other the elected-first seat in
/// about one run in six, and the chain then had one silent seat, not two.
fn crowded_chain(net: &Net, update_slot: u32, last: u32) -> Vec<Vec<u8>> {
    let mut chain = Lifted::new(net);
    let candidates = [net.others[0].address, net.others[2].address];
    let first = chain.register(0, "extraseat");
    chain.accept(1, &[first]);
    let vote = chain.vote(1, "extraseat");
    let second = chain.register(2, "secondseat");
    chain.accept(2, &[vote, second]);
    let vote = chain.vote(3, "secondseat");
    chain.accept(3, &[vote]);
    // the candidate the first election seats (the ranking of equal weights is by random account)
    let mut updater = None;
    let mut updated = false;
    for slot in 4..=last {
        if updater.is_none() {
            let order = chain.state.round().order();
            updater = candidates.into_iter().find(|c| order.contains(c));
        }
        let txs = match updater {
            Some(entrant) if slot >= update_slot && !updated => {
                updated = true;
                vec![chain.rotate(&entrant)]
            }
            _ => Vec::new(),
        };
        chain.accept(slot, &txs);
    }
    assert!(updated, "the candidate seated first updated its key");
    chain.blocks
}

/// With more than `N - T` seats silent at once the verifier's count can never become final again
/// (`docs/finality.md` section 15, limit 3), while the node's finality keeps advancing: the builder
/// answers `TooManySilentSeats` for the blocks the count has not reached instead of `NotFinal`, which
/// says that a proof will follow. A block the count did reach is still proven, and a healthy chain
/// of an entrant that updates its key never gets the answer.
#[test]
fn two_silent_seats_of_four_cut_the_count_and_the_builder_says_so_instead_of_not_final() {
    let net = Arc::new(net_enforced(1));
    let blocks = crowded_chain(&net, 16, 90);
    let (_scratch, store, rows, state) = stored(&net, &blocks, "fin4-silent-crowded");
    assert!(!rows.is_empty(), "elections took effect");
    let b = builder(&net, &store, &state);
    let trusted = at(&store, 1);
    assert!(
        b.finalized > 80,
        "the node keeps finalizing: {}",
        b.finalized
    );
    let mut cut = 0;
    for height in (b.finalized - 10..=b.finalized).rev() {
        match b.build(trusted, at(&store, height), false).unwrap() {
            Built::TooManySilentSeats { silent, margin } => {
                assert_eq!((silent, margin), (2, 1), "height {height}");
                cut += 1;
            }
            other => panic!("height {height}: {other:?}"),
        }
    }
    assert_eq!(cut, 11);
    // a block the count reached before the update is proven
    assert!(matches!(
        b.build(trusted, at(&store, 5), false).unwrap(),
        Built::Proof { .. }
    ));
    // a healthy chain, with the same entrant's key update and an election, gives the answer at no tip
    let (healthy, _, _) = entrant_chain(&net, true);
    fin4_chain::walk_tips(
        &net,
        &healthy,
        "fin4-silent-healthy",
        |tip, store, state| {
            let b = builder(&net, store, state);
            for height in (2..=b.finalized).rev().take(12) {
                let answer = b.build(at(store, 1), at(store, height), false).unwrap();
                assert!(
                    !matches!(answer, Built::TooManySilentSeats { .. }),
                    "tip {tip}, height {height}"
                );
            }
        },
    );
}
