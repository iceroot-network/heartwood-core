//! The builder of finality proofs over an entrant whose consensus-key update is named by its own
//! election (`docs/finality.md` section 15, the silent seat), and over a seated account whose
//! history is long (step 4's work budget).
//!
//! - An entrant that rotated its account key registers an update of its consensus key in a block
//!   after its election was decided and before the election takes effect, so the election names the
//!   update (it takes effect no later than the election does). The update's block is not final when
//!   the entrant first forges, and the update is not a reason for silence: the verifier counts the
//!   entrant's headers from its first, and the builder answers the verifier's finalizing height.
//!   The update is made in each of the three slots whose block lies between the election's block and
//!   the block that takes it effect and is not final when the entrant forges (heights 9 to 11).
//! - The work budget counts every history the builder reads: the work of a build grows by at least
//!   one unit for each stored transaction that carries a key of a seated account, also when the
//!   proof starts after them and shows none of them.
//!
//! The first chain does not pin the exemption itself: the entrant's headers are not pivotal for any
//! finalizing height there, so a builder that silenced the entrant for the named update would give the
//! same answers (the mutant that removes the exemption survives these chains).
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
use fin4_chain::{at, builder, genesis_point, prove_every_final_block, stored};
use heartwood_blockchain::commit::ChainStore;
use heartwood_blockchain::finality_proof::{Built, ProofBuilder};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::RotateTarget;
use heartwood_database::DatabaseError;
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

/// The chain of the silent seat's first test, with the entrant's consensus-key update in slot
/// `update_slot` (after the vote of slot 3, signed with the rotated account key, while the entrant
/// holds no seat) instead of in its first block with a seat; to slot 70.
fn named_update_chain(net: &Net, update_slot: u32) -> Vec<Vec<u8>> {
    let mut chain = Lifted::new(net);
    let entrant = net.others[0].address;
    let reg = chain.register(0, "extraseat");
    chain.accept(1, &[reg]);
    let k = proven(net, &chain.state, entrant, KeyRole::Account, &key2(41, 1));
    let tx = net.signed(&chain.state, &net.others[0], &|b| {
        b.key_rotate(RotateTarget::Account, k.clone())
            .expect("a rotation")
    });
    chain.accept(2, &[tx]);
    let vote = chain.vote(1, "extraseat");
    chain.accept(3, &[vote]);
    let rotated = Actor {
        secret: key2(41, 1),
        address: entrant,
    };
    for slot in 4..=70 {
        let txs = if slot == update_slot {
            assert!(
                !chain.state.round().order().contains(&entrant),
                "the update is made before the seat"
            );
            vec![chain.rotate_signed_by(&entrant, &rotated)]
        } else {
            Vec::new()
        };
        chain.accept(slot, &txs);
    }
    chain.blocks
}

#[test]
fn an_update_the_entrants_election_names_does_not_silence_it_and_the_builder_follows_the_verifier()
{
    let net = Arc::new(net_enforced(1));
    let genesis = genesis_point(&net);
    let mut proofs = 0;
    for update_slot in 8..=10 {
        let blocks = named_update_chain(&net, update_slot);
        let (_scratch, store, rows, state) =
            stored(&net, &blocks, &format!("fin4-named-update-{update_slot}"));
        assert!(
            !rows.is_empty(),
            "an election took effect: slot {update_slot}"
        );
        let b = builder(&net, &store, &state);
        // Every final block is proven from the genesis point with and without the extension; the
        // production verifier's finalizing height is the builder's at each (asserted inside).
        proofs += prove_every_final_block(&net, &store, &b, (1, &genesis));
    }
    assert!(proofs > 0, "some proofs carry the successor extension");
}

/// The least work for which `b` builds the proof of its highest final block from the block
/// `trusted` with `successor`, and that proof's bytes.
fn least_work(store: &ChainStore, b: &ProofBuilder<'_>, trusted: u32) -> (usize, Vec<u8>) {
    let ask = |work: usize| {
        let b = ProofBuilder { work, ..*b };
        b.build(at(store, trusted), at(store, b.finalized), true)
    };
    let (mut lo, mut hi) = (1, 1_000_000);
    assert!(ask(hi).is_ok());
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match ask(mid) {
            Ok(_) => hi = mid,
            Err(DatabaseError::Busy) => lo = mid + 1,
            Err(other) => panic!("{other}"),
        }
    }
    assert!(matches!(ask(lo - 1), Err(DatabaseError::Busy)));
    let Ok(Built::Proof { bytes, .. }) = ask(lo) else {
        panic!("a proof at the least work");
    };
    (lo, bytes)
}

#[test]
fn the_work_of_a_build_counts_the_history_a_seated_account_holds_before_the_proof_s_span() {
    let net = Arc::new(net_enforced(24));
    let quiet_blocks = {
        let mut quiet = Lifted::new(&net);
        for slot in 1..=120 {
            quiet.accept(slot, &[]);
        }
        quiet.blocks
    };
    // A seated validator rotates its account key in each block from 2 to 61: sixty stored
    // transactions that carry a key, all before the block the proof starts from.
    let mut busy = Lifted::new(&net);
    let seated = net.validators[1].account.address;
    let mut current: Option<Actor> = None;
    let rotations = 60_usize;
    for slot in 1..=120_u32 {
        let mut txs = Vec::new();
        if (2..2 + u32::try_from(rotations).unwrap()).contains(&slot) {
            let fresh = key2(200, u8::try_from(slot).unwrap());
            let k = proven(&net, &busy.state, seated, KeyRole::Account, &fresh);
            let signer = current.as_ref().unwrap_or(&net.validators[1].account);
            txs.push(net.signed(&busy.state, signer, &|b| {
                b.key_rotate(RotateTarget::Account, k.clone())
                    .expect("a rotation")
            }));
            current = Some(Actor {
                secret: fresh,
                address: seated,
            });
        }
        busy.accept(slot, &txs);
    }
    let (_q, quiet_store, _, quiet_state) = stored(&net, &quiet_blocks, "fin4-history-quiet");
    let (_b, busy_store, _, busy_state) = stored(&net, &busy.blocks, "fin4-history-busy");
    let (q, b) = (
        builder(&net, &quiet_store, &quiet_state),
        builder(&net, &busy_store, &busy_state),
    );
    assert_eq!(q.finalized, b.finalized);
    // The proof starts after the rotations, so it shows none of them and both proofs are alike.
    let from = 70;
    assert!(from + 2 < b.finalized);
    let (quiet_work, quiet_bytes) = least_work(&quiet_store, &q, from);
    let (busy_work, busy_bytes) = least_work(&busy_store, &b, from);
    assert_eq!(busy_bytes.len(), quiet_bytes.len());
    // The history of the seated account is read whole, and each stored row is a unit of work.
    assert!(
        busy_work >= quiet_work + rotations,
        "the work with {rotations} rows of history is {busy_work}, without {quiet_work}"
    );
}
