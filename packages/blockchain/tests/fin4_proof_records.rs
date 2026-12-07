//! The builder of finality proofs over changes of seated accounts' records and over a pending
//! entrant's key update (`docs/finality.md` section 15): every final block is proven from the
//! genesis point, with and without the successor extension, and the production verifier accepts each
//! proof with the builder's finalizing height.
//!
//! - Account records: on a chain of four seats that enforces finality, one seated validator rotates
//!   its account key and then registers a second key signed with the new one; another registers a
//!   second key and then rotates it, signed with both keys; a third becomes a multisig account and
//!   then registers another multisig record, signed by one member. Every change is shown with the
//!   keys of the record it was authorized under.
//! - A pending entrant: a registered validator is elected at a check round and, while its election
//!   waits for its effect, updates its consensus key; the proof shows the update, so the key the
//!   entrant takes its seat with is the one it signs with.
//!
//! Every block is made by the production builders and signed with its producer's valid key; every
//! transaction is made by the production transaction builder and signed with the account's valid
//! keys; the processor judges each one. Nothing here alters a byte.

#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod common;
mod fin4_chain;
mod lifted;

use std::sync::Arc;

use common::{Actor, Net};
use fin4_chain::{at, builder, genesis_point, prove_every_final_block, stored};
use heartwood_blockchain::finality_proof::Built;
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::{Operation, RotateTarget};
use heartwood_crypto::transactions::{MemberKey, Transaction, UnsignedTransaction, public_key_of};
use heartwood_finality::proof::codec::{Event, Proof};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, Amount, AnySecretKey, KeyRole};
use heartwood_state::State;
use lifted::{Lifted, net_enforced};
use zeroize::Zeroizing;

/// The election check every 24 rounds: none in the rounds the record chain runs.
const CADENCE: u32 = 24;

/// The key of the seed numbered `tag`: the same key each time it is asked for.
fn key(tag: u8) -> AnySecretKey {
    let mut seed = [0_u8; 32];
    for (at, byte) in (0_u8..).zip(seed.iter_mut()) {
        *byte = tag
            .wrapping_mul(97)
            .wrapping_add(at.wrapping_mul(13))
            .wrapping_add(1);
    }
    AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(seed)))
}

/// The key `secret` proven for `role` by the account `address` at its next nonce.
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

/// The transaction `build` of `one`'s account at its next nonce, signed with the keys `keys`
/// (member index and secret), at three times the fee the same operation pays signed by `one` alone.
fn signed_by(
    net: &Net,
    state: &State,
    one: &Actor,
    keys: &[(u8, &AnySecretKey)],
    build: &dyn Fn(&Builder<'_>) -> UnsignedTransaction<Operation>,
) -> Transaction<Operation> {
    let address = one.address;
    let fee = net.signed(state, one, build).unsigned().fee * 3;
    let nonce = (state.ledger().account(&address)).map_or(0, |a| a.nonce()) + 1;
    let builder = Builder::new(
        address,
        nonce,
        Amount::new(fee),
        &net.chain_scope,
        &net.tx_rules,
    );
    let members: Vec<MemberKey<'_>> = (keys.iter())
        .map(|(member, secret)| MemberKey {
            member: *member,
            secret,
        })
        .collect();
    (builder.sign(&build(&builder), &members)).expect("signed")
}

/// The block of the next slot, with `tx` when there is one.
fn take(chain: &mut Lifted<'_>, slot: &mut u32, tx: Option<Transaction<Operation>>) {
    chain.accept(*slot, &tx.into_iter().collect::<Vec<_>>());
    *slot += 1;
}

/// The account `address` signing with the key of the seed `tag`.
fn actor(tag: u8, address: Address) -> Actor {
    Actor {
        secret: key(tag),
        address,
    }
}

#[test]
fn rotations_second_keys_and_multisig_records_of_seated_accounts_are_proven() {
    let net = Arc::new(net_enforced(CADENCE));
    let mut chain = Lifted::new(&net);
    let [one, two, three] = [1, 2, 3].map(|i| net.validators[i].account.address);
    let [first_one, first_two, first_three] = [1, 2, 3].map(|i| &net.validators[i].account);
    // The keys by seed: 1 the first validator's new account key, 2 its second key, 3 and 4 the
    // second validator's second key and the one it rotates to, 5 to 7 the members.
    let (rotated, second_one, second_two, second_two_new) = (key(1), key(2), key(3), key(4));
    let members = [key(5), key(6), key(7)];
    let public = |secret: &AnySecretKey| public_key_of(secret);
    let mut slot = 1;
    take(&mut chain, &mut slot, None);
    // The first validator rotates its account key, and later registers a second key under the new one.
    let key = proven(&net, &chain.state, one, KeyRole::Account, &rotated);
    let tx = net.signed(&chain.state, first_one, &|b| {
        b.key_rotate(RotateTarget::Account, key.clone())
            .expect("a rotation")
    });
    take(&mut chain, &mut slot, Some(tx));
    // The second registers a second key.
    let key = proven(&net, &chain.state, two, KeyRole::Second, &second_two);
    let tx = net.signed(&chain.state, first_two, &|b| {
        b.second_key_register(key.clone()).expect("a second key")
    });
    take(&mut chain, &mut slot, Some(tx));
    // The third becomes a multisig account of two members, one of which signs.
    let list = [public(&members[0]), public(&members[1])];
    let tx = net.signed(&chain.state, first_three, &|b| {
        b.multisig_register(1, &list).expect("a multisig record")
    });
    take(&mut chain, &mut slot, Some(tx));
    for _ in 0..4 {
        take(&mut chain, &mut slot, None);
    }
    let key = proven(&net, &chain.state, one, KeyRole::Second, &second_one);
    let tx = net.signed(&chain.state, &actor(1, one), &|b| {
        b.second_key_register(key.clone()).expect("a second key")
    });
    take(&mut chain, &mut slot, Some(tx));
    let key = proven(&net, &chain.state, two, KeyRole::Second, &second_two_new);
    let tx = signed_by(
        &net,
        &chain.state,
        first_two,
        &[(0, &first_two.secret), (1, &second_two)],
        &|b| {
            b.key_rotate(RotateTarget::Second, key.clone())
                .expect("a rotation")
        },
    );
    take(&mut chain, &mut slot, Some(tx));
    let list = [public(&members[0]), public(&members[2])];
    let tx = net.signed(&chain.state, &actor(5, three), &|b| {
        b.multisig_register(1, &list).expect("a multisig record")
    });
    take(&mut chain, &mut slot, Some(tx));
    while slot <= 40 {
        take(&mut chain, &mut slot, None);
    }
    let (_scratch, store, _, state) = stored(&net, &chain.blocks, "fin4-proof-records");
    let b = builder(&net, &store, &state);
    assert!(b.finalized > 20, "every change is final");
    let point = genesis_point(&net);
    assert!(prove_every_final_block(&net, &store, &b, (1, &point)) > 0);
    // The proof of the last final block shows the six changes, in block order.
    let Built::Proof { bytes, .. } =
        (b.build(at(&store, 1), at(&store, b.finalized), false)).expect("a read")
    else {
        panic!("no proof");
    };
    let proof = Proof::decode(&bytes).expect("the proof's bytes");
    let senders: Vec<[u8; 32]> = (proof.segments.iter().flatten())
        .flat_map(|entry| entry.events.iter())
        .filter_map(|event| match event {
            Event::Record(shown) => Some(shown.transaction.unsigned().sender),
            _ => None,
        })
        .collect();
    let expected = [one, two, three, one, two, three].map(|a| *a.as_bytes());
    assert_eq!(senders, expected);
}

#[test]
fn a_pending_entrant_s_key_update_is_proven_and_the_entrant_signs_with_it() {
    let net = Arc::new(net_enforced(1));
    let mut chain = Lifted::new(&net);
    let registration = chain.register(0, "extraseat");
    chain.accept(1, &[registration]);
    let vote = chain.vote(1, "extraseat");
    chain.accept(2, &[vote]);
    let entrant = net.others[0].address;
    let mut updated = None;
    for slot in 3..=60 {
        let pending = (chain.state.rules())
            .and_then(|rules| rules.set_change().pending)
            .filter(|p| p.entering == entrant);
        let txs = match (pending, updated) {
            (Some(_), None) => {
                updated = Some(chain.state.height() + 1);
                vec![chain.rotate(&entrant)]
            }
            _ => Vec::new(),
        };
        chain.accept(slot, &txs);
    }
    let updated = updated.expect("the entrant updated its key while its election was pending");
    let (_scratch, store, rows, state) = stored(&net, &chain.blocks, "fin4-proof-entrant");
    let row = rows.first().expect("the election took effect");
    assert!(row.election_height < updated, "{row:?} {updated}");
    // Every slot holds a block: the block at `updated` is in slot `updated - 1`.
    assert!(
        1 + (updated - 1) / 4 < row.effect_round,
        "{row:?} {updated}"
    );
    assert!(state.round_keys().is_ok());
    let b = builder(&net, &store, &state);
    assert!(b.finalized > updated + 8);
    assert!(prove_every_final_block(&net, &store, &b, (1, &genesis_point(&net))) > 0);
    // The proof across the update shows it as the entrant's rotation: of the highest final block
    // the verifier's count has reached (an entrant's headers add no votes until its seating header
    // is final, so the last few final blocks of the node are not provable yet).
    let built = |h: u32| (b.build(at(&store, 1), at(&store, h), false)).expect("a read");
    let top = (updated..=b.finalized)
        .rev()
        .find(|h| matches!(built(*h), Built::Proof { .. }));
    let Some(Built::Proof { bytes, .. }) = top.map(built) else {
        panic!("no proof");
    };
    let proof = Proof::decode(&bytes).expect("the proof's bytes");
    let shown = (proof.segments.iter().flatten())
        .flat_map(|entry| entry.events.iter())
        .any(|event| {
            matches!(event, Event::Rotation(shown)
                if shown.transaction.unsigned().sender == *entrant.as_bytes())
        });
    assert!(shown, "the entrant's update is in the proof");
}
