//! The builder of finality proofs over spans that one proof cannot hold (`docs/finality.md` section
//! 15, `docs/spec/api.md` 4.28): a span past the segment, key, header or byte limit is answered with
//! an intermediate target and `complete` false, and the next request from that block, with the
//! point the extended proof gave, goes on; the proofs are chained to the end and the production
//! verifier accepts each one. In each chain the named limit is the one that binds: the first page
//! stays within every other limit and comes close to the named one.
//!
//! - Segments: 36 consensus-key updates of the seated validators, each final before the next.
//! - Keys: a consensus-key update of every seated validator in every round for 66 rounds.
//! - Headers: two updates, each followed by a stall of 600 blocks (two of the four validators do not
//!   forge their slots) before it is final.
//! - Bytes: a seated validator becomes a multisig account of the most members a record holds and
//!   registers the same record again 360 times in three blocks.
//!
//! Every block is made by the production builders and signed with its producer's valid key; every
//! transaction is made by the production transaction builder and signed with valid keys; the
//! processor judges each one. Nothing here alters a byte.

#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod common;
mod fin4_chain;
mod lifted;

use std::collections::BTreeSet;
use std::sync::Arc;

use common::{Actor, Net};
use fin4_chain::{at, builder, chain_to, stored};
use heartwood_blockchain::commit::ChainStore;
use heartwood_blockchain::finality_proof::{Built, ProofBuilder};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction, public_key_of};
use heartwood_finality::proof::codec::Proof;
use heartwood_finality::proof::{MAX_HEADERS, MAX_KEYS, MAX_PROOF_BYTES, MAX_SEGMENTS};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, Amount, AnySecretKey};
use lifted::{Lifted, net_enforced};
use zeroize::Zeroizing;

/// The election check every 24 rounds: no election on these chains.
const CADENCE: u32 = 24;

/// The first page of a request for the highest final block from the genesis block, decoded, with
/// its byte count; it stops at an intermediate target.
fn first_page(store: &ChainStore, b: &ProofBuilder<'_>) -> (Proof, usize) {
    let answer = (b.build(at(store, 1), at(store, b.finalized), true)).expect("a read");
    let Built::Proof {
        complete: false,
        bytes,
        ..
    } = answer
    else {
        panic!("not a page: {answer:?}");
    };
    (
        Proof::decode(&bytes).expect("the proof's bytes"),
        bytes.len(),
    )
}

fn headers(proof: &Proof) -> usize {
    proof.segments.iter().map(Vec::len).sum()
}

/// The stored chain of `chain`, the pages from the genesis block to its highest final block
/// verified one after the other, and the first page.
fn paged(net: &Net, chain: &Lifted<'_>, name: &str) -> (Vec<u32>, Proof, usize) {
    let (_scratch, store, _, state) = stored(net, &chain.blocks, name);
    let b = builder(net, &store, &state);
    let (proof, bytes) = first_page(&store, &b);
    let pages = chain_to(net, &store, &b, b.finalized);
    assert!(pages.len() >= 2, "{pages:?}");
    (pages, proof, bytes)
}

#[test]
fn a_span_past_the_segment_limit_is_answered_in_pages() {
    let net = Arc::new(net_enforced(CADENCE));
    let mut chain = Lifted::new(&net);
    for slot in 1..=380 {
        let txs = match slot % 10 == 4 {
            true => {
                let index = usize::try_from(slot / 10 % 4).expect("an index");
                vec![chain.rotate(&net.validators[index].account.address)]
            }
            false => Vec::new(),
        };
        chain.accept(slot, &txs);
    }
    let (pages, proof, bytes) = paged(&net, &chain, "fin4-paging-segments");
    assert!(
        proof.segments.len() > MAX_SEGMENTS - 4,
        "{}",
        proof.segments.len()
    );
    assert!(headers(&proof) < MAX_HEADERS / 2 && proof.keys.len() < MAX_KEYS / 2);
    assert!(bytes < MAX_PROOF_BYTES / 2, "{pages:?}");
}

#[test]
fn a_span_past_the_key_limit_is_answered_in_pages() {
    let net = Arc::new(net_enforced(CADENCE));
    let mut chain = Lifted::new(&net);
    // From round 2 on, the first two blocks of each round carry an update of two validators each,
    // in force from the next round.
    for slot in 1..=267 {
        let txs: Vec<_> = match (slot >= 4, slot % 4) {
            (true, 0) => [0, 1]
                .map(|i| chain.rotate(&net.validators[i].account.address))
                .into(),
            (true, 1) => [2, 3]
                .map(|i| chain.rotate(&net.validators[i].account.address))
                .into(),
            _ => Vec::new(),
        };
        chain.accept(slot, &txs);
    }
    for slot in 268..=290 {
        chain.accept(slot, &[]);
    }
    let (pages, proof, bytes) = paged(&net, &chain, "fin4-paging-keys");
    assert!(proof.keys.len() > MAX_KEYS - 16, "{}", proof.keys.len());
    assert!(proof.segments.len() < MAX_SEGMENTS / 2 && headers(&proof) < MAX_HEADERS / 2);
    assert!(bytes < MAX_PROOF_BYTES, "{pages:?}");
}

#[test]
fn a_span_past_the_header_limit_is_answered_in_pages() {
    let net = Arc::new(net_enforced(CADENCE));
    let mut chain = Lifted::new(&net);
    let everyone: BTreeSet<Address> = net.validators.iter().map(|v| v.account.address).collect();
    let two: BTreeSet<Address> = everyone.iter().take(2).copied().collect();
    let mut slot = 1;
    for _ in 0..2 {
        // A live stretch, an update by a validator that keeps forging, then a stall of 600 blocks.
        // Long enough after a stall for the next round's opener to be final before the next one.
        for _ in 0..40 {
            chain.accept(slot, &[]);
            slot += 1;
        }
        // Not in the last slot of a round, whose update the chain builder would put in force a
        // round early.
        let rotated = *two.first().expect("a validator");
        while slot % 4 != 0 {
            chain.accept(slot, &[]);
            slot += 1;
        }
        let update = chain.rotate(&rotated);
        chain.accept(slot, &[update]);
        slot += 1;
        let stall_end = chain.state.height() + 600;
        while chain.state.height() < stall_end {
            if two.contains(&chain.scheduled(slot)) {
                chain.accept(slot, &[]);
            }
            slot += 1;
        }
    }
    for _ in 0..40 {
        chain.accept(slot, &[]);
        slot += 1;
    }
    let (pages, proof, bytes) = paged(&net, &chain, "fin4-paging-headers");
    assert!(headers(&proof) > 500, "{}", headers(&proof));
    assert!(proof.segments.len() < 4 && proof.keys.len() < 32);
    assert!(bytes < MAX_PROOF_BYTES, "{pages:?}");
}

/// The key of the seed numbered `tag`: the same key each time it is asked for.
fn key(tag: u8) -> AnySecretKey {
    let mut seed = [0_u8; 32];
    for (at, byte) in (0_u8..).zip(seed.iter_mut()) {
        *byte = tag
            .wrapping_mul(89)
            .wrapping_add(at.wrapping_mul(11))
            .wrapping_add(3);
    }
    AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(seed)))
}

#[test]
fn a_span_past_the_byte_limit_is_answered_in_pages() {
    let net = Arc::new(net_enforced(CADENCE));
    let mut chain = Lifted::new(&net);
    let holder = net.validators[3].account.address;
    let most = net.tx_rules.max_witness_entries;
    let members: Vec<_> = (1..=most).map(|tag| public_key_of(&key(tag))).collect();
    chain.accept(1, &[]);
    let funding = net.transfer(&chain.state, 0, holder, 1_000_000_000_000_000_000_000_000);
    chain.accept(2, &[funding]);
    let register = net.signed(&chain.state, &net.validators[3].account, &|b| {
        b.multisig_register(1, &members).expect("a multisig record")
    });
    chain.accept(3, &[register]);
    // The same record registered again, signed by its first member, 120 times in each of three
    // blocks ten blocks apart.
    let member = Actor {
        secret: key(1),
        address: holder,
    };
    let build = |b: &Builder<'_>| b.multisig_register(1, &members).expect("a multisig record");
    let fee = net.signed(&chain.state, &member, &build).unsigned().fee * 2;
    let secret = key(1);
    let mut slot = 4;
    for _ in 0..3 {
        for _ in 0..10 {
            chain.accept(slot, &[]);
            slot += 1;
        }
        let first = (chain.state.ledger().account(&holder)).map_or(0, |a| a.nonce()) + 1;
        let txs: Vec<Transaction<Operation>> = (first..first + 120)
            .map(|nonce| {
                let b = Builder::new(
                    holder,
                    nonce,
                    Amount::new(fee),
                    &net.chain_scope,
                    &net.tx_rules,
                );
                let keys = [MemberKey {
                    member: 0,
                    secret: &secret,
                }];
                b.sign(&build(&b), &keys).expect("signed")
            })
            .collect();
        chain.accept(slot, &txs);
        slot += 1;
    }
    for _ in 0..30 {
        slot += 1;
        chain.accept(slot, &[]);
    }
    let (pages, proof, bytes) = paged(&net, &chain, "fin4-paging-bytes");
    assert!(bytes > MAX_PROOF_BYTES / 2, "{bytes}");
    assert!(proof.segments.len() < 8 && headers(&proof) < 100 && proof.keys.len() < 32);
    assert!(pages.len() >= 2, "{pages:?}");
}
