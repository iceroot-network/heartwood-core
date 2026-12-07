//! The pages of a finality proof asked with `successor`, the limits of one proof, and the work a
//! build does (`docs/spec/api.md` 4.28, `docs/finality.md` section 15):
//!
//! - Asked with `successor`, a span past the limits stops at the finalizing block of a change whose
//!   extended proof the limits hold, so the client continues from its successor point; where no
//!   such block's does, it stops at one without the extension (`successor` false).
//! - Asked with `successor`, a proof whose extension would pass a limit that the proof without it
//!   holds is that proof, complete, without the extension.
//! - Three blocks one after the other, within one finality lag, full of a seated account's record
//!   changes pass the byte limit of every proof that shows them: `segment_over_limit` at the target.
//! - A proof of a block at or above an election that is final but has not taken effect at the tip
//!   shows that election, with the same bytes as the proof a store that holds the effect answers.
//! - The work of a build does not grow with the key changes of accounts that hold no seat, and a
//!   build that passes its work budget gives up with `Busy`.
//!
//! Every block is made by the production builders and signed with its producer's valid key; every
//! transaction is made by the production transaction builder and signed with valid keys; the
//! processor judges each one. Nothing here alters a byte.

#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used
)]

mod common;
mod fin4_chain;
mod lifted;

use std::collections::BTreeSet;
use std::sync::Arc;

use common::{Actor, Net, Scratch};
use fin4_chain::{TIP_TAIL, at, builder, changes_chain, genesis_point, stored, verified};
use heartwood_blockchain::commit::ChainStore;
use heartwood_blockchain::finality_proof::{At, Built, ProofBuilder};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::{Operation, RotateTarget};
use heartwood_crypto::transactions::{MemberKey, Transaction, public_key_of};
use heartwood_database::{DatabaseError, FinalityChangeRow};
use heartwood_finality::proof::codec::{Event, Proof};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, Amount, AnySecretKey, KeyRole};
use heartwood_state::State;
use lifted::{Lifted, net_enforced};
use zeroize::Zeroizing;

/// The election check every 24 rounds: no election on these chains.
const CADENCE: u32 = 24;

/// A chain being written slot by slot.
struct Writer<'a> {
    chain: Lifted<'a>,
    slot: u32,
}

impl<'a> Writer<'a> {
    fn new(net: &'a Net) -> Writer<'a> {
        Writer {
            chain: Lifted::new(net),
            slot: 1,
        }
    }

    /// `n` blocks without transactions, every validator forging.
    fn live(&mut self, n: u32) {
        for _ in 0..n {
            self.chain.accept(self.slot, &[]);
            self.slot += 1;
        }
    }

    /// A consensus-key update of `who` in the first slot of the next round (an update in the last
    /// slot of a round is in force a round later than the chain builder signs with it); its height.
    fn update(&mut self, who: &Address) -> u32 {
        while !self.slot.is_multiple_of(4) {
            self.live(1);
        }
        let update = self.chain.rotate(who);
        self.chain.accept(self.slot, &[update]);
        self.slot += 1;
        self.chain.state.height()
    }

    /// Blocks without transactions until the block at `height` is final, and one more.
    fn live_until_final(&mut self, height: u32) {
        while self.chain.state.finalized_height().expect("a tally") < height {
            self.live(1);
        }
        self.live(1);
    }

    /// A stall of `blocks` blocks: only `forging` forge their slots, too few to make a block final.
    fn stall(&mut self, forging: &BTreeSet<Address>, blocks: u32) {
        let end = self.chain.state.height() + blocks;
        while self.chain.state.height() < end {
            if forging.contains(&self.chain.scheduled(self.slot)) {
                self.chain.accept(self.slot, &[]);
            }
            self.slot += 1;
        }
    }
}

/// The two validators that forge through a stall.
fn two(net: &Net) -> BTreeSet<Address> {
    net.validators
        .iter()
        .map(|v| v.account.address)
        .take(2)
        .collect()
}

/// A proof's parts, or a panic naming the answer.
fn proof(answer: Built) -> (At, bool, bool, Vec<u8>) {
    match answer {
        Built::Proof {
            target,
            complete,
            successor,
            bytes,
            ..
        } => (target, complete, successor, bytes),
        other => panic!("not a proof: {other:?}"),
    }
}

#[test]
fn a_page_asked_with_successor_stops_where_its_extension_fits_and_else_without_it() {
    let net = Arc::new(net_enforced(CADENCE));
    let forging = two(&net);
    let rotated = *forging.first().expect("a validator");
    let mut w = Writer::new(&net);
    // An update final at once, then one followed by a stall, a live stretch that ends one block
    // after it is final (too short for the next round's opener to be final before the next stall),
    // and the next update with its stall.
    w.live(8);
    let first = w.update(&rotated);
    w.live(40);
    let second = w.update(&rotated);
    w.stall(&forging, 600);
    w.live_until_final(second);
    let third = w.update(&rotated);
    w.stall(&forging, 600);
    w.live(40);
    let (_scratch, store, _, state) = stored(&net, &w.chain.blocks, "fin4-pages-chainable");
    let b = builder(&net, &store, &state);
    let top = at(&store, b.finalized);

    // From the genesis block: the page at the first update's finalizing block, extended, although
    // the page at the second one's holds without its extension.
    let answer = b.build(at(&store, 1), top, true).expect("a read");
    let (page, complete, extended, bytes) = proof(answer);
    assert!(!complete && extended, "a page a client continues from");
    assert!(
        first < page.0 && page.0 < second,
        "{page:?} {first} {second}"
    );
    let checked = verified(&net, &genesis_point(&net), page, &bytes, true);
    let point = checked.successor.expect("the successor point");

    // From that page no page's extension fits: the page at the second update's finalizing block,
    // without its extension.
    let answer = b.build(page, top, true).expect("a read");
    let (next, complete, extended, bytes) = proof(answer);
    assert!(!complete && !extended, "a page without the extension");
    assert!(
        second < next.0 && next.0 < third,
        "{next:?} {second} {third}"
    );
    let checked = verified(&net, &point, next, &bytes, true);
    assert!(checked.successor.is_none());
    // The same page asked without `successor` is the same proof.
    let plain = proof(b.build(page, top, false).expect("a read"));
    assert_eq!((plain.0, plain.3), (next, bytes));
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

/// A chain on which a seated validator becomes a multisig account of the most members a record
/// holds (slot 3) and, after 30 empty blocks, registers the same record again 120 times in each of
/// three blocks one after the other, then 30 empty blocks: the stored chain and the height of the
/// first of the three.
#[allow(clippy::type_complexity)]
fn crowded(
    net: &Arc<Net>,
    name: &str,
) -> ((Scratch, ChainStore, Vec<FinalityChangeRow>, State), u32) {
    let mut chain = Lifted::new(net);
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
    let member = Actor {
        secret: key(1),
        address: holder,
    };
    let build = |b: &Builder<'_>| b.multisig_register(1, &members).expect("a multisig record");
    let fee = net.signed(&chain.state, &member, &build).unsigned().fee * 2;
    let secret = key(1);
    let mut slot = 4;
    for _ in 0..30 {
        chain.accept(slot, &[]);
        slot += 1;
    }
    let crowded = chain.state.height() + 1;
    for _ in 0..3 {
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
        chain.accept(slot, &[]);
        slot += 1;
    }
    (stored(net, &chain.blocks, name), crowded)
}

#[test]
fn an_extension_past_a_limit_gives_the_proof_without_it_and_crowded_blocks_no_proof() {
    let net = Arc::new(net_enforced(CADENCE));
    let ((_scratch, store, _, state), crowded) = crowded(&net, "fin4-pages-crowded");
    let b = builder(&net, &store, &state);
    assert!(b.finalized > crowded + 20, "{} {crowded}", b.finalized);
    let genesis = genesis_point(&net);

    // Below the crowded blocks: wherever the proof without the extension is complete, the proof
    // asked with `successor` is complete too, without the extension where it would pass the byte
    // limit.
    let mut unextended = 0;
    for height in crowded - 10..crowded {
        let target = at(&store, height);
        let plain = proof(b.build(at(&store, 1), target, false).expect("a read"));
        if !plain.1 {
            continue;
        }
        let (proven, complete, extended, bytes) =
            proof(b.build(at(&store, 1), target, true).expect("a read"));
        assert!(complete && proven == target, "{height}");
        let checked = verified(&net, &genesis, target, &bytes, true);
        assert_eq!(checked.successor.is_some(), extended, "{height}");
        if !extended {
            assert_eq!(bytes, plain.3, "{height}: the proof without the extension");
            unextended += 1;
        }
    }
    assert!(unextended > 0, "an extension passed the byte limit");

    // From a block between the record and the crowded blocks, a target that shows them is refused
    // as `segment_over_limit` at the target: the first crowded block in both modes, and the highest
    // final block, past the finalizing blocks of all three, without the extension.
    let trusted = at(&store, crowded - 10);
    for (height, successor) in [(crowded, false), (crowded, true), (b.finalized, false)] {
        let answer = b.build(trusted, at(&store, height), successor);
        assert_eq!(
            answer.expect("a read"),
            Built::SegmentOverLimit(height),
            "{height}"
        );
    }
}

/// The stores of `blocks` cut after each block at which an election is final and has not taken
/// effect, with the election's height.
fn pending_tips(net: &Net, blocks: &[Vec<u8>]) -> Vec<(usize, u32)> {
    let mut chain = Lifted::new(net);
    let mut tips = Vec::new();
    for (n, bytes) in blocks.iter().enumerate() {
        chain.apply(bytes.clone()).expect("the chain");
        let pending = (chain.state.rules()).and_then(|rules| rules.set_change().pending);
        let finalized = chain.state.finalized_height().expect("a tally");
        if let Some(p) = pending.filter(|p| p.election_height <= finalized) {
            tips.push((n + 1, p.election_height));
        }
    }
    tips
}

#[test]
fn an_election_final_but_not_in_effect_at_the_tip_is_shown_as_a_store_with_its_effect_shows_it() {
    let net = Arc::new(net_enforced(1));
    let blocks = changes_chain(&net, 60);
    let (_full_scratch, full, rows, full_state) = stored(&net, &blocks, "fin4-pages-effect");
    assert_eq!(rows.len(), 2);
    let later = builder(&net, &full, &full_state);
    let genesis = genesis_point(&net);
    let tips = pending_tips(&net, &blocks);
    assert!(!tips.is_empty(), "an election final before its effect");
    let mut shown = 0;
    for (n, election) in tips {
        let name = format!("fin4-pages-pending-{n}");
        let (_scratch, store, _, state) = stored(&net, &blocks[..n], &name);
        let b = builder(&net, &store, &state);
        assert!(b.pending.is_some(), "the election is pending at the tip");
        let mut lagging = 0_u32;
        for height in election..=b.finalized {
            let target = at(&store, height);
            // The verifier counts an entrant's headers from the header that seats it once that
            // header is final, so the last final blocks of the node can lie past what the store holds.
            let answer = b.build(at(&store, 1), target, false).expect("a read");
            if matches!(answer, Built::NotFinal) {
                lagging += 1;
                assert!(
                    lagging <= TIP_TAIL,
                    "{n} {height}: too many blocks without a proof"
                );
                continue;
            }
            assert!(
                lagging == 0,
                "{n} {height}: a proof after a block that lags"
            );
            let (_, complete, _, bytes) = proof(answer);
            assert!(complete, "{n} {height}");
            verified(&net, &genesis, target, &bytes, false);
            let decoded = Proof::decode(&bytes).expect("the proof's bytes");
            let mut events = decoded.segments.iter().flatten().flat_map(|e| &e.events);
            assert!(
                events.any(|e| matches!(e, Event::Election { .. })),
                "{n} {height}: the election is shown"
            );
            let (_, _, _, after) = proof(later.build(at(&full, 1), target, false).expect("a read"));
            assert_eq!(
                bytes, after,
                "{n} {height}: the bytes a store with the effect answers"
            );
            shown += 1;
        }
    }
    assert!(shown > 0);
}

/// A key different for each `(a, b)`.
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

/// The least work for which `b` builds the proof of its highest final block from the genesis block
/// with `successor`, and that proof's bytes.
fn least_work(store: &ChainStore, b: &ProofBuilder<'_>) -> (usize, Vec<u8>) {
    let ask = |work: usize| {
        let b = ProofBuilder { work, ..*b };
        b.build(at(store, 1), at(store, b.finalized), true)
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
    (lo, proof(ask(lo).expect("a read")).3)
}

#[test]
fn the_work_of_a_build_does_not_grow_with_the_key_changes_of_accounts_without_a_seat() {
    let net = Arc::new(net_enforced(CADENCE));
    let mut quiet = Lifted::new(&net);
    for slot in 1..=120 {
        quiet.accept(slot, &[]);
    }
    // Eight accounts without a seat rotate their account keys in every block from 2 to 100.
    let mut busy = Lifted::new(&net);
    let accounts: Vec<usize> = (4..12).collect();
    let mut current: Vec<Option<Actor>> = accounts.iter().map(|_| None).collect();
    let mut rotations = 0;
    for slot in 1..=120_u32 {
        let mut txs = Vec::new();
        if (2..=100).contains(&slot) {
            for (n, i) in accounts.iter().enumerate() {
                let address = net.others[*i].address;
                let fresh = key2(u8::try_from(n).unwrap() + 100, u8::try_from(slot).unwrap());
                let nonce = (busy.state.ledger().account(&address)).map_or(0, |a| a.nonce()) + 1;
                let rules = &net.tx_rules;
                let proofs = Builder::new(address, nonce, Amount::ZERO, &net.chain_scope, rules);
                let k = proofs.prove(KeyRole::Account, &fresh).expect("a proof");
                let signer = current[n].as_ref().unwrap_or(&net.others[*i]);
                txs.push(net.signed(&busy.state, signer, &|b| {
                    b.key_rotate(RotateTarget::Account, k.clone())
                        .expect("a rotation")
                }));
                current[n] = Some(Actor {
                    secret: fresh,
                    address,
                });
                rotations += 1;
            }
        }
        busy.accept(slot, &txs);
    }
    assert_eq!(rotations, 792);
    let (_q, quiet_store, _, quiet_state) = stored(&net, &quiet.blocks, "fin4-pages-quiet");
    let (_b, busy_store, _, busy_state) = stored(&net, &busy.blocks, "fin4-pages-busy");
    let (q, b) = (
        builder(&net, &quiet_store, &quiet_state),
        builder(&net, &busy_store, &busy_state),
    );
    assert_eq!(q.finalized, b.finalized);
    let (quiet_work, quiet_bytes) = least_work(&quiet_store, &q);
    let (busy_work, busy_bytes) = least_work(&busy_store, &b);
    assert_eq!(
        busy_work, quiet_work,
        "the same work with {rotations} changes"
    );
    assert_eq!(busy_bytes.len(), quiet_bytes.len());
    verified(
        &net,
        &genesis_point(&net),
        at(&busy_store, b.finalized),
        &busy_bytes,
        true,
    );
}
