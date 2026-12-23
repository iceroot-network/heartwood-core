//! The chain of the tests of the node-local table of set changes and of the builder of finality
//! proofs, its store as the node writes it, and the builder and the production verifier over it.

#![allow(dead_code)]

use std::sync::OnceLock;

use heartwood_blockchain::commit::ChainStore;
use heartwood_blockchain::finality_proof::{At, Built, ProofBuilder, pending_of, proof_params};
use heartwood_blockchain::restore;
use heartwood_crypto::blocks::BlockId;
use heartwood_database::{ChainRead, FinalityChangeRow};
use heartwood_finality::proof::TrustedPoint;
use heartwood_finality::proof::verify::{Target, Verified, verify};
use heartwood_state::State;

use crate::common::{Net, POLICY, Scratch};
use crate::lifted::{Lifted, SEATS};

/// The chain: `extraseat` registered and voted for at once, `secondseat` registered and voted for
/// a little later, a seated genesis validator's key update, and empty slots up to `last`.
pub fn changes_chain(net: &Net, last: u32) -> Vec<Vec<u8>> {
    let mut chain = Lifted::new(net);
    let first = chain.register(0, "extraseat");
    chain.accept(1, &[first]);
    let vote = chain.vote(1, "extraseat");
    let second = chain.register(2, "secondseat");
    chain.accept(2, &[vote, second]);
    let vote = chain.vote(3, "secondseat");
    chain.accept(3, &[vote]);
    let rotated = net.validators[1].account.address;
    for slot in 4..=last {
        let txs = if slot == 18 {
            vec![chain.rotate(&rotated)]
        } else {
            Vec::new()
        };
        chain.accept(slot, &txs);
    }
    chain.blocks
}

/// The row the writer must hold for a block whose round start applied a change, from the
/// processor's state after it.
fn expected_row(
    state: &State,
    effect: heartwood_finality::set_change::Pending,
) -> FinalityChangeRow {
    let keys = state.round_keys().expect("a key table");
    FinalityChangeRow {
        effect_round: state.round().number(),
        election_height: effect.election_height,
        leaving: *effect.leaving.as_bytes(),
        entering: *effect.entering.as_bytes(),
        entrant_key_id: keys.key_of(&effect.entering).expect("the entrant's key").0,
        sequence: state.set_sequence(),
    }
}

/// Write the genesis block and `blocks` to a new store as the node does; the rows expected and the
/// state at the tip.
pub fn stored(
    net: &Net,
    blocks: &[Vec<u8>],
    name: &str,
) -> (Scratch, ChainStore, Vec<FinalityChangeRow>, State) {
    let scratch = Scratch::new(name);
    let mut store = scratch.open();
    let mut state = restore(&mut store, net, &net.pinned, &net.genesis.bytes)
        .expect("a first start")
        .state;
    let mut rows = Vec::new();
    let mut chunk = store.begin().expect("a chunk");
    for bytes in blocks {
        let processed = net
            .process(&mut state, bytes.clone(), u32::MAX)
            .expect("a valid block");
        chunk
            .write_applied(&processed.block, &state, &processed.applied)
            .expect("rows");
        let change = processed.applied.set_change.as_ref();
        if let Some(effect) = change.and_then(|change| change.effect) {
            rows.push(expected_row(&state, effect));
        }
    }
    chunk.commit().expect("committed");
    (scratch, store, rows, state)
}

/// The chain written to a new store one block at a time, as the node writes it, and `visit` called
/// at every tip with the store and the state there.
pub fn walk_tips(
    net: &Net,
    blocks: &[Vec<u8>],
    name: &str,
    mut visit: impl FnMut(u32, &ChainStore, &State),
) {
    let scratch = Scratch::new(name);
    let mut store = scratch.open();
    let mut state = restore(&mut store, net, &net.pinned, &net.genesis.bytes)
        .expect("a first start")
        .state;
    for (n, bytes) in blocks.iter().enumerate() {
        let mut chunk = store.begin().expect("a chunk");
        let processed = net
            .process(&mut state, bytes.clone(), u32::MAX)
            .expect("a valid block");
        chunk
            .write_applied(&processed.block, &state, &processed.applied)
            .expect("rows");
        chunk.commit().expect("committed");
        visit(u32::try_from(n + 1).expect("a count"), &store, &state);
    }
}

/// Every final block of the chain gets its proof from the genesis block within [`TIP_TAIL`] further
/// headers: at each tip the final blocks that answer `NotFinal` are the last ones only, at most
/// [`TIP_TAIL`] of them, and a block that answered `NotFinal` at a tip answers a proof at the tip
/// [`TIP_TAIL`] headers after it. The most final blocks that answered `NotFinal` at one tip.
pub fn every_final_block_is_proven_within_the_tail(
    net: &Net,
    blocks: &[Vec<u8>],
    name: &str,
) -> u32 {
    let (mut first, mut widest) = (std::collections::BTreeMap::new(), 0);
    walk_tips(net, blocks, name, |tip, store, state| {
        let b = builder(net, store, state);
        let trusted = at(store, 1);
        let mut waiting = Vec::new();
        for height in (2..=b.finalized).rev() {
            let answer = b.build(trusted, at(store, height), false).expect("a read");
            if !matches!(answer, Built::NotFinal) {
                break;
            }
            waiting.push(height);
        }
        let count = u32::try_from(waiting.len()).expect("a count");
        assert!(
            count <= TIP_TAIL,
            "tip {tip}: {count} final blocks without a proof"
        );
        widest = widest.max(count);
        first.retain(|height, _| waiting.contains(height));
        for height in waiting {
            let since = *first.entry(height).or_insert(tip);
            assert!(
                tip - since < TIP_TAIL,
                "block {height} has no proof {TIP_TAIL} headers after tip {since}"
            );
        }
    });
    widest
}

fn verifier_ready() {
    static DONE: OnceLock<()> = OnceLock::new();
    DONE.get_or_init(|| {
        heartwood_primitives::mldsa::selftest::run().expect("the self-test");
    });
}

/// The builder over `store` at the tip of `state`.
pub fn builder<'a>(net: &'a Net, store: &'a ChainStore, state: &State) -> ProofBuilder<'a> {
    let chain = &net.chain_scope.chain;
    ProofBuilder {
        read: store.database(),
        milestones: &net.milestones,
        chain: (chain.chain_id, chain.genesis_hash),
        params: proof_params(&net.milestones).expect("an enforcing chain"),
        finalized: state.finalized_height().expect("a tally"),
        pending: state
            .rules()
            .and_then(|rules| pending_of(rules, state.ledger().validators())),
        work: usize::MAX,
    }
}

/// The block at `height` of the stored chain.
pub fn at(store: &ChainStore, height: u32) -> At {
    (
        height,
        store
            .database()
            .block_id_at(height)
            .expect("a read")
            .expect("a block"),
    )
}

/// Verify `bytes` for `target` from `point` with the production verifier.
pub fn verified(
    net: &Net,
    point: &TrustedPoint,
    target: At,
    bytes: &[u8],
    successor: bool,
) -> Verified {
    verifier_ready();
    let params = proof_params(&net.milestones).expect("an enforcing chain");
    let target = Target {
        height: target.0,
        id: BlockId::from_bytes(target.1),
    };
    verify(
        bytes,
        point,
        &net.chain_scope.chain,
        &params,
        target,
        &POLICY,
        successor,
    )
    .unwrap_or_else(|refusal| panic!("the proof of {} is refused: {refusal:?}", target.height))
}

/// The most final blocks at the tip that the verifier's count may not have reached, and the most
/// further headers a block that answers `NotFinal` waits for its proof (`docs/spec/api.md` 4.28).
/// For a network of `N` seats and threshold `T` on which every seat makes a header in each round it
/// is `4N - 2T - 1` (the verifier needs the `T`-th distinct header of the seats that vote, twice,
/// each at most `2N - 1` headers away when `T = N - 1`; the node is final `2T - 1` headers after a
/// block): 9 at the 4 seats of these networks. PROVISIONAL: the rules fix no number, since a seat
/// that misses rounds, or a network of fewer than 4 seats, has none.
pub const TIP_TAIL: u32 = 9;
const _: () = assert!(TIP_TAIL == 4 * SEATS - 2 * (2 * SEATS / 3 + 1) - 1);

pub fn genesis_point(net: &Net) -> TrustedPoint {
    let params = proof_params(&net.milestones).expect("an enforcing chain");
    TrustedPoint::genesis(&net.genesis.bytes, &net.chain_scope.chain, &params)
        .expect("the genesis point")
}

/// The proof of every final block above `trusted`, with and without the extension, each complete
/// and accepted by the production verifier from `point` with the builder's finalizing height and
/// extension; how many were extended. The verifier counts an entrant's headers from the header that
/// seats it once that header is final, so its count can lie behind the node's at the tip: the last
/// few final blocks are then not yet provable (`NotFinal`), and no block before them is.
pub fn prove_every_final_block(
    net: &Net,
    store: &ChainStore,
    builder: &ProofBuilder<'_>,
    (trusted, point): (u32, &TrustedPoint),
) -> usize {
    let (mut extended, mut lagging) = (0, 0_u32);
    for height in trusted + 1..=builder.finalized {
        let target = at(store, height);
        for successor in [false, true] {
            let answer = builder
                .build(at(store, trusted), target, successor)
                .expect("a read");
            let Built::Proof {
                target: proven,
                finalizing,
                complete,
                successor: ext,
                bytes,
            } = answer
            else {
                assert!(
                    matches!(answer, Built::NotFinal) && lagging < TIP_TAIL,
                    "no proof of the final block {height} from {trusted}: {answer:?}"
                );
                lagging += u32::from(!successor);
                continue;
            };
            assert!(lagging == 0, "a proof of {height} after one that lags");
            assert!(complete && proven == target, "height {height}");
            let checked = verified(net, point, target, &bytes, successor);
            assert_eq!(checked.finalizing_height, finalizing, "height {height}");
            assert_eq!(checked.successor.is_some(), ext, "height {height}");
            extended += usize::from(ext);
        }
    }
    extended
}

/// The proofs from the genesis point to `target`, each from the block the one before reached with
/// the point its extension gave, every one accepted by the production verifier: the blocks each
/// proof reached, the last one `target` itself.
pub fn chain_to(
    net: &Net,
    store: &ChainStore,
    builder: &ProofBuilder<'_>,
    target: u32,
) -> Vec<u32> {
    let (mut point, mut trusted, mut reached) = (genesis_point(net), at(store, 1), Vec::new());
    loop {
        let answer = builder
            .build(trusted, at(store, target), true)
            .expect("a read");
        let Built::Proof {
            target: proven,
            complete,
            bytes,
            ..
        } = answer
        else {
            panic!("no proof from {} towards {target}: {answer:?}", trusted.0);
        };
        assert_eq!(proven, at(store, proven.0), "a block of the chain");
        let checked = verified(net, &point, proven, &bytes, true);
        reached.push(proven.0);
        if complete {
            assert_eq!(proven.0, target);
            return reached;
        }
        assert!(proven.0 > trusted.0 && proven.0 < target, "{reached:?}");
        point = (checked.successor).expect("a page gives the point the next one starts from");
        trusted = proven;
    }
}

/// The proof of `target` built from `trusted`, judged by the production verifier from `point`.
pub fn judged(
    net: &Net,
    point: &TrustedPoint,
    target: At,
    bytes: &[u8],
    successor: bool,
) -> Result<Verified, heartwood_finality::proof::Refusal> {
    verifier_ready();
    let params = proof_params(&net.milestones).expect("an enforcing chain");
    let target = Target {
        height: target.0,
        id: BlockId::from_bytes(target.1),
    };
    verify(
        bytes,
        point,
        &net.chain_scope.chain,
        &params,
        target,
        &POLICY,
        successor,
    )
}

/// What the production verifier made of the builder's proofs of a run of final blocks, each asked
/// with and without the successor extension.
#[derive(Debug, Default)]
pub struct Verdicts {
    /// The proofs the verifier accepted with the builder's finalizing height and extension.
    pub accepted: usize,
    /// The answers that are not a proof (the newest final blocks, or too many silent seats).
    pub waiting: usize,
    /// The proofs the verifier refused: the target, whether `successor` was asked, the refusal.
    pub refused: Vec<(u32, bool, String)>,
    /// The proofs accepted with another finalizing height: the target, `successor`, the builder's
    /// height and the verifier's.
    pub moved: Vec<(u32, bool, u32, u32)>,
    /// The proofs whose extension the verifier did not follow: the target, the builder's
    /// `successor` and whether the verifier gave a point.
    pub points: Vec<(u32, bool, bool)>,
}

impl Verdicts {
    /// Every proof was accepted as the builder named it.
    pub fn clean(&self) -> bool {
        self.refused.is_empty() && self.moved.is_empty() && self.points.is_empty()
    }
}

/// The builder's proof of each final block of `heights` above the trusted block `trusted`, from
/// `point`, with and without the extension, judged by the production verifier: each answer that is
/// a proof is complete, and is accepted with the builder's finalizing height and extension.
pub fn verdicts(
    net: &Net,
    store: &ChainStore,
    builder: &ProofBuilder<'_>,
    (trusted, point): (u32, &TrustedPoint),
    heights: impl IntoIterator<Item = u32>,
) -> Verdicts {
    let mut out = Verdicts::default();
    for height in heights {
        if height <= trusted || height > builder.finalized {
            continue;
        }
        let target = at(store, height);
        for successor in [false, true] {
            let answer = (builder.build(at(store, trusted), target, successor)).expect("a read");
            let Built::Proof {
                target: proven,
                finalizing,
                complete,
                successor: ext,
                bytes,
            } = answer
            else {
                out.waiting += 1;
                continue;
            };
            assert!(complete && proven == target, "height {height}");
            match judged(net, point, target, &bytes, successor) {
                Err(refusal) => out
                    .refused
                    .push((height, successor, format!("{refusal:?}"))),
                Ok(v) if v.finalizing_height != finalizing => {
                    out.moved
                        .push((height, successor, finalizing, v.finalizing_height));
                }
                Ok(v) if v.successor.is_some() != ext => {
                    out.points.push((height, ext, v.successor.is_some()));
                }
                Ok(_) => out.accepted += 1,
            }
        }
    }
    out
}

/// The point the extended proof of the block at `height` from the genesis point gives, when the
/// builder extends it and the verifier accepts it.
pub fn point_at(
    net: &Net,
    store: &ChainStore,
    builder: &ProofBuilder<'_>,
    height: u32,
) -> Option<TrustedPoint> {
    let target = at(store, height);
    let Ok(Built::Proof {
        successor: true,
        bytes,
        ..
    }) = builder.build(at(store, 1), target, true)
    else {
        return None;
    };
    judged(net, &genesis_point(net), target, &bytes, true)
        .ok()
        .and_then(|v| v.successor)
}

/// A chain of the four seats of [`net_enforced`](crate::lifted::net_enforced) drawn from a few
/// knobs. `others[0]` registers as `extraseat` in slot 1 and `others[1]` votes for it in slot 2, so
/// an election seats it; `others[2]` registers as `secondseat` in slot 2. Every slot after is
/// counted from `seated`, the first slot in which `extraseat` holds a seat.
#[derive(Clone, Debug, Default)]
pub struct Shape {
    /// The last slot.
    pub last: u32,
    /// `extraseat` updates its consensus key this many slots after `seated`.
    pub update: Option<u32>,
    /// `others[3]` votes for `secondseat` this many slots after `seated`.
    pub vote: Option<u32>,
    /// `secondseat` updates its consensus key this many slots after it first holds a seat.
    pub second_update: Option<u32>,
    /// Seats that make no block: the seat at this place of the round's order without
    /// `extraseat` (modulo its length), from this many slots after `seated`, for this many slots.
    pub miss: Vec<(usize, u32, u32)>,
    /// `extraseat` resigns for a time this many slots after `seated` and revokes the
    /// resignation this many slots after `seated`, so that it leaves the set and enters again.
    pub leave: Option<(u32, u32)>,
}

/// The blocks of the chain `shape` draws. A change whose slot is not made goes into the next block
/// made; a key update waits for a block that is not the last of its round (the builder of the chain
/// signs with an updated key from the round after its block), and the revocation for the delay
/// after the resignation.
pub fn shaped_chain(net: &Net, shape: &Shape) -> Vec<Vec<u8>> {
    use heartwood_crypto::transactions::types::ResignKind;
    let mut chain = Lifted::new(net);
    let (first, second) = (net.others[0].address, net.others[2].address);
    let reg = chain.register(0, "extraseat");
    chain.accept(1, &[reg]);
    let vote = chain.vote(1, "extraseat");
    let reg = chain.register(2, "secondseat");
    chain.accept(2, &[vote, reg]);
    let (mut seated, mut second_seated) = (None::<u32>, None::<u32>);
    let mut missing: Vec<(heartwood_primitives::Address, u32, u32)> = Vec::new();
    let skipped = |chain: &Lifted<'_>,
                   missing: &[(heartwood_primitives::Address, u32, u32)],
                   slot| {
        (missing.iter())
            .any(|(seat, from, to)| (*from..*to).contains(&slot) && chain.scheduled(slot) == *seat)
    };
    // the update, the vote, the second update, the resignation (its height) and the revocation
    let (mut updated, mut voted, mut second_updated) = (false, false, false);
    let (mut resigned, mut revoked) = (None::<u32>, false);
    for slot in 3..=shape.last {
        let order = chain.state.round().order().to_vec();
        if seated.is_none() && order.contains(&first) {
            seated = Some(slot);
        }
        if second_seated.is_none() && order.contains(&second) {
            second_seated = Some(slot);
        }
        let rel = seated.map(|s| slot - s);
        for (place, from, len) in &shape.miss {
            if rel == Some(*from) {
                let others: Vec<_> = order.iter().filter(|a| **a != first).collect();
                missing.push((*others[place % others.len()], slot, slot + len));
            }
        }
        if skipped(&chain, &missing, slot) {
            continue;
        }
        let seats = chain.seats();
        let keyed = (slot + 1..(slot / seats + 1) * seats).any(|s| !skipped(&chain, &missing, s));
        let reached = |at: Option<u32>| rel.zip(at).is_some_and(|(r, at)| r >= at);
        let mut txs = Vec::new();
        if !updated && keyed && reached(shape.update) {
            updated = true;
            txs.push(chain.rotate(&first));
        }
        if !voted && reached(shape.vote) {
            voted = true;
            txs.push(chain.vote(3, "secondseat"));
        }
        let second_due = second_seated.zip(shape.second_update);
        if !second_updated && keyed && second_due.is_some_and(|(s, after)| slot - s >= after) {
            second_updated = true;
            txs.push(chain.rotate(&second));
        }
        let height = chain.state.height() + 1;
        if let Some((resign, revoke)) = shape.leave {
            if resigned.is_none() && reached(Some(resign)) {
                resigned = Some(height);
                txs.push(chain.resign(&first, ResignKind::Temporary));
            } else if !revoked
                && reached(Some(revoke))
                && resigned.is_some_and(|at| height - 1 - at >= 5)
            {
                revoked = true;
                txs.push(chain.resign(&first, ResignKind::Revoke));
            }
        }
        chain.accept(slot, &txs);
    }
    chain.blocks
}

/// Every proof of `verdicts` was accepted as the builder named it.
pub fn assert_clean(what: &str, v: &Verdicts) {
    eprintln!(
        "VERDICTS {what}: accepted {}, waiting {}, refused {}, moved {}, points {}",
        v.accepted,
        v.waiting,
        v.refused.len(),
        v.moved.len(),
        v.points.len()
    );
    assert!(
        v.clean(),
        "{what}: refused {:?}, moved {:?}, points {:?}",
        v.refused,
        v.moved,
        v.points
    );
}
