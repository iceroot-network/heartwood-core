//! The seated set at a height read from a store (`StoredSets`), on chains by slot of four seats
//! whose first milestone entry lifts the finality fields: one that does not enforce finality (a
//! seat change, a consensus key update and empty slots, among them a round's opener) and one that
//! enforces it (a gated seat change at an election check, which raises the set sequence).
//!
//! Every block is made by the production builders and signed by its producer's valid key; the
//! processor judges each one (rule 4 included) and the node's writer stores it. What the store is
//! expected to answer for a height is taken from the processor's state after the block: the
//! seats of its key table, its set sequence and the height that opened its round. Nothing here
//! alters a byte or a signature.

mod common;
mod lifted;

use std::sync::Arc;

use common::{Net, Scratch};
use heartwood_blockchain::commit::ChainStore;
use heartwood_blockchain::restore;
use heartwood_blockchain::stored_sets::StoredSets;
use heartwood_finality::{Seat, SeatedSet, SetAtHeight};
use heartwood_state::State;
use lifted::Lifted;

/// What the processor's state said after each block, by height from 1.
struct Expected {
    sets: Vec<SeatedSet>,
    sequence: u32,
}

fn set_of(state: &State, first: u32) -> SeatedSet {
    let seats = (state.round_keys())
        .expect("a key table")
        .seats()
        .iter()
        .map(|seat| Seat {
            validator: seat.validator,
            consensus_key: seat.consensus_key,
        })
        .collect();
    SeatedSet::new(state.set_sequence(), first, seats).expect("a set")
}

/// Write the genesis block and `blocks` to a new store, as the node does, and note the state's set
/// after each block.
fn stored(net: &Arc<Net>, blocks: &[Vec<u8>], name: &str) -> (Scratch, ChainStore, Expected) {
    let scratch = Scratch::new(name);
    let mut store = scratch.open();
    let mut state = restore(&mut store, &**net, &net.pinned, &net.genesis.bytes)
        .expect("a first start")
        .state;
    let mut first = 1;
    let mut sets = vec![set_of(&state, first)];
    let mut chunk = store.begin().expect("a chunk");
    for bytes in blocks {
        let round = state.round().number();
        let processed = net
            .process(&mut state, bytes.clone(), u32::MAX)
            .expect("a valid block");
        chunk
            .write_applied(&processed.block, &state, &processed.applied)
            .expect("rows");
        if state.round().number() != round {
            first = state.height();
        }
        sets.push(set_of(&state, first));
    }
    chunk.commit().expect("committed");
    let sequence = state.set_sequence();
    (scratch, store, Expected { sets, sequence })
}

fn sets<'r>(net: &'r Net, store: &'r ChainStore, enforced: bool, sequence: u32) -> StoredSets<'r> {
    let chain = &net.chain_scope.chain;
    StoredSets {
        read: store.database(),
        chain: (chain.chain_id, chain.genesis_hash),
        milestones: &net.milestones,
        enforced,
        current_sequence: sequence,
    }
}

/// The chain of four seats that enforces finality with a check every round: a validator registered
/// in slot 1 and voted for in slot 2 is elected at the first check and seated once that is final.
fn gated_chain(net: &Net) -> Vec<Vec<u8>> {
    let mut chain = Lifted::new(net);
    let register = chain.register(0, "extraseat");
    for slot in 1..=40 {
        let txs = match slot {
            1 => vec![register.clone()],
            2 => vec![chain.vote(1, "extraseat")],
            _ => Vec::new(),
        };
        chain.accept(slot, &txs);
    }
    chain.blocks
}

#[test]
fn the_set_at_each_height_equals_the_round_s_table() {
    let net = Arc::new(lifted::net());
    let scenario = lifted::scenario(&net);
    let (_scratch, store, expected) = stored(&net, &scenario.blocks, "fin4-sets-lifted");
    assert_eq!(expected.sequence, 0);
    let read = sets(&net, &store, false, 0);
    let mut seen_rotation = false;
    for (index, want) in expected.sets.iter().enumerate() {
        let height = u32::try_from(index + 1).expect("a height");
        assert_eq!(read.set_at(height).as_ref(), Some(want), "height {height}");
        if let Some(before) = index.checked_sub(1).map(|i| &expected.sets[i]) {
            let same_seats = before.validators().eq(want.validators());
            seen_rotation |= same_seats && before.members() != want.members();
        }
    }
    assert!(seen_rotation, "a round enacts the key update");
    let entered = expected.sets.last().expect("sets");
    assert!(
        entered.contains(&scenario.entered),
        "the seat change is stored"
    );

    let net = Arc::new(lifted::net_enforced(1));
    let blocks = gated_chain(&net);
    let (_scratch, store, expected) = stored(&net, &blocks, "fin4-sets-gated");
    assert_eq!(expected.sequence, 1, "one gated change");
    let read = sets(&net, &store, true, expected.sequence);
    for (index, want) in expected.sets.iter().enumerate() {
        let height = u32::try_from(index + 1).expect("a height");
        assert_eq!(read.set_at(height).as_ref(), Some(want), "height {height}");
    }
}

#[test]
fn the_sequence_after_an_effect_is_one_more() {
    let net = Arc::new(lifted::net_enforced(1));
    let blocks = gated_chain(&net);
    let (_scratch, store, expected) = stored(&net, &blocks, "fin4-sets-effect");
    let read = sets(&net, &store, true, expected.sequence);
    let tip = u32::try_from(expected.sets.len()).expect("a height");
    let at = |h: u32| read.set_at(h).expect("a set");
    let effect = (2..=tip)
        .find(|&h| at(h).sequence() == 1)
        .expect("the effect is stored");
    let before = at(effect - 1);
    let after = at(effect);
    assert_eq!(before.sequence(), 0);
    assert_eq!(after.sequence(), before.sequence() + 1);
    assert_eq!(after.first_height(), effect, "the effect opens its round");
    assert_ne!(
        before.validators().collect::<Vec<_>>(),
        after.validators().collect::<Vec<_>>(),
        "one seat changed"
    );
    assert!((effect..=tip).all(|h| at(h).sequence() == 1));
    // The current sequence bounds the search: a reader that is told the tip is still at 0 finds
    // no sequence for the blocks after the effect, and none of them is taken for another set.
    let stale = sets(&net, &store, true, 0);
    assert_eq!(stale.set_at(effect), None);
    assert_eq!(stale.set_at(effect - 1), Some(before));
}

#[test]
fn height_one_is_the_genesis_set() {
    for (net, enforced) in [
        (Arc::new(lifted::net()), false),
        (Arc::new(lifted::net_enforced(1)), true),
    ] {
        let genesis = net.genesis_state();
        let want = set_of(&genesis, 1);
        let (_scratch, store, expected) = stored(&net, &[], "fin4-sets-genesis");
        let read = sets(&net, &store, enforced, expected.sequence);
        let got = read.set_at(1).expect("the genesis set");
        assert_eq!(got, want);
        assert_eq!((got.sequence(), got.first_height()), (0, 1));
        assert_eq!(
            got.members().len(),
            usize::try_from(lifted::SEATS).expect("seats")
        );
    }
}

#[test]
fn a_height_above_the_tip_is_none() {
    let net = Arc::new(lifted::net());
    let scenario = lifted::scenario(&net);
    let (_scratch, store, expected) = stored(&net, &scenario.blocks, "fin4-sets-above");
    let read = sets(&net, &store, false, 0);
    let tip = u32::try_from(expected.sets.len()).expect("a height");
    assert!(read.set_at(tip).is_some());
    assert_eq!(read.set_at(tip + 1), None);
    assert_eq!(read.set_at(u32::MAX), None);
    assert_eq!(read.set_at(0), None);
}
