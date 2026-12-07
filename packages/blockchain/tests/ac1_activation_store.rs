//! The activation order of the asset layer on a chain by slot, through a real store: the layer is
//! made by the migration at the first block under the entry (the block that opens the round, not
//! the block at the entry's height), the store keeps it as a layer part that its reader takes only
//! at or above the marker's first block, and the records below that block read as they always did.
//!
//! The chain is that of `ac1_activation.rs` (rounds by slot, four seats, an entry at height 22 that
//! sets `seedbed.assets`; blocks 21 to 23 are in round 6 and block 24 in slot 24 opens round 7).
//! Every block is forged by the producer the rules schedule and processed by the real processor, the
//! creation is built by the production builder, the store is a real file closed and opened again
//! after each block from height 20 on, and nothing is altered after it is built.

#[path = "ac1_activation.rs"]
#[allow(dead_code)]
mod activation;

use activation::common::{LATE, Scratch};
use activation::{Chain, creation_at, net, values_for};
use heartwood_blockchain::{ChainStore, RestorePath, Restored, restore};
use heartwood_database::ChainRead;
use heartwood_state::persist::{LayerRecords, export_layers, export_records};

/// Whether a state's layer records are the empty ones of a state without the layer.
fn no_layers(layers: &LayerRecords) -> bool {
    layers.marker.is_empty() && layers.assets.is_empty() && layers.escrow.is_empty()
}

fn start(net: &activation::common::Net, scratch: &Scratch) -> (ChainStore, Restored) {
    let mut store = scratch.open();
    let restored = restore(&mut store, net, &net.pinned, &net.genesis.bytes).expect("a start");
    (store, restored)
}

#[test]
fn the_layer_part_is_written_and_read_across_a_by_slot_activation_block_and_a_revert() {
    let net = net();
    let scratch = Scratch::new("ac1-activation-store");
    let (mut store, first) = start(&net, &scratch);
    let mut chain = Chain::new(&net);
    assert_eq!(
        first.state, chain.state,
        "the store starts at the genesis state"
    );
    // Blocks 2 to 23, one transfer in each, each written to the store and read back from height 20.
    let mut before_layer = Vec::new();
    for slot in (1..=20).chain([21, 22]) {
        let bytes = chain.forge(slot, &[]);
        let processed = net
            .process(&mut chain.state, bytes, LATE)
            .unwrap_or_else(|error| panic!("the block in slot {slot}: {error}"));
        let mut writer = store.begin().expect("a chunk");
        writer
            .write_applied(&processed.block, &chain.state, &processed.applied)
            .expect("the block's rows");
        writer.commit().expect("the chunk");
        if chain.state.height() >= 20 {
            drop(store);
            let (reopened, restored) = start(&net, &scratch);
            store = reopened;
            let height = chain.state.height();
            assert_eq!(restored.path, RestorePath::FromRecords, "height {height}");
            assert_eq!(restored.state, chain.state, "height {height}");
            assert!(
                restored.state.ledger().assets().is_none(),
                "no layer below the activation block, height {height}"
            );
            assert!(
                no_layers(&export_layers(&restored.state)),
                "no layer part below the activation block, height {height}"
            );
            before_layer.push(export_records(&restored.state).expect("records"));
        }
    }
    assert_eq!(chain.state.height(), 23);
    let at_23 = chain.state.clone();
    // The block that opens round 7 carries the creation: the migration makes the layer in it.
    let params = values_for(&chain, 24);
    assert!(params.seedbed_features().assets, "slot 24 opens round 7");
    let create = creation_at(&net, &chain.state, params);
    let bytes = chain.forge(24, std::slice::from_ref(&create));
    let processed = net
        .process(&mut chain.state, bytes, LATE)
        .expect("block 24 is accepted");
    let mut writer = store.begin().expect("a chunk");
    writer
        .write_applied(&processed.block, &chain.state, &processed.applied)
        .expect("the block's rows");
    writer.commit().expect("the chunk");
    assert_eq!(
        chain.state.ledger().assets().expect("the layer").since(),
        24
    );
    drop(store);
    let (reopened, restored) = start(&net, &scratch);
    store = reopened;
    assert_eq!(restored.path, RestorePath::FromRecords);
    assert_eq!(restored.state, chain.state, "the layer is read back");
    assert_eq!(
        restored.state.ledger().assets().expect("the layer").since(),
        24,
        "the layer is dated by the block that made it"
    );
    assert_eq!(export_layers(&restored.state), export_layers(&chain.state));
    assert!(
        !no_layers(&export_layers(&restored.state)),
        "a layer part is stored"
    );
    assert!(store.database().integrity().expect("a check").is_ok());
    // Taking block 24 back takes the layer away from the store: the records below it are as they were.
    let undo = chain.state.newest_undo().expect("an undo record").1.clone();
    chain.state.revert_last_block().expect("a revert");
    let mut writer = store.begin().expect("a chunk");
    writer
        .write_reverted(&chain.state, &undo)
        .expect("the revert");
    writer.commit().expect("the chunk");
    assert_eq!(chain.state, at_23);
    drop(store);
    let (reopened, restored) = start(&net, &scratch);
    store = reopened;
    assert_eq!(
        restored.state, at_23,
        "the state before the activation block is back"
    );
    assert!(restored.state.ledger().assets().is_none());
    assert!(no_layers(&export_layers(&restored.state)));
    assert_eq!(
        export_records(&restored.state).expect("records"),
        *before_layer.last().expect("a record read before the layer"),
        "the records below the activation block read byte for byte as before"
    );
    assert!(store.database().integrity().expect("a check").is_ok());
}
