//! The node-local table of the set changes that took effect (`finality_changes`), on a chain by slot
//! of four seats that enforces finality with an election check every round: two validators are
//! registered and voted for, each takes a seat at the effect of its own election, and a seated
//! validator updates its consensus key.
//!
//! A row is written by the node's writer with the block whose round start applied the change, from
//! what the processor reported for that block; a revert of the block removes it and the block
//! applied again writes it again; a state clear and the replay from the genesis block write the
//! same rows; and a store fed the same blocks from the genesis block (a node that syncs) holds the
//! same rows as one that ran long and dropped its undo records, at every depth of that pruning.
//!
//! Every block is made by the production builders and signed with its producer's valid key, and the
//! processor judges each one; nothing here alters a byte.

mod common;
mod fin4_chain;
mod lifted;

use std::sync::Arc;

use fin4_chain::{changes_chain, stored};
use heartwood_blockchain::restore;
use heartwood_database::{ChainRead, ChainWrite};

#[test]
fn the_table_holds_one_row_per_applied_effect_with_the_round_s_key_and_sequence() {
    let net = Arc::new(lifted::net_enforced(1));
    let blocks = changes_chain(&net, 60);
    let (_scratch, store, rows, state) = stored(&net, &blocks, "fin4-changes-rows");
    assert_eq!(rows.len(), 2, "two elections took effect");
    assert_eq!(
        rows.iter().map(|row| row.sequence).collect::<Vec<_>>(),
        [1, 2]
    );
    assert_eq!(store.database().finality_changes().unwrap(), rows);
    assert!(store.database().integrity().unwrap().is_ok());
    // The pending election, if any, has no row: the rules state holds it.
    let pending = state.rules().expect("enforced").set_change().pending;
    assert!(pending.is_none_or(|p| rows.iter().all(|r| r.election_height != p.election_height)));
}

#[test]
fn a_revert_of_the_effect_block_removes_its_row_and_the_block_again_writes_it() {
    let net = Arc::new(lifted::net_enforced(1));
    let blocks = changes_chain(&net, 60);
    let (_scratch, mut store, rows, mut state) = stored(&net, &blocks, "fin4-changes-revert");
    let last = *rows.last().expect("a row");
    // Revert down to the block before the opener of the last effect round.
    let mut taken = Vec::new();
    while state.round().number() >= last.effect_round {
        let undo = state.newest_undo().expect("an undo record").1.clone();
        taken.push(blocks[(state.height() - 2) as usize].clone());
        state.revert_last_block().expect("a revert");
        let mut writer = store.begin().expect("a chunk");
        writer.write_reverted(&state, &undo).expect("the revert");
        writer.commit().expect("committed");
    }
    let kept = &rows[..rows.len() - 1];
    assert_eq!(store.database().finality_changes().unwrap(), kept);
    assert!(store.database().integrity().unwrap().is_ok());
    let mut writer = store.begin().expect("a chunk");
    for bytes in taken.into_iter().rev() {
        let processed = net
            .process(&mut state, bytes, u32::MAX)
            .expect("a valid block");
        writer
            .write_applied(&processed.block, &state, &processed.applied)
            .expect("rows");
    }
    writer.commit().expect("committed");
    assert_eq!(store.database().finality_changes().unwrap(), rows);
}

#[test]
fn a_resynced_store_and_a_long_running_store_hold_the_same_rows_whatever_their_undo_depth() {
    let net = Arc::new(lifted::net_enforced(1));
    let blocks = changes_chain(&net, 60);
    let (_long, mut running, rows, state) = stored(&net, &blocks, "fin4-changes-long");
    let tip = state.height();
    // The long-running store drops its undo records to two depths, the second down to the tip.
    for depth in [12, 0] {
        let mut chunk = running.database_mut().begin().expect("a chunk");
        chunk.delete_undo_below(tip - depth).expect("pruned");
        chunk.commit().expect("committed");
        assert_eq!(
            running.database().undo_window().unwrap().map(|w| w.0),
            Some(tip - depth)
        );
        // A node that syncs the same chain from the genesis block.
        let (_fresh, synced, _, _) = stored(&net, &blocks, &format!("fin4-changes-sync-{depth}"));
        assert_eq!(
            synced.database().finality_changes().unwrap(),
            running.database().finality_changes().unwrap(),
            "at undo depth {depth}"
        );
        assert_eq!(running.database().finality_changes().unwrap(), rows);
    }
    // A state clear and the replay from the genesis block write the same rows again.
    let mut chunk = running.begin().expect("a chunk");
    chunk.delete_state().expect("cleared");
    chunk.commit().expect("committed");
    assert!(running.database().finality_changes().unwrap().is_empty());
    let replayed = restore(&mut running, &*net, &net.pinned, &net.genesis.bytes).expect("a replay");
    assert_eq!(replayed.state.height(), tip);
    assert_eq!(running.database().finality_changes().unwrap(), rows);
}
