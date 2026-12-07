//! The read the shadow recorder makes of the chain a header extends answers from the open chunk:
//! the producer and the id of a block already committed, of a block written earlier in the same
//! open chunk, and nothing above the chunk's tip.
//!
//! The chain is the one of `lifted::scenario` (valid blocks made by the production builders). It is
//! processed and written block by block, as the node thread does; the expected producer and id of
//! each height are taken from the processed block, not from the function under test. No byte is
//! changed.

mod common;
mod lifted;

use std::collections::BTreeMap;
use std::sync::Arc;

use common::Scratch;
use heartwood_blockchain::{Ancestor, ancestor_at, restore};
use heartwood_crypto::blocks::BlockId;

#[test]
fn the_chain_read_answers_from_committed_rows_from_the_open_chunk_and_not_above_the_tip() {
    let net = Arc::new(lifted::net());
    let scenario = lifted::scenario(&net);
    let scratch = Scratch::new("fin25-chain-read");
    let mut store = scratch.open();
    let mut state = restore(&mut store, &*net, &net.pinned, &net.genesis.bytes)
        .expect("a first start")
        .state;

    let committed = 6_usize;
    let in_chunk = 4_usize;
    assert!(
        scenario.blocks.len() >= committed + in_chunk,
        "enough blocks"
    );
    let mut expected: BTreeMap<u32, Ancestor> = BTreeMap::new();

    // The first blocks are committed.
    {
        let mut chunk = store.begin().expect("a chunk");
        for bytes in &scenario.blocks[..committed] {
            let processed = net
                .process(&mut state, bytes.clone(), u32::MAX)
                .expect("a valid block");
            chunk
                .write_applied(&processed.block, &state, &processed.applied)
                .expect("rows");
            expected.insert(
                state.height(),
                Ancestor {
                    producer: processed.block.block.producer,
                    id: BlockId::from_bytes(processed.block.block.id),
                },
            );
        }
        chunk.commit().expect("committed");
    }
    let committed_tip = state.height();

    // The next blocks are in an open chunk that is not committed when the reads are made.
    let mut chunk = store.begin().expect("a chunk");
    for bytes in &scenario.blocks[committed..committed + in_chunk] {
        let processed = net
            .process(&mut state, bytes.clone(), u32::MAX)
            .expect("a valid block");
        chunk
            .write_applied(&processed.block, &state, &processed.applied)
            .expect("rows");
        expected.insert(
            state.height(),
            Ancestor {
                producer: processed.block.block.producer,
                id: BlockId::from_bytes(processed.block.block.id),
            },
        );
    }
    let chunk_tip = state.height();
    assert!(
        committed_tip < chunk_tip,
        "the chunk holds blocks of its own"
    );

    for height in 2..=chunk_tip {
        assert_eq!(
            ancestor_at(&chunk, height),
            expected.get(&height).copied(),
            "the block at height {height} ({})",
            if height <= committed_tip {
                "committed"
            } else {
                "in the open chunk"
            }
        );
    }
    assert_eq!(
        ancestor_at(&chunk, chunk_tip + 1),
        None,
        "nothing above the tip"
    );
    assert_eq!(
        ancestor_at(&chunk, u32::MAX),
        None,
        "nothing far above the tip"
    );
    // Producers differ along the chain, so a read that answered a fixed row would not pass.
    let producers: std::collections::BTreeSet<_> = expected
        .values()
        .map(|ancestor| ancestor.producer)
        .collect();
    assert!(producers.len() > 1, "the heights name different producers");
}
