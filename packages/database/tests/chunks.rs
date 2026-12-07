//! Chunks and savepoints: all of a chunk or none of it, and a block's savepoint that takes back
//! only that block.

mod common;

use common::{Scratch, account_write, block, heights};
use heartwood_database::{ChainRead, ChainWrite};

#[test]
fn a_chunk_that_is_dropped_leaves_the_store_as_it_was() {
    let scratch = Scratch::new("chunk-dropped");
    let mut database = scratch.open();
    {
        let mut chunk = database.begin().unwrap();
        chunk.put_block(&block(1, 2)).unwrap();
        chunk.put_state(&account_write(1, 0x21, 5)).unwrap();
        // The chunk reads its own rows.
        assert_eq!(chunk.tip_height().unwrap(), Some(1));
        assert_eq!(chunk.state_records().unwrap().accounts.len(), 1);
    }
    assert_eq!(database.tip_height().unwrap(), None);
    assert!(database.state_records().unwrap().chain.is_empty());
}

#[test]
fn a_committed_chunk_is_whole() {
    let scratch = Scratch::new("chunk-committed");
    let mut database = scratch.open();
    let mut chunk = database.begin().unwrap();
    for height in 1..=4 {
        chunk.put_block(&block(height, 1)).unwrap();
    }
    chunk.put_state(&account_write(4, 0x21, 5)).unwrap();
    chunk.commit().unwrap();
    assert_eq!(heights(&database), [1, 2, 3, 4]);
    assert_eq!(database.state_records().unwrap().accounts.len(), 1);
}

#[test]
fn a_savepoint_takes_back_one_block_and_keeps_the_others_of_the_chunk() {
    let scratch = Scratch::new("chunk-savepoint");
    let mut database = scratch.open();
    let mut chunk = database.begin().unwrap();
    {
        let mut one = chunk.savepoint().unwrap();
        one.put_block(&block(1, 1)).unwrap();
        one.commit().unwrap();
    }
    {
        // A block refused halfway: its rows are not in the chunk.
        let mut two = chunk.savepoint().unwrap();
        two.put_block(&block(2, 2)).unwrap();
        two.put_state(&account_write(2, 0x22, 8)).unwrap();
        assert_eq!(two.tip_height().unwrap(), Some(2));
    }
    assert_eq!(chunk.tip_height().unwrap(), Some(1));
    assert!(chunk.state_records().unwrap().chain.is_empty());
    {
        let mut again = chunk.savepoint().unwrap();
        again.put_block(&block(2, 0)).unwrap();
        again.put_state(&account_write(2, 0x23, 9)).unwrap();
        again.commit().unwrap();
    }
    {
        let mut three = chunk.savepoint().unwrap();
        three.put_block(&block(3, 0)).unwrap();
        three.rollback().unwrap();
    }
    chunk.commit().unwrap();
    assert_eq!(heights(&database), [1, 2]);
    let state = database.state_records().unwrap();
    assert_eq!(state.accounts.len(), 1);
    assert_eq!(state.accounts[0].0, [0x23; 32]);
}
