//! The head reader over signed blocks above the genesis: blocks the production signing code makes
//! at heights 2 and up read as the strict decoder reads them (the block witness there is a full
//! signature, not the genesis form). Nothing here alters a block.

#![cfg(all(feature = "node", feature = "difftest"))]

mod chain_support;

use chain_support::*;
use heartwood_p2p::chain::ChainBlock;
use heartwood_primitives::mldsa;

#[test]
fn the_head_of_a_signed_block_reads_as_the_block_does() {
    mldsa::selftest::run().expect("the start-up self-test passes");
    for block in chain(5, 0).iter().skip(1) {
        assert!(block.height() >= 2);
        let (read, decoded) = (
            ChainBlock::read(&block.bytes),
            ChainBlock::decode(&block.bytes),
        );
        assert!(decoded.is_ok());
        assert_eq!(read, decoded, "height {}", block.height());
    }
}

#[test]
fn the_head_of_a_signed_block_with_a_body_reads_as_the_block_does() {
    mldsa::selftest::run().expect("the start-up self-test passes");
    let blocks = chain(3, 0);
    let parent = *blocks.last().unwrap().id.as_bytes();
    let transactions = vec![vec![5_u8; 40], vec![6_u8; 61]];
    let block = block_with_body(
        &identity(),
        4,
        parent,
        producer_of(4),
        seed(producer_of(4), 0),
        0,
        &transactions,
    );
    let (read, decoded) = (
        ChainBlock::read(&block.bytes),
        ChainBlock::decode(&block.bytes),
    );
    assert!(decoded.is_ok());
    assert_eq!(read, decoded);
}
