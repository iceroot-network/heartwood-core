use std::cell::Cell;

use super::*;
use crate::limits::{BlockParams, MAX_BLOCKS, block_reply_limit};

/// `count` blocks of `size` bytes, made one at a time; `pulled` counts those made.
fn blocks(count: usize, size: usize, pulled: &Cell<usize>) -> impl Iterator<Item = ListedBlock> {
    (0..count).map(move |n| {
        pulled.set(pulled.get() + 1);
        ListedBlock {
            block: vec![u8::try_from(n % 251).unwrap_or(0); size],
        }
    })
}

#[test]
fn the_first_block_goes_whatever_its_size_and_the_next_only_if_it_fits() {
    let pulled = Cell::new(0);
    let sent = cut_to_limit(blocks(5, 1_000, &pulled), 10);
    assert_eq!(sent.len(), 1);
    assert_eq!(pulled.get(), 1, "a full reply reads no further");
    let sent = cut_to_limit(blocks(5, 1_000, &Cell::new(0)), 2_008);
    assert_eq!(
        sent.len(),
        2,
        "two blocks and their prefixes are 2,008 bytes"
    );
    let sent = cut_to_limit(blocks(5, 1_000, &Cell::new(0)), 2_007);
    assert_eq!(sent.len(), 1);
    assert!(cut_to_limit(Vec::new(), 100).is_empty());
}

#[test]
fn a_reply_that_hits_the_limit_exactly_stops_there() {
    let pulled = Cell::new(0);
    let sent = cut_to_limit(blocks(10, 96, &pulled), 300);
    assert_eq!(sent.len(), 3);
    assert_eq!(pulled.get(), 3);
    let encoded = get_blocks_encode_response(&sent);
    assert_eq!(encoded.len(), 300);
}

#[test]
fn four_hundred_default_full_blocks_are_cut_to_four_by_the_byte_limit() {
    let params = BlockParams::DEFAULT;
    let size = usize::try_from(params.max_block_bytes()).unwrap_or(0);
    let pulled = Cell::new(0);
    let sent = cut_to_limit(blocks(400, size, &pulled), params.block_reply_limit());
    assert_eq!(sent.len(), 4);
    assert_eq!(pulled.get(), 5, "the fifth is read and does not fit");
    let encoded = get_blocks_encode_response(&sent);
    assert_eq!(encoded.len(), 4 * (size + 4));
    assert!(encoded.len() <= block_reply_limit(params.max_block_bytes()));
    // The client reads them back, all four.
    let read = get_blocks_decode_response(&encoded).unwrap();
    assert_eq!(read, sent);
}

#[test]
fn small_blocks_are_cut_by_the_count_at_four_hundred() {
    let pulled = Cell::new(0);
    let sent = cut_to_limit(blocks(1_000, 3_600, &pulled), 20_869_120);
    assert_eq!(sent.len(), MAX_BLOCKS);
    assert_eq!(pulled.get(), MAX_BLOCKS);
}
