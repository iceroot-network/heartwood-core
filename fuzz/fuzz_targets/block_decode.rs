//! Fuzz the block decoder: bytes read as a block, as a candidate genesis block, with the finality
//! fields allowed and not, and with a header version listed and not. No input may panic, and an
//! accepted block is canonical: its header, witness and body encode to exactly the input, and
//! its id is the header id.

#![no_main]

use heartwood_crypto::blocks::{
    BlockError, decode_block, decode_genesis_block, encode_block, header_id,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for finality_on in [false, true] {
        for listed in [true, false] {
            let read = decode_block(data, |version, _| listed && version == 1, finality_on);
            check(data, read);
        }
    }
    check(data, decode_genesis_block(data, |version, _| version == 1));
    check(data, decode_genesis_block(data, |_, _| false));
});

fn check(data: &[u8], read: Result<heartwood_crypto::blocks::Block<'_>, BlockError>) {
    match read {
        Ok(block) => {
            let again = encode_block(&block.header, &block.witness, &block.transactions)
                .expect("a decoded block encodes again");
            assert_eq!(again, data, "an accepted block is its input");
            assert_eq!(header_id(&block.header), Ok(block.id));
        }
        Err(error) => {
            assert!(!error.code().is_empty());
        }
    }
}
