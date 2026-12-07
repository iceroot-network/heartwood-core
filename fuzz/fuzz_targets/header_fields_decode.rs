//! Fuzz the block header with its finality fields and set hash: bytes read as an unsigned header
//! on a chain whose fields are lifted, as the same bytes are read before the lift, and as the head
//! of a block. No input may panic. An accepted header is canonical: it encodes to exactly the input
//! and its id is the id of the input's bytes. The lifted reading accepts every header the
//! unlifted one accepts; the two differ only on a header with a finality field or a set hash that is
//! not zero, which the unlifted reading refuses as `reserved_field_nonzero`. A head that reads has
//! a header that reads again from its own prefix to the same value and id.
//!
//! The target reads the decoder alone. The rule that a previous forged height is below the block's
//! height, and the set hash rule, belong to the block processor and are not read here: the decoder
//! takes any value of the three fields once they are lifted.
//!
//! This is a decoder target: it is built and compile-checked, and run only after the finality stage's gate
//! (`make id-fuzz TARGETS=header_fields_decode`). The seeds in `fuzz/seeds/header_fields_decode` are
//! headers and blocks made by the production builders; copy them into the corpus directory before
//! a run.

#![no_main]

use heartwood_crypto::blocks::{
    BlockError, BlockId, decode_block_head, decode_header, encode_header, header_id,
};
use libfuzzer_sys::fuzz_target;

fn listed(version: u8, _: u32) -> bool {
    version == 1
}

fuzz_target!(|data: &[u8]| {
    let lifted = decode_header(data, listed, true);
    let before = decode_header(data, listed, false);
    match &lifted {
        Ok(header) => {
            let again = encode_header(header).expect("a decoded header encodes again");
            assert_eq!(again, data, "an accepted header is its input");
            assert_eq!(
                header_id(header).expect("an id"),
                BlockId::of_header_bytes(data),
                "the id is of the input's bytes"
            );
            assert_eq!(header.check_reserved(true), Ok(()));
            assert_eq!(
                header.check_reserved(false).is_ok(),
                header.finality_fields_are_zero()
            );
            match &before {
                Ok(same) => {
                    assert!(header.finality_fields_are_zero());
                    assert_eq!(same, header);
                }
                Err(error) => {
                    assert!(!header.finality_fields_are_zero());
                    assert_eq!(*error, BlockError::ReservedFieldNonzero);
                }
            }
        }
        Err(error) => {
            assert!(!error.code().is_empty());
            assert!(before.is_err(), "the unlifted reading takes no more");
        }
    }
    match decode_block_head(data, listed, true) {
        Ok(head) => {
            let own = encode_header(&head.header).expect("a decoded header encodes again");
            let prefix = data
                .get(..own.len())
                .expect("the header is a prefix of the head");
            assert_eq!(prefix, own.as_slice());
            assert_eq!(
                decode_header(prefix, listed, true).as_ref(),
                Ok(&head.header)
            );
            assert_eq!(head.id, BlockId::of_header_bytes(prefix));
        }
        Err(error) => assert!(!error.code().is_empty()),
    }
});
