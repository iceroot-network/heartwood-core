//! Fuzz the block header decoder: bytes read as an unsigned header. No input may panic, and an
//! accepted header is canonical: it encodes to exactly the input. The checks of the reserved fields
//! and of the genesis header run on it too.

#![no_main]

use heartwood_crypto::blocks::decode_header;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for finality_on in [false, true] {
        match decode_header(data, |version, _| version == 1, finality_on) {
            Ok(header) => {
                let again = heartwood_crypto::blocks::encode_header(&header)
                    .expect("a decoded header encodes again");
                assert_eq!(again, data, "an accepted header is its input");
                let _ = header.check_reserved(finality_on);
                let _ = header.check_genesis(&[0; 32]);
                let _ = header.finality_fields_are_zero();
            }
            Err(error) => {
                assert!(!error.code().is_empty());
            }
        }
    }
    let _ = decode_header(data, |_, _| false, true);
});
