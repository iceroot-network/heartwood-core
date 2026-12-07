//! Fuzz the strict reader of the swap body (format only): every input is read as a swap body (the
//! offer's 141 unsigned bytes and its witness) under the witness limit of the networks of this
//! release, and its first 141 bytes as an offer's terms. No input may panic, and an accepted body
//! writes back to exactly the bytes read and reads again to the same value; an accepted offer
//! writes back to exactly the bytes it was read from. No signature is made or checked.

#![no_main]

use heartwood_crypto::assets::{Swap, SwapOffer};
use heartwood_crypto::utils::bytes::Reader;
use libfuzzer_sys::fuzz_target;

/// `multisig.maxKeys` of the networks of this release.
const MAX_WITNESS_ENTRIES: u8 = 5;

/// The longest input read: a transaction's size limit, which no body of the network exceeds.
const MAX_INPUT: usize = 32_768;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    match Swap::from_bytes(data, MAX_WITNESS_ENTRIES) {
        Ok(swap) => {
            let written = swap.to_bytes();
            assert_eq!(written.as_slice(), data);
            assert_eq!(Swap::from_bytes(&written, MAX_WITNESS_ENTRIES), Ok(swap));
        }
        Err(error) => assert!(!error.code().is_empty()),
    }
    let mut reader = Reader::new(data);
    if let Ok(offer) = SwapOffer::read(&mut reader) {
        let unsigned = offer.unsigned_bytes();
        assert_eq!(unsigned.as_slice(), &data[..unsigned.len()]);
        let mut again = Reader::new(&unsigned);
        assert_eq!(SwapOffer::read(&mut again), Ok(offer));
    }
});
