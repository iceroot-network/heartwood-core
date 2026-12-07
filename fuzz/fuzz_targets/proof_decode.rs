//! Fuzz the two readers of `docs/finality.md` section 15: a finality proof and a trusted point. The
//! first byte of the input selects the reader (both formats begin with version 1, so the format's own
//! first byte cannot): an even byte reads the rest as a proof, an odd byte reads the rest as the
//! trusted point of a network of `1 + (selector >> 1) % 53` seats. No input may panic. An accepted
//! proof is canonical: it encodes to exactly the input, and every count is within its limit; an
//! accepted trusted point is canonical in the same way, and its seats and pending keys are in
//! ascending order of account. A refusal has a code.
//!
//! The target reads the decoders alone and verifies no signature: the witnesses, the transactions'
//! witnesses and the keys are opaque to a decoder.
//!
//! This is a decoder target: it is built and compile-checked, and run with the others before the
//! test network (`make id-fuzz TARGETS=proof_decode`). The seeds in `fuzz/seeds/proof_decode` are
//! proofs and trusted points of the production encoder over legal chains signed by the production
//! signer (the first byte is the selector); copy them into the corpus directory before a run. A proof
//! is tens of kilobytes, so the run takes its input length from the seeds, as libFuzzer does when
//! `-max_len` is not given.

#![no_main]

use heartwood_finality::proof::codec::Proof;
use heartwood_finality::proof::{Record, TrustedPoint};
use libfuzzer_sys::fuzz_target;

/// The proof reader.
fn proof(bytes: &[u8]) {
    match Proof::decode(bytes) {
        Ok(read) => {
            let again = read
                .encode()
                .expect("an accepted proof is within its limits");
            assert_eq!(again, bytes, "an accepted proof is its input");
            assert!(!read.segments.is_empty());
            assert!(read.segments.iter().all(|s| !s.is_empty()));
            assert!(
                read.keys
                    .windows(2)
                    .all(|pair| pair[0].key_id() < pair[1].key_id()),
                "the dictionary is ascending by key id"
            );
        }
        Err(refusal) => assert!(!refusal.code.code().is_empty()),
    }
}

/// The trusted point reader, for a network of `seats` seats.
fn point(bytes: &[u8], seats: u8) {
    match TrustedPoint::decode(bytes, seats) {
        Ok(read) => {
            let again = read.encode().expect("an accepted point can be written");
            assert_eq!(again, bytes, "an accepted point is its input");
            assert!(!read.seats.is_empty() && read.seats.len() <= usize::from(seats));
            assert!(
                read.seats
                    .windows(2)
                    .all(|pair| pair[0].account < pair[1].account)
            );
            assert_eq!(read.table_hash(), read.set_hash);
            for seat in &read.seats {
                if let Record::Multisig { threshold, members } = &seat.record {
                    assert!(*threshold >= 1 && usize::from(*threshold) <= members.len());
                }
            }
        }
        Err(refusal) => assert!(!refusal.code.code().is_empty()),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((selector, rest)) = data.split_first() else {
        return;
    };
    if selector & 1 == 0 {
        proof(rest);
    } else {
        point(rest, 1 + (selector >> 1) % 53);
    }
});
