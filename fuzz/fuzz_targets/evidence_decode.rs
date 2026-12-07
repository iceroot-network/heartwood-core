//! Fuzz the evidence object (`docs/finality.md` section 9.1): bytes read as an object on its own
//! and at the start of a longer input, as a transaction's body is read. No input may panic. An
//! accepted object is canonical: it encodes to exactly the input, its two headers differ and are
//! in the order of section 8, each header's id is the id of its bytes, and its structure can be
//! judged. The two readings agree: the object on its own is accepted exactly when it is read at
//! the start with nothing left, and refused for trailing bytes exactly when the start reads with
//! bytes left; every other refusal is the same in both.
//!
//! The target reads the decoder alone and verifies no signature: the witnesses are opaque to the
//! decoder.
//!
//! This is a decoder target: it is built and compile-checked, and run with the others before the
//! test network (`make id-fuzz TARGETS=evidence_decode`). The seeds in `fuzz/seeds/evidence_decode`
//! are objects of the production encoder over headers signed by the production signer; copy them
//! into the corpus directory before a run.

#![no_main]

use std::cmp::Ordering;

use heartwood_crypto::blocks::{BlockId, encode_header};
use heartwood_finality::evidence::{Evidence, EvidenceError, OBJECT_LEN};
use heartwood_finality::evidence_predicate::evidence_order;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let alone = Evidence::decode(data);
    let start = Evidence::read(data);
    match (&alone, &start) {
        (Ok(e), Ok((again, rest))) => {
            assert!(rest.is_empty());
            assert_eq!(e, again);
            assert_eq!(e.encode(), data, "an accepted object is its input");
            assert_eq!(data.len(), OBJECT_LEN);
            let (a, b) = (e.first(), e.second());
            assert_ne!(a.bytes(), b.bytes());
            assert_eq!(evidence_order(&a.votes(), &b.votes()), Ordering::Less);
            for side in [a, b] {
                assert_eq!(side.id(), BlockId::of_header_bytes(side.bytes()));
                assert_eq!(
                    encode_header(side.header()).expect("a version 1 header"),
                    side.bytes()
                );
            }
            assert_eq!(e.pair(), (a.id(), b.id()));
            let _ = e.check_structure(2);
        }
        (Err(EvidenceError::TrailingBytes), Ok((e, rest))) => {
            assert!(!rest.is_empty());
            let own = e.encode();
            assert_eq!(own.as_slice(), data.get(..own.len()).expect("a prefix"));
        }
        (Err(error), Err(same)) => {
            assert_eq!(error, same);
            assert_ne!(*error, EvidenceError::TrailingBytes);
            assert!(!error.code().is_empty());
        }
        (alone, start) => panic!(
            "the readings disagree: {alone:?} and {:?}",
            start.as_ref().map(|(_, rest)| rest.len())
        ),
    }
});
