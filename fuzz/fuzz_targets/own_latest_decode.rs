//! Fuzz the two bodies of the forger route `getOwnLatest` (`docs/spec/wire.md`, the internal
//! routes): bytes read as the request (one validator account) and as the answer (the account and
//! the height of its latest block), as a relay and a forger read them. No input may panic. A body
//! that reads is written again by the production encoder, and those bytes read back to the same
//! body and are written the same way again: the encoder's form is a fixed point. A refusal is
//! named: text that is not JSON, or the field the body needs.
//!
//! The target reads the two decoders alone: no network, no state, no relay.
//!
//! This is a decoder target: it is built and compile-checked, and run with the others before the
//! test network (`make id-fuzz TARGETS=own_latest_decode`). The seeds in
//! `fuzz/seeds/own_latest_decode` are the production encoder's bytes of a request and of two
//! answers, as the crate's own test of the bodies pins them; copy them into the corpus directory
//! before a run.

#![no_main]

use heartwood_p2p_wire::errors::InternalBodyError;
use heartwood_p2p_wire::internal::{InternalBody, OwnLatest, OwnLatestRequest, decode, encode};
use libfuzzer_sys::fuzz_target;

/// The body in `data`, if it reads, checked against the encoder; a refusal is checked to be named.
fn judged<T: InternalBody + PartialEq + std::fmt::Debug>(data: &[u8]) -> Option<T> {
    match decode::<T>(data) {
        Ok(body) => {
            let written = encode(&body);
            let again = decode::<T>(&written).expect("the encoder's bytes read back");
            assert_eq!(again, body, "a body reads back as it was written");
            assert_eq!(
                encode(&again),
                written,
                "the encoder's form is a fixed point"
            );
            Some(body)
        }
        Err(error) => {
            match &error {
                InternalBodyError::NotJson(_) => {}
                InternalBodyError::Field { field } => assert!(!field.is_empty()),
            }
            assert!(!error.js_class().is_empty());
            None
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let request = judged::<OwnLatestRequest>(data);
    let answer = judged::<OwnLatest>(data);
    // Both bodies name the account in the same member: an answer that reads names the account a
    // request of the same bytes reads.
    if let (Some(request), Some(answer)) = (request, answer) {
        assert_eq!(request.validator, answer.validator);
    }
});
