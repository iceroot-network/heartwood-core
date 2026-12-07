//! Fuzz the reader of a validator's signing record file (`heartwood-signing-record-by-validator/1`,
//! `docs/finality.md` section 12, the record check): bytes read as the text of a record file, as
//! the forger reads its file at start. No input may panic. A record that reads passes the writer's
//! check, and its file text (the members sorted, no spaces, one newline) reads back to the same
//! record and is written the same way again: the text the writer writes is a fixed point, and an
//! input that is that text is its own record's text. A refusal carries the reason the reference
//! gives.
//!
//! The target reads the reader alone: no file, no directory, no clock, no signing.
//!
//! This is a reader target: it is built and compile-checked, and run with the others before the
//! test network (`make id-fuzz TARGETS=signing_record_by_validator_read`). The seeds in
//! `fuzz/seeds/signing_record_by_validator_read` are the record texts of the stored vectors that
//! the record check accepts (`tools/finality-ref/vectors/vf7.jsonl`, the `record_check` rows whose
//! answer is a text); copy them into the corpus directory before a run.

#![no_main]

use heartwood_forger::signing_record_by_validator::SigningRecordByValidator;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    match SigningRecordByValidator::from_text(data) {
        Ok(record) => {
            assert_eq!(
                record.check(),
                Ok(()),
                "the writer takes what the reader takes"
            );
            assert!(record.slot_u32().is_some(), "a slot read is a 32-bit value");
            assert!(record.height_bound() >= record.last.height);
            let text = record.to_text();
            let again =
                SigningRecordByValidator::from_text(text.as_bytes()).expect("the text reads back");
            assert_eq!(again, record, "a record reads back as it was written");
            assert_eq!(again.to_text(), text, "the written text is a fixed point");
            assert!(text.ends_with('\n') && !text.contains(' '));
        }
        Err(refusal) => assert!(!refusal.reason().is_empty()),
    }
});
