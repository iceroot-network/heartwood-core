//! Fuzz the reader of a recovery record (`docs/finality.md` section 14.2; the key
//! `finality.recovery` of `milestones.json`): the first byte chooses the seats `N` of the chain (1
//! to 53), the rest is read as the record's JSON text for `N` seats. No input may panic. A record
//! that reads is canonical in what it holds: its canonical text reads back to the same record, as
//! does its JSON value, and the canonical text of that record is the same text. The same value, as
//! the only key of a later entry of a milestone file whose first entry enforces finality with `N`
//! seats, loads as that entry's record, and the loader's fingerprint of that entry, taken over its
//! own canonical form of the parsed value, is the fingerprint of the entry written with the
//! encoder's text: so the encoder's text is the canonical text, and a canonical input is written
//! back byte for byte. A value the reader refuses is refused there with the same code and detail.
//!
//! The target reads the record's reader and the milestone loader alone: no network, no state, no
//! file, no signature.
//!
//! This is a decoder target: it is built and compile-checked, and run with the others before the
//! test network (`make id-fuzz TARGETS=recovery_entry_decode`). The seeds in
//! `fuzz/seeds/recovery_entry_decode` are records of the production encoder after their selector
//! byte (`packages/crypto/tests/recovery_seeds.rs`); copy them into the corpus directory before a
//! run.

#![no_main]

use heartwood_crypto::managers::{Hrp, Milestones, Recovery};
use heartwood_primitives::domain::{DomainTag, tagged_hash};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

/// A milestone file whose first entry enforces finality with `seats` seats and whose second entry
/// carries `record` alone.
fn file(seats: u32, record: Value) -> String {
    json!({"milestones": [
        {"height": 1, "activeValidators": seats, "finality.roundsBySlot": true,
         "finality.fieldsFrom": true, "finality.rulesFrom": true},
        {"height": 2, "finality.recovery": record},
    ]})
    .to_string()
}

fuzz_target!(|data: &[u8]| {
    let Some((selector, text)) = data.split_first() else {
        return;
    };
    let seats = u32::from(selector % 53) + 1;
    let read = Recovery::decode(text, seats);
    let value = serde_json::from_slice::<Value>(text).ok();
    match (&read, value) {
        (Ok(record), Some(value)) => {
            let canonical = record.encode();
            let again =
                Recovery::decode(canonical.as_bytes(), seats).expect("the canonical text reads");
            assert_eq!(&again, record);
            assert_eq!(again.encode(), canonical);
            assert_eq!(
                Recovery::from_value(&record.to_value(), seats).as_ref(),
                Ok(record)
            );
            assert_eq!(record.hash(1, &[0; 32]), again.hash(1, &[0; 32]));
            let chain =
                Milestones::load(&file(seats, value), Hrp::Tice).expect("a lone record loads");
            assert_eq!(chain.recoveries().collect::<Vec<_>>(), vec![record]);
            // The loader fingerprints the entry over its own canonical form of the parsed value;
            // the entry of the encoder's text must have that fingerprint, so the encoder writes
            // the canonical text whatever the spacing and member order of the input.
            let entry = format!("{{\"finality.recovery\":{canonical},\"height\":2}}");
            assert_eq!(
                chain.entries().get(1).map(|entry| entry.fingerprint),
                Some(tagged_hash(DomainTag::MilestoneEntry, &[entry.as_bytes()]))
            );
        }
        (Ok(_), None) => panic!("a record was read from text that is not JSON"),
        (Err(error), Some(value)) => {
            let refused = Milestones::load(&file(seats, value), Hrp::Tice)
                .expect_err("the loader refuses what the reader refuses");
            assert_eq!(&refused, error);
        }
        (Err(error), None) => {
            assert_eq!(error.code.as_str(), "bad_json");
        }
    }
});
