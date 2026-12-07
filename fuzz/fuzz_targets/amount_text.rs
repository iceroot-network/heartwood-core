//! Fuzz the amount text reader: text read as a decimal amount of base units. No input may panic,
//! and an accepted amount is written back as exactly the text read (the form is canonical: digits
//! only, no leading zero).

#![no_main]

use heartwood_primitives::Amount;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let text = text.as_ref();
    match Amount::parse(text) {
        Ok(amount) => {
            assert_eq!(amount.to_string(), text, "an accepted amount is its text");
            assert_eq!(Amount::parse(&amount.to_string()), Ok(amount));
        }
        Err(error) => {
            assert!(!error.code().is_empty());
        }
    }
});
