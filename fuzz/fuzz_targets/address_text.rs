//! Fuzz the address text reader: text read as the Bech32m form of an address of the main network
//! and of the test networks. No input may panic, and an accepted address is the one its canonical
//! text names: the text written back equals the input read in lower case (all-uppercase text is
//! accepted), and reads to the same address.

#![no_main]

use heartwood_primitives::{Address, Hrp};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let text = text.as_ref();
    let mut accepted = 0;
    for hrp in [Hrp::Ice, Hrp::Tice] {
        match Address::parse(text, hrp) {
            Ok(address) => {
                accepted += 1;
                let written = address.to_text(hrp);
                assert_eq!(written, text.to_ascii_lowercase());
                assert_eq!(Address::parse(&written, hrp), Ok(address));
                // a text names one network
                let other = if hrp == Hrp::Ice { Hrp::Tice } else { Hrp::Ice };
                assert!(Address::parse(text, other).is_err());
            }
            Err(error) => {
                assert!(!error.code().is_empty());
            }
        }
    }
    assert!(accepted <= 1);
});
