//! Fuzz the milestone file reader (`milestones.json`) for both address prefixes. No input may
//! panic, a file is read the same each time, and the values in force at the heights around each
//! entry can be asked for.

#![no_main]

use heartwood_crypto::managers::{Hrp, Milestones};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    for hrp in [Hrp::Ice, Hrp::Tice] {
        match Milestones::load(&text, hrp) {
            Ok(milestones) => {
                let again = Milestones::load(&text, hrp).expect("a file that loaded loads again");
                assert_eq!(again.entries(), milestones.entries());
                for entry in milestones.entries() {
                    for height in [
                        entry.height.saturating_sub(1),
                        entry.height,
                        entry.height.saturating_add(1),
                    ] {
                        let _ = milestones.at(height).effective_height();
                    }
                }
                let _ = milestones.require_complete();
            }
            Err(error) => {
                assert!(!error.code.as_str().is_empty());
            }
        }
    }
});
