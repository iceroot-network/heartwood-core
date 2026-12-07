//! Fuzz the reader of the file that pins the genesis block (`network.json`: the name, the chain
//! id, the address prefix, the genesis hash, the epoch and the ports). No input may panic, and an
//! accepted file is stable: its normalised form reads again to the same network.

#![no_main]

use heartwood_crypto::managers::Network;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    match Network::load(&text) {
        Ok(network) => {
            let normal = network.to_json().to_string();
            assert_eq!(Network::load(&normal), Ok(network));
        }
        Err(error) => {
            assert!(!error.code.as_str().is_empty());
        }
    }
});
