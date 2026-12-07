//! Fuzz the field rules of the asset layer (format only): the input is read as a name, a symbol
//! and a metadata URI. No input may panic, and an accepted field holds exactly the bytes read.

#![no_main]

use heartwood_crypto::assets::{AssetName, AssetSymbol, MetadataUri};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(name) = AssetName::parse(data) {
        assert_eq!(name.as_str().as_bytes(), data);
        assert!((1..=32).contains(&data.len()));
    }
    if let Ok(symbol) = AssetSymbol::parse(data) {
        assert_eq!(symbol.as_str().as_bytes(), data);
    }
    if let Ok(uri) = MetadataUri::parse(data) {
        assert_eq!(uri.as_str().as_bytes(), data);
    }
});
