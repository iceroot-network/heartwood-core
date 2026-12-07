//! The fee floor's surcharge name of the asset group's operations: `addon_key` of each of the
//! thirteen kinds is the `dynamicFees.addonBytes` name of the same operation.

use std::collections::BTreeSet;

use heartwood_crypto::assets::fees::AssetFeeKey;
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::utils::fee_floor::addon_key;

/// `ASSET_METADATA_UPDATE` as `assetMetadataUpdate`: the type name of the registry in the
/// spelling of a milestone key.
fn lower_camel(type_name: &str) -> String {
    let mut out = String::new();
    for (index, word) in type_name.split('_').enumerate() {
        let lower = word.to_ascii_lowercase();
        let mut letters = lower.chars();
        match letters.next() {
            Some(first) if index > 0 => {
                out.push(first.to_ascii_uppercase());
                out.push_str(letters.as_str());
            }
            _ => out.push_str(&lower),
        }
    }
    out
}

#[test]
fn the_surcharge_name_of_every_asset_operation_is_the_fee_key_of_the_same_operation() {
    assert_eq!(OperationKind::ASSETS.len(), AssetFeeKey::ALL.len());
    let mut names = BTreeSet::new();
    // Both lists are in the order of the type numbers 3/0 to 3/12.
    for (kind, key) in OperationKind::ASSETS.into_iter().zip(AssetFeeKey::ALL) {
        let name = addon_key(kind).unwrap_or_else(|| panic!("{} has no name", kind.name()));
        assert_eq!(name, key.name(), "{}", kind.name());
        assert_eq!(name, lower_camel(kind.name()), "{}", kind.name());
        assert_eq!(AssetFeeKey::from_name(name), Some(key), "{}", kind.name());
        assert!(names.insert(name), "{name} is the name of two operations");
    }
    assert_eq!(names.len(), 13);
    // No operation outside the group has one of the thirteen names.
    for kind in OperationKind::ALL {
        if let Some(name) = addon_key(kind) {
            assert_eq!(AssetFeeKey::from_name(name), None, "{}", kind.name());
        }
    }
}
