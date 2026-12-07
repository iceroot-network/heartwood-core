use heartwood_primitives::Address;
use heartwood_primitives::hex;

use super::*;

fn bytes32(text: &str) -> [u8; 32] {
    hex::decode(text)
        .expect("hex")
        .try_into()
        .expect("32 bytes")
}

/// `assets.md` section 5, the example `native_asset_id`.
#[test]
fn the_native_asset_id_is_the_specifications_example() {
    let genesis = bytes32("bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e");
    let creator = Address::from_bytes(bytes32(
        "766e32256c37aedd391b31eba36b94d29354035f1678123f8664fb013c73b724",
    ));
    let id = native_asset_id(27_668, &genesis, &creator, 1);
    assert_eq!(
        id.to_hex(),
        "a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67"
    );
    assert_eq!(
        native_asset_id(27_668, &genesis, &creator, 2).to_hex(),
        "e5cc54be84928729d521cdb0724cae0c8a6bc82275ae37a44f43c488a1e3ac01"
    );
    assert_ne!(native_asset_id(27_669, &genesis, &creator, 1), id);
    assert!(!id.is_root());
}
