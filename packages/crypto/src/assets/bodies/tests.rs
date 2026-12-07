use heartwood_primitives::hex;
use heartwood_primitives::{Address, AssetId};

use super::*;

fn bytes32(text: &str) -> [u8; 32] {
    hex::decode_array(text).expect("32 bytes of hex")
}

fn gold(metadata: Option<MetadataRef>, list: Vec<DistributionEntry>) -> AssetCreate {
    AssetCreate::new(
        AssetName::parse(b"Gold").expect("a name"),
        AssetSymbol::parse(b"GLD").expect("a symbol"),
        Decimals::new(2).expect("decimals"),
        1_000_000_000,
        metadata,
        list,
    )
    .expect("a creation")
}

fn gold_metadata() -> MetadataRef {
    MetadataRef {
        uri: MetadataUri::parse(b"https://example.org/gold.json").expect("a URI"),
        content_hash: bytes32("6446da798ba28a459152342feb2acdf0e7b5730edeef93ca897034e78e858094"),
    }
}

/// `assets.md` section 4.1, the example `asset_create_body`.
#[test]
fn creation_bodies_are_the_specifications_examples() {
    let bare = gold(None, Vec::new());
    assert_eq!(
        hex::encode(&bare.to_bytes()),
        "04476f6c6403474c440200ca9a3b000000000000000000000000000000"
    );
    let with_metadata = gold(Some(gold_metadata()), Vec::new());
    assert_eq!(with_metadata.to_bytes().len(), 92);
    let list = vec![
        DistributionEntry {
            recipient: Address::from_bytes(bytes32(
                "2de5fb0fee725d66cb5a5c29882da7de07e749655fdf93923bd3fee543572d32",
            )),
            amount: 100_000_000,
        },
        DistributionEntry {
            recipient: Address::from_bytes(bytes32(
                "c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa6",
            )),
            amount: 250_000_000,
        },
    ];
    let with_list = gold(Some(gold_metadata()), list);
    assert_eq!(with_list.remainder(), 650_000_000);
    let encoded = with_list.to_bytes();
    assert_eq!(encoded.len(), 188);
    assert_eq!(
        hex::encode(&encoded),
        "04476f6c6403474c440200ca9a3b000000000000000000000000011d0068747470733a2f2f6578616d706c652e6f72672f676f6c642e6a736f6e6446da798ba28a459152342feb2acdf0e7b5730edeef93ca897034e78e85809402002de5fb0fee725d66cb5a5c29882da7de07e749655fdf93923bd3fee543572d3200e1f505000000000000000000000000c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa680b2e60e000000000000000000000000"
    );
    for body in [bare, with_metadata, with_list] {
        assert_eq!(AssetCreate::from_bytes(&body.to_bytes()), Ok(body));
    }
}

/// `assets.md` section 4.10, the example `asset_exit`.
#[test]
fn the_exit_body_is_the_specifications_example() {
    let asset = AssetId::from_bytes(bytes32(
        "a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67",
    ));
    let exit = AssetExit::new(asset, 5).expect("an exit");
    assert_eq!(
        hex::encode(&exit.to_bytes()),
        "a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f6705000000000000000000000000000000"
    );
    assert_eq!(AssetExit::from_bytes(&exit.to_bytes()), Ok(exit));
    assert_eq!(exit.amount(), 5);
    assert_eq!(
        AssetExit::new(asset, 0),
        Err(AssetBodyError::InvalidExitAmount)
    );
}

#[test]
fn the_list_rules_hold_for_a_creation_built_from_values() {
    let entry = |last: u8, amount: u128| {
        let mut bytes = [0u8; 32];
        bytes[31] = last;
        DistributionEntry {
            recipient: Address::from_bytes(bytes),
            amount,
        }
    };
    let build = |supply: u128, list: Vec<DistributionEntry>| {
        AssetCreate::new(
            AssetName::parse(b"A").expect("a name"),
            AssetSymbol::parse(b"A").expect("a symbol"),
            Decimals::new(0).expect("decimals"),
            supply,
            None,
            list,
        )
    };
    let whole = build(10, vec![entry(1, 4), entry(2, 6)]).expect("the whole supply listed");
    assert_eq!(whole.remainder(), 0);
    assert_eq!(whole.supply(), 10);
    assert_eq!(whole.distribution().len(), 2);
    assert_eq!(build(0, Vec::new()), Err(AssetBodyError::InvalidSupply));
    assert_eq!(
        build(10, vec![entry(2, 1), entry(1, 1)]),
        Err(AssetBodyError::InvalidDistribution)
    );
    assert_eq!(
        build(10, vec![entry(1, 1), entry(1, 1)]),
        Err(AssetBodyError::InvalidDistribution)
    );
    assert_eq!(
        build(10, vec![entry(1, 0)]),
        Err(AssetBodyError::InvalidDistribution)
    );
    assert_eq!(
        build(10, vec![entry(1, 6), entry(2, 5)]),
        Err(AssetBodyError::DistributionExceedsSupply)
    );
    let full: Vec<DistributionEntry> = (0..=255).map(|i| entry(i, 1)).collect();
    let largest = build(256, full).expect("256 entries");
    assert_eq!(AssetCreate::from_bytes(&largest.to_bytes()), Ok(largest));
    let over: Vec<DistributionEntry> = (0..257_u16)
        .map(|i| {
            let mut bytes = [0u8; 32];
            bytes[30..].copy_from_slice(&i.to_be_bytes());
            DistributionEntry {
                recipient: Address::from_bytes(bytes),
                amount: 1,
            }
        })
        .collect();
    assert_eq!(build(1_000, over), Err(AssetBodyError::CountOutOfRange));
}

#[test]
fn the_authority_and_update_bodies_read_back() {
    let asset = AssetId::from_bytes([7; 32]);
    let holder = Address::from_bytes([9; 32]);
    let propose = AuthorityPropose {
        asset,
        role: AuthorityRole::Asset,
        holder,
    };
    assert_eq!(propose.to_bytes().len(), 65);
    assert_eq!(
        AuthorityPropose::from_bytes(&propose.to_bytes()),
        Ok(propose)
    );
    let target = AuthorityTarget {
        asset,
        role: AuthorityRole::Asset,
    };
    assert_eq!(target.to_bytes().len(), 33);
    assert_eq!(AuthorityTarget::from_bytes(&target.to_bytes()), Ok(target));
    for metadata in [None, Some(gold_metadata())] {
        let update = AssetMetadataUpdate { asset, metadata };
        let encoded = update.to_bytes();
        assert_eq!(
            encoded.len(),
            if update.metadata.is_some() { 96 } else { 33 }
        );
        assert_eq!(AssetMetadataUpdate::from_bytes(&encoded), Ok(update));
    }
}
