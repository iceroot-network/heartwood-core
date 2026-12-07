use heartwood_primitives::hex;
use heartwood_primitives::{Address, AssetId};

use super::*;

fn bytes32(text: &str) -> [u8; 32] {
    hex::decode_array(text).expect("32 bytes of hex")
}

fn maker() -> Address {
    Address::from_bytes(bytes32(
        "c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa6",
    ))
}

fn gold() -> AssetId {
    AssetId::from_bytes(bytes32(
        "a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67",
    ))
}

fn root() -> AssetId {
    AssetId::from_bytes([0; 32])
}

/// `assets.md` section 6, the example `offer`: the unsigned bytes and the offer id.
#[test]
fn the_offer_is_the_specifications_example() {
    let offer = SwapOffer::new(
        maker(),
        gold(),
        500,
        root(),
        7_000_000_000_000_000_000,
        5_000,
        4,
    )
    .expect("an offer");
    let unsigned = offer.unsigned_bytes();
    assert_eq!(
        hex::encode(&unsigned),
        "01c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa6a96e3b47f08b8c29cc90\
         3fd357701c429b9f009ee7d11621615acd8f5bdc6f67f40100000000000000000000000000000000000000\
         0000000000000000000000000000000000000000000000000000000000bc93e9fe24610000000000000000\
         881300000400000000000000"
    );
    assert_eq!(unsigned.len(), 141);
    assert_eq!(
        offer.id().to_hex(),
        "b4a60b693fff11b2e880957b2043ff03ce65d9e449b19ab2dbaceef187b8f4c4"
    );
    let mut reader = Reader::new(&unsigned);
    assert_eq!(SwapOffer::read(&mut reader), Ok(offer));
    assert!(reader.is_empty());
}

/// The builder checks the fields in byte order, as the reader does (plain values).
#[test]
fn the_offer_builder_checks_in_byte_order() {
    let offer = |give: u128, want_asset: AssetId, want: u128| {
        SwapOffer::new(maker(), gold(), give, want_asset, want, 10, 0).err()
    };
    assert_eq!(offer(0, root(), 1), Some(AssetBodyError::AmountZero));
    // A zero give amount is answered before equal assets, equal assets before a zero want amount.
    assert_eq!(offer(0, gold(), 1), Some(AssetBodyError::AmountZero));
    assert_eq!(offer(1, gold(), 0), Some(AssetBodyError::SwapSameAsset));
    assert_eq!(offer(1, root(), 0), Some(AssetBodyError::AmountZero));
    assert_eq!(offer(1, root(), 1), None);
    assert_eq!(offer(u128::MAX, root(), u128::MAX), None);
}

/// The builder refuses a swap without a witness entry (plain values).
#[test]
fn the_swap_builder_needs_a_witness_entry() {
    let offer = SwapOffer::new(maker(), gold(), 1, root(), 1, 10, 0).expect("an offer");
    assert_eq!(
        Swap::new(offer, Vec::new(), 5),
        Err(AssetBodyError::WitnessCountZero)
    );
}

/// The offer id moves with every field of the terms (plain values).
#[test]
fn the_offer_id_covers_every_field() {
    let base = SwapOffer::new(maker(), gold(), 2, root(), 3, 10, 1).expect("an offer");
    let others = [
        SwapOffer::new(Address::from_bytes([1; 32]), gold(), 2, root(), 3, 10, 1),
        SwapOffer::new(maker(), AssetId::from_bytes([2; 32]), 2, root(), 3, 10, 1),
        SwapOffer::new(maker(), gold(), 4, root(), 3, 10, 1),
        SwapOffer::new(maker(), gold(), 2, AssetId::from_bytes([5; 32]), 3, 10, 1),
        SwapOffer::new(maker(), gold(), 2, root(), 6, 10, 1),
        SwapOffer::new(maker(), gold(), 2, root(), 3, 11, 1),
        SwapOffer::new(maker(), gold(), 2, root(), 3, 10, 2),
    ];
    for other in others {
        assert_ne!(other.expect("an offer").id(), base.id());
    }
}
