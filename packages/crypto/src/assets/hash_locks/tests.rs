use heartwood_primitives::hex;
use heartwood_primitives::{Address, AssetId};

use super::*;
use crate::assets::hash_lock;
use crate::transactions::codec::TransactionId;

fn bytes32(text: &str) -> [u8; 32] {
    hex::decode_array(text).expect("32 bytes of hex")
}

fn asset() -> AssetId {
    AssetId::from_bytes(bytes32(
        "a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67",
    ))
}

/// `assets.md` sections 4.6 to 4.8, the example `htlc`: the hash lock, the three bodies and the
/// lock's escrow id.
#[test]
fn the_bodies_are_the_specifications_example() {
    let secret = bytes32("12fa25316e945d8bfe6661d6dacea6cb375fc2a1031c6d7ab858dd0ee7ca3f34");
    let lock_hash = hash_lock(&secret);
    assert_eq!(
        hex::encode(&lock_hash),
        "92f4cf2bb1783dfd3119b51e9809260a5e7cc1e902688e692160a104cd4bf44b"
    );
    let recipient = Address::from_bytes(bytes32(
        "c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa6",
    ));
    let lock = HtlcLock::new(asset(), recipient, 700, lock_hash, 5_000).expect("a lock");
    let raw = lock.to_bytes();
    assert_eq!(
        hex::encode(&raw),
        "a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67c7ec9dfb4bcca64aeec58e\
         dc2e78305d8cbc15f2d2f13831f8758455f0b69fa6bc02000000000000000000000000000092f4cf2bb178\
         3dfd3119b51e9809260a5e7cc1e902688e692160a104cd4bf44b88130000"
    );
    assert_eq!(raw.len(), 116);
    assert_eq!(HtlcLock::from_bytes(&raw), Ok(lock));
    let txid = TransactionId(bytes32(
        "c3cc89c68626307905d15006950a16baceb8c09583d4f4b99f2e382ea1b678f0",
    ));
    let escrow = EscrowId::htlc(&txid);
    assert_eq!(escrow.as_bytes(), &txid.0);
    let claim = HtlcClaim {
        asset: asset(),
        escrow,
        secret,
    };
    let raw = claim.to_bytes();
    assert_eq!(
        hex::encode(&raw),
        "a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67c3cc89c68626307905d150\
         06950a16baceb8c09583d4f4b99f2e382ea1b678f012fa25316e945d8bfe6661d6dacea6cb375fc2a1031c\
         6d7ab858dd0ee7ca3f34"
    );
    assert_eq!(raw.len(), 96);
    assert_eq!(HtlcClaim::from_bytes(&raw), Ok(claim));
    let refund = HtlcRefund {
        asset: asset(),
        escrow,
    };
    let raw = refund.to_bytes();
    assert_eq!(
        hex::encode(&raw),
        "a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67c3cc89c68626307905d150\
         06950a16baceb8c09583d4f4b99f2e382ea1b678f0"
    );
    assert_eq!(raw.len(), 64);
    assert_eq!(HtlcRefund::from_bytes(&raw), Ok(refund));
}

/// A lock of 0 base units is refused by the builder as by the reader; the expiry has no maximum.
#[test]
fn a_lock_holds_at_least_one_base_unit() {
    let recipient = Address::from_bytes([3; 32]);
    assert_eq!(
        HtlcLock::new(asset(), recipient, 0, [4; 32], 10),
        Err(AssetBodyError::AmountZero)
    );
    let lock = HtlcLock::new(asset(), recipient, u128::MAX, [4; 32], u32::MAX).expect("a lock");
    assert_eq!(lock.amount(), u128::MAX);
    assert_eq!(HtlcLock::from_bytes(&lock.to_bytes()), Ok(lock));
}
