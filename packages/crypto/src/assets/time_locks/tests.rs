use heartwood_primitives::hex;
use heartwood_primitives::{Address, AssetId};

use super::*;
use crate::transactions::codec::TransactionId;

fn bytes32(text: &str) -> [u8; 32] {
    hex::decode_array(text).expect("32 bytes of hex")
}

/// The bounds of every network of this release: 256 entries, a block time of 8 seconds.
fn release_bounds() -> TimeLockBounds {
    TimeLockBounds {
        max_entries: 256,
        last_slot: last_slot(8),
    }
}

fn asset() -> AssetId {
    AssetId::from_bytes(bytes32(
        "a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67",
    ))
}

fn recipient(text: &str) -> Address {
    Address::from_bytes(bytes32(text))
}

fn entry(amount: u128, to: Address, slot: u32) -> TimeLockEntry {
    TimeLockEntry::new(amount, to, slot, release_bounds()).expect("an entry")
}

/// `assets.md` section 4.4, the example `time_lock`: the body and the ids of its two entries.
#[test]
fn the_transfer_is_the_specifications_example() {
    let first = recipient("c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa6");
    let second = recipient("2de5fb0fee725d66cb5a5c29882da7de07e749655fdf93923bd3fee543572d32");
    let entries = vec![
        entry(1_000_000_000_000_000_000_000, first, 1_000_000),
        entry(2_000_000_000_000_000_000_000, second, 1_500_000),
    ];
    let transfer = TimeLockTransfer::new(asset(), entries, release_bounds()).expect("a transfer");
    let raw = transfer.to_bytes();
    assert_eq!(
        hex::encode(&raw),
        "a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f6702000000a0dec5adc93536\
         00000000000000c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa640420f00\
         000040bd8b5b936b6c000000000000002de5fb0fee725d66cb5a5c29882da7de07e749655fdf93923bd3fe\
         e543572d3260e31600"
    );
    assert_eq!(raw.len(), 138);
    assert_eq!(transfer.units(), 2);
    assert_eq!(
        TimeLockTransfer::from_bytes(&raw, release_bounds()),
        Ok(transfer)
    );
    let txid = TransactionId(bytes32(
        "a0e9c58610fe37747ca65f03a0c72601f76519101af56b7f58940b77bf5089d1",
    ));
    assert_eq!(
        EscrowId::time_lock(&txid, 0).to_hex(),
        "76a6fc27626f7ea2f37f4498d986a9377bac476af904cb0cc09288b6dfb018eb"
    );
    assert_eq!(
        EscrowId::time_lock(&txid, 1).to_hex(),
        "550be4213b4804576b7fe6c5c61179254699695d3d6cf6cbf5f91e1d5b63b43c"
    );
}

/// `assets.md` section 4.5, the example `time_lock_claim`.
#[test]
fn the_claim_is_the_specifications_example() {
    let ids = vec![
        EscrowId::from_bytes(bytes32(
            "7fc343636e6269bf172af00c70b83e4de348d4292d04ddc6fea6635a0a356b8a",
        )),
        EscrowId::from_bytes(bytes32(
            "b99b2550aa549fc2edbca65bc8e65348ca5122642f53c19e92405e75f62a3374",
        )),
    ];
    let claim = TimeLockClaim::new(asset(), ids).expect("a claim");
    let raw = claim.to_bytes();
    assert_eq!(
        hex::encode(&raw),
        "a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f6702007fc343636e6269bf17\
         2af00c70b83e4de348d4292d04ddc6fea6635a0a356b8ab99b2550aa549fc2edbca65bc8e65348ca512264\
         2f53c19e92405e75f62a3374"
    );
    assert_eq!(raw.len(), 98);
    assert_eq!(TimeLockClaim::from_bytes(&raw), Ok(claim));
}

/// `assets.md` section 4, the example `body_bounds`: the smallest and largest bodies.
#[test]
fn the_body_sizes_are_the_specifications() {
    let to = recipient("2de5fb0fee725d66cb5a5c29882da7de07e749655fdf93923bd3fee543572d32");
    let one = vec![entry(1, to, 0)];
    let one = TimeLockTransfer::new(asset(), one, release_bounds()).expect("a transfer");
    assert_eq!(one.to_bytes().len(), 86);
    let full = vec![entry(1, to, last_slot(8)); 256];
    let full = TimeLockTransfer::new(asset(), full, release_bounds()).expect("a transfer");
    assert_eq!(full.to_bytes().len(), 13_346);
    assert_eq!(full.units(), 256);
    let id = |n: u16| EscrowId::time_lock(&TransactionId([7; 32]), n);
    let claim = TimeLockClaim::new(asset(), vec![id(0)]).expect("a claim");
    assert_eq!(claim.to_bytes().len(), 66);
    let claim = TimeLockClaim::new(asset(), (0..256).map(id).collect()).expect("a claim");
    assert_eq!(claim.to_bytes().len(), 8_226);
    assert_eq!(TimeLockClaim::from_bytes(&claim.to_bytes()), Ok(claim));
}

/// The last slot is `floor((2^32 - 1) / blockTime)` (the example `last_slot` at 8 seconds).
#[test]
fn the_last_slot_follows_the_block_time() {
    assert_eq!(last_slot(8), 536_870_911);
    assert_eq!(last_slot(1), u32::MAX);
    assert_eq!(last_slot(10), 429_496_729);
    assert_eq!(last_slot(0), 0);
    assert_eq!(
        check_unlock_slot(536_870_911, last_slot(8)),
        Ok(536_870_911)
    );
    assert_eq!(
        check_unlock_slot(536_870_912, last_slot(8)),
        Err(AssetBodyError::InvalidUnlockSlot)
    );
}

/// The builders refuse what the reader refuses, with the same codes (plain values).
#[test]
fn the_builders_hold_the_body_rules() {
    let to = recipient("2de5fb0fee725d66cb5a5c29882da7de07e749655fdf93923bd3fee543572d32");
    let bounds = release_bounds();
    let refused = |result: Result<TimeLockEntry, AssetBodyError>| result.err();
    assert_eq!(
        refused(TimeLockEntry::new(0, to, 1, bounds)),
        Some(AssetBodyError::AmountZero)
    );
    // An amount of 0 is answered before a slot that is also out of range.
    assert_eq!(
        refused(TimeLockEntry::new(0, to, u32::MAX, bounds)),
        Some(AssetBodyError::AmountZero)
    );
    assert_eq!(
        refused(TimeLockEntry::new(1, to, u32::MAX, bounds)),
        Some(AssetBodyError::InvalidUnlockSlot)
    );
    assert_eq!(
        TimeLockTransfer::new(asset(), Vec::new(), bounds),
        Err(AssetBodyError::CountOutOfRange)
    );
    let four = TimeLockBounds {
        max_entries: 4,
        last_slot: last_slot(8),
    };
    assert!(TimeLockTransfer::new(asset(), vec![entry(1, to, 5); 4], four).is_ok());
    assert_eq!(
        TimeLockTransfer::new(asset(), vec![entry(1, to, 5); 5], four),
        Err(AssetBodyError::CountOutOfRange)
    );
    // An entry made under a later last slot is refused under an earlier one.
    let wide = TimeLockBounds {
        max_entries: 256,
        last_slot: last_slot(1),
    };
    let late = TimeLockEntry::new(1, to, u32::MAX, wide).expect("an entry");
    assert_eq!(
        TimeLockTransfer::new(asset(), vec![late], bounds),
        Err(AssetBodyError::InvalidUnlockSlot)
    );
    let id = |n: u16| EscrowId::time_lock(&TransactionId([9; 32]), n);
    assert_eq!(
        TimeLockClaim::new(asset(), Vec::new()),
        Err(AssetBodyError::CountOutOfRange)
    );
    assert_eq!(
        TimeLockClaim::new(asset(), (0..257).map(id).collect()),
        Err(AssetBodyError::CountOutOfRange)
    );
    assert_eq!(
        TimeLockClaim::new(asset(), vec![id(0), id(1), id(0)]),
        Err(AssetBodyError::DuplicateEntry)
    );
}

/// The entry limit is the milestone's: the same bytes read under a larger limit and are refused
/// under a smaller one, and a claim's limit stays 256 whatever it is.
#[test]
fn the_entry_limit_is_the_callers() {
    let to = recipient("c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa6");
    let transfer =
        TimeLockTransfer::new(asset(), vec![entry(3, to, 9); 16], release_bounds()).expect("16");
    let raw = transfer.to_bytes();
    let limit = |max_entries| TimeLockBounds {
        max_entries,
        last_slot: last_slot(8),
    };
    assert_eq!(TimeLockTransfer::from_bytes(&raw, limit(16)), Ok(transfer));
    assert_eq!(
        TimeLockTransfer::from_bytes(&raw, limit(15)),
        Err(AssetBodyError::CountOutOfRange)
    );
}
