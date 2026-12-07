//! The seeds of the fuzz target `ac_body_decode`, stored in `fuzz/seeds/ac_body_decode`: the
//! accepted bodies of the stored vectors (`vectors/ac` `ac-bodies` `body.decode`), one file each,
//! named after the operation. A test here reads every seed back with the production reader of its
//! operation and writes it again to the same bytes, and requires a seed for each of the thirteen
//! operations.

use std::collections::BTreeSet;
use std::path::PathBuf;

use heartwood_crypto::assets::fields::last_slot;
use heartwood_crypto::assets::{
    AssetCreate, AssetExit, AssetMetadataUpdate, AuthorityPropose, AuthorityTarget, HtlcClaim,
    HtlcLock, HtlcRefund, Swap, TimeLockBounds, TimeLockClaim, TimeLockTransfer,
};

const BOUNDS: TimeLockBounds = TimeLockBounds {
    max_entries: 256,
    last_slot: last_slot(1),
};

fn seed_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/ac_body_decode")
}

/// The bytes the production reader of `kind` writes again from `bytes`, or its refusal code.
fn written_again(kind: &str, bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
    macro_rules! again {
        ($ty:ty $(, $extra:expr)*) => {
            <$ty>::from_bytes(bytes $(, $extra)*)
                .map(|body| body.to_bytes())
                .map_err(|error| error.code())
        };
    }
    match kind {
        "asset_create" => again!(AssetCreate),
        "asset_metadata_update" => again!(AssetMetadataUpdate),
        "authority_propose" => again!(AuthorityPropose),
        "authority_accept" | "authority_cancel" | "authority_renounce" => again!(AuthorityTarget),
        "asset_exit" => again!(AssetExit),
        "time_lock_transfer" => again!(TimeLockTransfer, BOUNDS),
        "time_lock_claim" => again!(TimeLockClaim),
        "htlc_lock" => again!(HtlcLock),
        "htlc_claim" => again!(HtlcClaim),
        "htlc_refund" => again!(HtlcRefund),
        "swap" => again!(Swap, 5),
        other => panic!("a seed of an unknown operation: {other}"),
    }
}

#[test]
fn every_seed_is_a_body_the_production_reader_accepts_and_writes_again_to_the_same_bytes() {
    let mut kinds = BTreeSet::new();
    let mut count = 0;
    for entry in std::fs::read_dir(seed_dir()).expect("the seed directory") {
        let path = entry.expect("an entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).expect("a name");
        let kind = name.split('-').next().expect("a kind");
        let bytes = std::fs::read(&path).expect("a seed");
        assert_eq!(written_again(kind, &bytes), Ok(bytes.clone()), "{name}");
        kinds.insert(kind.to_owned());
        count += 1;
    }
    println!("fuzz seeds read {count}");
    // Three authority operations, ten others.
    assert_eq!(kinds.len(), 13);
}
