//! Fuzz the strict readers of the asset bodies (format only): every input is read as each of the
//! thirteen operations' bodies (the three authority operations that share a body once, the swap
//! body under the witness limit of the networks of this release, the time-locked transfer under
//! the largest bounds a milestone allows). No input may panic, and an accepted body writes back to
//! exactly the bytes read and reads again to the same value.

#![no_main]

use heartwood_crypto::assets::fields::last_slot;
use heartwood_crypto::assets::{
    AssetCreate, AssetExit, AssetMetadataUpdate, AuthorityPropose, AuthorityTarget, HtlcClaim,
    HtlcLock, HtlcRefund, Swap, TimeLockBounds, TimeLockClaim, TimeLockTransfer,
};
use libfuzzer_sys::fuzz_target;

/// `multisig.maxKeys` of the networks of this release.
const MAX_WITNESS_ENTRIES: u8 = 5;

/// The most entries a milestone allows and the last slot of the shortest block time.
const BOUNDS: TimeLockBounds = TimeLockBounds {
    max_entries: 256,
    last_slot: last_slot(1),
};

macro_rules! round_trip {
    ($ty:ty, $data:expr $(, $extra:expr)*) => {
        match <$ty>::from_bytes($data $(, $extra)*) {
            Ok(body) => {
                let written = body.to_bytes();
                assert_eq!(written.as_slice(), $data);
                assert_eq!(<$ty>::from_bytes(&written $(, $extra)*), Ok(body));
            }
            Err(error) => assert!(!error.code().is_empty()),
        }
    };
}

fuzz_target!(|data: &[u8]| {
    round_trip!(AssetCreate, data);
    round_trip!(AssetMetadataUpdate, data);
    round_trip!(AuthorityPropose, data);
    round_trip!(AuthorityTarget, data);
    round_trip!(AssetExit, data);
    round_trip!(TimeLockTransfer, data, BOUNDS);
    round_trip!(TimeLockClaim, data);
    round_trip!(HtlcLock, data);
    round_trip!(HtlcClaim, data);
    round_trip!(HtlcRefund, data);
    round_trip!(Swap, data, MAX_WITNESS_ENTRIES);
});
