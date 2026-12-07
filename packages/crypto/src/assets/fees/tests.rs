use serde_json::json;

use super::*;
use crate::managers::{Hrp, Milestones};
use crate::utils::fee_floor::fee_floor_times;

const MIN_FEE: u128 = 31_250_000_000_000;

/// The values in force at height 2 of a file that sets the base rate, the allowance and the
/// release's surcharges converted at that rate.
fn params() -> Milestones {
    let mut names = serde_json::Map::new();
    for key in AssetFeeKey::ALL {
        let surcharge = root_to_base_units(key.release_surcharge_root()).expect("a surcharge");
        let bytes = addon_bytes_for(surcharge, MIN_FEE).expect("exact");
        names.insert(key.name().to_owned(), json!(bytes));
    }
    let text = json!({"milestones": [{
        "height": 1, "dynamicFees.minFee": MIN_FEE.to_string(),
        "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
        "dynamicFees.addonBytes": names,
    }]})
    .to_string();
    Milestones::load(&text, Hrp::Tice).expect("loads")
}

/// `assets.md` section 8, the example `fee_constants`.
#[test]
fn the_release_surcharges_convert_exactly() {
    let expected = [
        2_400_000, 32_000, 32_000, 32_000, 32_000, 32_000, 32_000, 0, 32_000, 0, 0, 0, 0,
    ];
    for (key, want) in AssetFeeKey::ALL.into_iter().zip(expected) {
        let surcharge = root_to_base_units(key.release_surcharge_root()).expect("a surcharge");
        assert_eq!(
            addon_bytes_for(surcharge, MIN_FEE),
            Ok(want),
            "{}",
            key.name()
        );
        assert_eq!(AssetFeeKey::from_name(key.name()), Some(key));
    }
    let doubled = 2 * MIN_FEE;
    let create = root_to_base_units(75).expect("75 ROOT");
    assert_eq!(addon_bytes_for(create, doubled), Ok(1_200_000));
    assert_eq!(
        addon_bytes_for(root_to_base_units(1).expect("1 ROOT"), doubled),
        Ok(16_000)
    );
    assert_eq!(addon_bytes_for(create, 7), Err(AddonNotExact));
    assert_eq!(addon_bytes_for(1, 0), Err(AddonNotExact));
    assert_eq!(
        addon_bytes_for(u128::from(ADDON_BYTES_MAX), 1),
        Ok(ADDON_BYTES_MAX)
    );
    assert_eq!(
        addon_bytes_for(u128::from(ADDON_BYTES_MAX) + 1, 1),
        Err(AddonNotExact)
    );
    assert_eq!(AddonNotExact.code(), "addon_not_exact");
    assert_eq!(AssetFeeKey::from_name("transfer"), None);
    let per_entry: Vec<_> = AssetFeeKey::ALL
        .into_iter()
        .filter(|k| k.per_entry())
        .collect();
    assert_eq!(per_entry, [AssetFeeKey::TimeLockTransfer]);
}

/// `assets.md` section 8, the example `fees`: the floor from the length, the signatures and the
/// units of each worked transaction.
#[test]
fn the_worked_fees_are_the_specifications() {
    let milestones = params();
    let at = milestones.at(2);
    let floor = |key, units, length, signatures| {
        minimum_fee(key, units, length, signatures, 2, at).expect("a floor") / MIN_FEE
    };
    assert_eq!(floor(AssetFeeKey::AssetCreate, 1, 3_490, 1), 2_400_245);
    assert_eq!(floor(AssetFeeKey::AssetCreate, 1, 15_778, 1), 2_406_389);
    assert_eq!(floor(AssetFeeKey::AssetExit, 1, 3_428, 1), 214);
    assert_eq!(floor(AssetFeeKey::AssetExit, 1, 3_683, 1), 342);
    assert_eq!(floor(AssetFeeKey::HtlcLock, 1, 3_496, 1), 32_248);
    assert_eq!(floor(AssetFeeKey::HtlcClaim, 1, 3_476, 1), 238);
    assert_eq!(floor(AssetFeeKey::TimeLockClaim, 1, 3_446, 1), 223);
    assert_eq!(floor(AssetFeeKey::Swap, 1, 6_837, 2), 419);
    assert_eq!(floor(AssetFeeKey::TimeLockTransfer, 1, 6_781, 2), 32_391);
    assert_eq!(floor(AssetFeeKey::TimeLockTransfer, 16, 7_561, 2), 512_781);
    // Units count only for the time-locked transfer, and a count of 0 is read as one entry.
    assert_eq!(floor(AssetFeeKey::TimeLockTransfer, 0, 6_781, 2), 32_391);
    assert_eq!(floor(AssetFeeKey::HtlcLock, 16, 3_496, 1), 32_248);
    assert_eq!(
        minimum_fee(AssetFeeKey::AssetCreate, 1, 3_490, 1, 1, at),
        Ok(0)
    );
}

#[test]
fn an_overflowing_floor_is_amount_overflow() {
    let milestones = params();
    let at = milestones.at(2);
    assert_eq!(
        minimum_fee(
            AssetFeeKey::TimeLockTransfer,
            u32::MAX,
            usize::MAX,
            0,
            2,
            at
        ),
        Ok(
            fee_floor_times(u64::MAX, 0, 3000, 32_000, u128::from(u32::MAX), MIN_FEE)
                .expect("fits")
        )
    );
    assert_eq!(
        fee_floor_times(0, 0, 0, u128::MAX, 2, 1),
        Err(FeeError::AmountOverflow)
    );
    assert_eq!(
        fee_floor_times(0, 0, 0, u128::MAX / 2, 1, 3),
        Err(FeeError::AmountOverflow)
    );
}
