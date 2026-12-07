//! The fee floor against the worked fees of `docs/spec/fees.md` (section 5), the zero floors, the
//! overflow refusals and the milestone merge of the surcharges.

use serde_json::json;

use super::*;
use crate::managers::{Hrp, Milestones};

const MIN_FEE: u128 = 31_250_000_000_000;

fn milestones() -> Milestones {
    let file = json!({"milestones": [
        {"height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1],
         "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
         "block.maxPayload": 4_194_304, "block.maxTransactionBytes": 32768,
         "dynamicFees.minFee": MIN_FEE.to_string(),
         "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
         "dynamicFees.addonBytes": {"transfer": 85, "vote": 98, "multiSignature": 16,
                                    "shareDeclare": 800_000}},
        {"height": 100, "dynamicFees.addonBytes": {"transfer": 90, "nameRegister": 4_000_000}},
    ]});
    Milestones::load(&file.to_string(), Hrp::Tice).expect("a valid file")
}

/// The rows of section 5: (kind, `len(T)`, `w`, floor in units of the base rate).
const WORKED: [(OperationKind, usize, usize, u128); 9] = [
    (OperationKind::Transfer, 3_462, 1, 316),
    (OperationKind::Transfer, 5_414, 1, 1_292),
    (OperationKind::Transfer, 6_777, 2, 474),
    (OperationKind::Transfer, 10_092, 3, 631),
    (OperationKind::Transfer, 3_512, 1, 341),
    (OperationKind::Vote, 3_461, 1, 329),
    (OperationKind::Vote, 4_600, 1, 898),
    (OperationKind::MultisigRegister, 9_247, 1, 3_140),
    (OperationKind::ShareDeclare, 3_415, 1, 800_208),
];

#[test]
fn the_worked_fees_of_the_specification() {
    let milestones = milestones();
    let params = milestones.at(50);
    for (kind, length, signatures, units) in WORKED {
        assert_eq!(
            minimum_fee(kind, length, signatures, 50, params),
            Ok(units * MIN_FEE),
            "{kind:?} of {length} bytes"
        );
    }
    // the first row in full: 462 / 2 = 231, plus 85, times the base rate
    assert_eq!(
        minimum_fee(OperationKind::Transfer, 3_462, 1, 50, params),
        Ok(9_875_000_000_000_000)
    );
}

#[test]
fn a_surcharge_set_by_a_later_entry_replaces_that_name_only() {
    let milestones = milestones();
    let later = milestones.at(100);
    let early = milestones.at(99);
    assert_eq!(later.addon_bytes("transfer"), Some(90));
    assert_eq!(later.addon_bytes("vote"), Some(98));
    assert_eq!(early.addon_bytes("nameRegister"), None);
    assert_eq!(
        minimum_fee(OperationKind::Transfer, 3_462, 1, 100, later),
        Ok((90 + 231) * MIN_FEE)
    );
    // a name no entry sets has a surcharge of 0
    assert_eq!(
        minimum_fee(OperationKind::KeyRotate, 3_002, 1, 50, early),
        Ok(MIN_FEE)
    );
}

#[test]
fn the_rounding_and_the_allowance_floor_at_zero() {
    assert_eq!(fee_units(3_001, 1, 3_000, 0), Ok(1));
    assert_eq!(fee_units(3_002, 1, 3_000, 0), Ok(1));
    assert_eq!(fee_units(3_003, 1, 3_000, 0), Ok(2));
    assert_eq!(fee_units(100, 5, 3_000, 7), Ok(7));
    assert_eq!(fee_units(0, 0, 3_000, 0), Ok(0));
    assert_eq!(fee_units(32_768, 0, 3_000, 0), Ok(16_384));
}

#[test]
fn the_floor_is_zero_at_height_one_and_for_a_burn_and_a_resignation() {
    let milestones = milestones();
    let params = milestones.at(50);
    assert_eq!(
        minimum_fee(OperationKind::Transfer, 3_462, 1, 1, params),
        Ok(0)
    );
    for kind in [
        OperationKind::Burn,
        OperationKind::ValidatorResign,
        OperationKind::GenesisIssue,
        OperationKind::Evidence,
    ] {
        assert_eq!(addon_key(kind), None);
        assert_eq!(minimum_fee(kind, 32_768, 1, 50, params), Ok(0));
    }
}

#[test]
fn every_other_operation_has_a_key_the_milestone_file_accepts() {
    for kind in OperationKind::ALL {
        if let Some(key) = addon_key(kind) {
            assert!(crate::managers::config::ADDON_NAMES.contains(&key), "{key}");
        }
    }
    let keyed = OperationKind::ALL
        .into_iter()
        .filter(|kind| addon_key(*kind).is_some())
        .count();
    assert_eq!(keyed, 10);
}

#[test]
fn overflow_is_refused_with_its_code() {
    let big = u128::MAX;
    assert_eq!(fee_floor(0, 0, 3_000, 0, big), Ok(0));
    assert_eq!(
        fee_floor(32_768, 0, 3_000, 0, big),
        Err(FeeError::AmountOverflow)
    );
    assert_eq!(
        fee_floor(10, 0, 3_000, 1 << 127, 4),
        Err(FeeError::AmountOverflow)
    );
    assert_eq!(fee_units(10, 0, 3_000, big), Err(FeeError::AmountOverflow));
    assert_eq!(
        fee_units_times(0, 0, 0, 1 << 100, 1 << 100),
        Err(FeeError::AmountOverflow)
    );
    assert_eq!(FeeError::AmountOverflow.code(), "amount_overflow");
    // lengths and counts above 64 bits (a usize on a wide target) do not wrap
    assert_eq!(size_units(u64::MAX, 0, 0), u128::from(u64::MAX).div_ceil(2));
    assert_eq!(size_units(u64::MAX, u64::MAX, u64::MAX), 0);
}

#[test]
fn a_missing_base_rate_or_allowance_is_named() {
    let file = json!({"milestones": [{"height": 1, "activeValidators": 1}]});
    let milestones = Milestones::load(&file.to_string(), Hrp::Tice).expect("a valid file");
    let params = milestones.at(5);
    let refused = minimum_fee(OperationKind::Transfer, 100, 1, 5, params);
    assert_eq!(refused, Err(FeeError::Unset("dynamicFees.minFee")));
    assert_eq!(refused.map_err(FeeError::code), Err("missing_key"));
    // the operations with no floor need neither
    assert_eq!(minimum_fee(OperationKind::Burn, 100, 1, 5, params), Ok(0));
}
