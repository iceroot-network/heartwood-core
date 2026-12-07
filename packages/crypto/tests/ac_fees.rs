//! The fee units of the asset release against the candidate vectors of the reference model
//! (`vectors/ac`, written by `tools/seedbed-model`): `ac-fees` `fee.floor`, `fee.allowance`,
//! `fee.units`, `fee.surcharge` and `fee.tx`, and `ac-fields` `fee.addon_bytes`.
//!
//! A `fee.tx` record names the length and the signature count of the transaction it built, so the
//! floor of the asset kinds is computed from them with the record's network values (the defaults
//! of the vectors' README: the base rate 3.125 x 10^13, the allowance 3,000 and the release's
//! surcharges); a `TRANSFER` or a `BURN` is the identity layer's and is not read here.

use std::path::PathBuf;

use heartwood_crypto::assets::fees::{
    AssetFeeKey, addon_bytes_for, minimum_fee, root_to_base_units,
};
use heartwood_crypto::managers::{Hrp, Milestones};
use heartwood_crypto::utils::fee_floor::{fee_floor_times, fee_units_times};
use serde_json::{Map, Value, json};

const MIN_FEE: u128 = 31_250_000_000_000;
const FEE_BASIS_POINTS: u128 = 9_000;

fn records(class: &str) -> Vec<Value> {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "..",
        "vectors",
        "ac",
        &format!("{class}.jsonl"),
    ]
    .iter()
    .collect();
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    text.lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .filter(|record| record["op"] != "meta")
        .collect()
}

fn of_op<'a>(all: &'a [Value], op: &str) -> Vec<&'a Value> {
    all.iter().filter(|record| record["op"] == op).collect()
}

fn amount(value: &Value) -> u128 {
    value
        .as_str()
        .expect("a decimal string")
        .parse()
        .expect("u128")
}

fn number(value: &Value) -> u64 {
    value.as_u64().expect("an integer")
}

/// A count of units: a record may give 2^64, which JSON readers hold as a float (exactly, being a
/// power of two).
fn units(value: &Value) -> u128 {
    match value.as_u64() {
        Some(units) => u128::from(units),
        None => {
            let float = value.as_f64().expect("a number");
            assert_eq!(float, 18_446_744_073_709_551_616.0, "only 2^64 is past u64");
            1_u128 << 64
        }
    }
}

/// The record's operation name as the fee key of the asset release.
fn key_of(kind: &str) -> Option<AssetFeeKey> {
    let name: String = kind
        .split('_')
        .enumerate()
        .map(|(index, part)| {
            let mut chars = part.chars();
            match (index, chars.next()) {
                (0, Some(first)) => first.to_string() + chars.as_str(),
                (_, Some(first)) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                (_, None) => String::new(),
            }
        })
        .collect();
    AssetFeeKey::from_name(&name)
}

/// The values of the vectors' defaults in force at height 2.
fn defaults() -> Milestones {
    let mut names = Map::new();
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

#[test]
fn floors_from_their_parts_answer_every_record() {
    let all = records("ac-fees");
    let chosen = of_op(&all, "fee.floor");
    assert_eq!(chosen.len(), 74);
    judged("fee.floor", 74);
    for record in chosen {
        let input = &record["input"];
        let (length, signatures) = (number(&input["length"]), number(&input["signatures"]));
        let allowance = number(&input["witness_allowance"]);
        let (addon, units) = (amount(&input["addon_bytes"]), units(&input["units"]));
        let fee_units = fee_units_times(length, signatures, allowance, addon, units);
        let floor = fee_floor_times(
            length,
            signatures,
            allowance,
            addon,
            units,
            amount(&input["min_fee"]),
        );
        let answer = match (fee_units, floor) {
            (Ok(fee_units), Ok(floor)) => {
                json!({ "fee_units": fee_units.to_string(), "floor": floor.to_string() })
            }
            (Err(error), _) | (_, Err(error)) => json!({ "error": error.code() }),
        };
        assert_eq!(answer, record["output"], "{}", record["id"]);
    }
}

#[test]
fn allowances_units_and_surcharges_answer_every_record() {
    let all = records("ac-fees");
    let allowances = of_op(&all, "fee.allowance");
    assert_eq!(allowances.len(), 4);
    judged("fee.allowance", 4);
    for record in allowances {
        let input = &record["input"];
        let units = fee_units_times(
            number(&input["length"]),
            number(&input["signatures"]),
            number(&input["witness_allowance"]),
            0,
            1,
        )
        .expect("fits");
        assert_eq!(
            json!({ "fee_units": units.to_string() }),
            record["output"],
            "{}",
            record["id"]
        );
    }
    let per_entry = u128::from(
        addon_bytes_for(root_to_base_units(1).expect("1 ROOT"), MIN_FEE).expect("exact"),
    );
    let units = of_op(&all, "fee.units");
    assert_eq!(units.len(), 6);
    judged("fee.units", 6);
    for record in units {
        let input = &record["input"];
        let entries = u128::from(number(&input["entries"]));
        let fee_units =
            fee_units_times(number(&input["length"]), 1, 3_000, per_entry, entries).expect("fits");
        let answer = json!({
            "fee_units": fee_units.to_string(),
            "surcharge_units": (per_entry * entries).to_string(),
        });
        assert_eq!(answer, record["output"], "{}", record["id"]);
    }
    let surcharges = of_op(&all, "fee.surcharge");
    assert_eq!(surcharges.len(), 39);
    judged("fee.surcharge", 39);
    for record in surcharges {
        let input = &record["input"];
        assert!(key_of(input["operation"].as_str().expect("an operation")).is_some());
        let root = u128::from(number(&input["surcharge_root"]));
        let answer = addon_bytes_for(
            root_to_base_units(root).expect("a surcharge"),
            amount(&input["min_fee"]),
        )
        .map_or_else(
            |error| json!({ "error": error.code() }),
            |bytes| json!({ "addon_bytes": bytes.to_string() }),
        );
        assert_eq!(answer, record["output"], "{}", record["id"]);
    }
}

#[test]
fn addon_conversions_answer_every_record() {
    let all = records("ac-fields");
    let chosen = of_op(&all, "fee.addon_bytes");
    assert_eq!(chosen.len(), 6);
    judged("fee.addon_bytes", 6);
    for record in chosen {
        let input = &record["input"];
        let root = u128::from(number(&input["surcharge_root"]));
        let answer = addon_bytes_for(
            root_to_base_units(root).expect("a surcharge"),
            amount(&input["min_fee"]),
        )
        .map_or_else(
            |error| json!({ "error": error.code() }),
            |bytes| json!({ "addon_bytes": bytes.to_string() }),
        );
        assert_eq!(answer, record["output"], "{}", record["id"]);
    }
}

/// `fee.tx` of the asset kinds: the floor and its burned part from the record's length, signature
/// count and units.
#[test]
fn the_floors_of_asset_transactions_answer_every_record() {
    let milestones = defaults();
    let params = milestones.at(2);
    let all = records("ac-fees");
    let mut compared = 0;
    for record in of_op(&all, "fee.tx") {
        let input = &record["input"];
        let Some(key) = key_of(input["kind"].as_str().expect("a kind")) else {
            continue;
        };
        let units = u32::try_from(number(&input["units_of_surcharge"])).expect("u32");
        let length = usize::try_from(number(&input["length"])).expect("usize");
        let signatures = usize::try_from(number(&input["signatures"])).expect("usize");
        let floor = minimum_fee(key, units, length, signatures, 2, params).expect("a floor");
        let answer = json!({
            "burned_part": (floor * FEE_BASIS_POINTS / 10_000).to_string(),
            "fee_units": (floor / MIN_FEE).to_string(),
            "floor": floor.to_string(),
        });
        assert_eq!(answer, record["output"], "{}", record["id"]);
        compared += 1;
    }
    assert_eq!(compared, 74);
    judged("fee.tx", compared);
}

/// The count line the vector runner of the test harness reads: this file compared every one of
/// the `records` records of `op` it names. A record that differs fails its test, and the lines of
/// a file with a failed test do not count.
fn judged(op: &str, records: usize) {
    println!("vector records judged: {op} {records}");
}
