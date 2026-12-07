//! The asset release's milestone keys against the candidate vectors of the reference model
//! (`vectors/ac/ac-fields.jsonl`, written by `tools/seedbed-model`): every `milestone.check` and
//! `milestone.params_at` record through [`Milestones::load_seedbed`], and every `field.entry_minimum`
//! record.
//!
//! A record writes an entry's surcharges as flat keys `dynamicFees.addonBytes.<name>`; the file a
//! node reads holds them as names of the one object `dynamicFees.addonBytes`, so each entry is
//! written in that form, its names in the record's order, before it is loaded.

use std::path::PathBuf;

use heartwood_crypto::assets::Decimals;
use heartwood_crypto::assets::fees::AssetFeeKey;
use heartwood_crypto::managers::seedbed::entry_minimum;
use heartwood_crypto::managers::{Hrp, Milestones};
use serde_json::{Map, Value, json};

const ADDON_PREFIX: &str = "dynamicFees.addonBytes.";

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

/// The milestone file of a record's entries.
fn file(entries: &Value) -> String {
    let list: Vec<Value> = (entries.as_array().expect("entries").iter())
        .map(|entry| {
            let mut out = Map::new();
            out.insert("height".to_owned(), entry["height"].clone());
            let mut names = Map::new();
            for (key, value) in entry["set"].as_object().expect("an object") {
                match key.strip_prefix(ADDON_PREFIX) {
                    Some(name) => {
                        names.insert(name.to_owned(), value.clone());
                    }
                    None => {
                        out.insert(key.clone(), value.clone());
                    }
                }
            }
            if !names.is_empty() {
                out.insert("dynamicFees.addonBytes".to_owned(), Value::Object(names));
            }
            Value::Object(out)
        })
        .collect();
    json!({ "milestones": list }).to_string()
}

fn load(input: &Value) -> Result<Milestones, &'static str> {
    let chain_id = input["chain_id"].as_u64().expect("a chain id");
    let hrp = if chain_id == 7_668 {
        Hrp::Ice
    } else {
        Hrp::Tice
    };
    Milestones::load_seedbed(&file(&input["entries"]), hrp, chain_id).map_err(|e| e.code())
}

/// `milestone.check`: the release's loader accepts or refuses every file as the model does.
#[test]
fn the_release_loader_answers_every_check_record() {
    let all = records("ac-fields");
    let chosen = of_op(&all, "milestone.check");
    assert_eq!(chosen.len(), 164);
    judged("milestone.check", 164);
    let mut refused = 0;
    for record in chosen {
        let answer = match load(&record["input"]) {
            Ok(_) => json!({ "ok": true }),
            Err(code) => {
                refused += 1;
                json!({ "error": code })
            }
        };
        assert_eq!(answer, record["output"], "{}", record["id"]);
    }
    assert_eq!(refused, 119);
}

/// `milestone.params_at`: the switches, the entry limit and the surcharges in force at a height.
/// A parameter has no default: the record writes an unset `timeLocks.maxEntries` as absent (`null`), and an
/// unset surcharge as 0.
#[test]
fn the_values_in_force_answer_the_params_record() {
    let all = records("ac-fields");
    let chosen = of_op(&all, "milestone.params_at");
    assert_eq!(chosen.len(), 2);
    judged("milestone.params_at", 2);
    for record in chosen {
        let input = &record["input"];
        let milestones = load(input).expect("an accepted file");
        let height = u32::try_from(input["height"].as_u64().expect("a height")).expect("u32");
        let params = milestones.at(height);
        let features = params.seedbed_features();
        let addon: Map<String, Value> = (AssetFeeKey::ALL.iter())
            .map(|key| {
                let value = params.addon_bytes(key.name()).unwrap_or(0);
                (key.name().to_owned(), json!(value.to_string()))
            })
            .collect();
        let max_entries = params
            .time_lock_params()
            .map_or(Value::Null, |p| json!(p.max_entries()));
        let answer = json!({
            "addon": addon,
            "features": {
                "assets": features.assets, "htlc": features.htlc,
                "swaps": features.swaps, "timeLocks": features.time_locks,
            },
            "max_entries": max_entries,
        });
        assert_eq!(answer, record["output"], "{}", record["id"]);
    }
}

/// A `replay` record under a complete milestone file: the stored `file` is loaded as it is, with
/// nothing built beside it. It is complete (every key a node needs before it starts), the round
/// length is the first entry's four validators, the rounds are by slot, and the switch of the
/// second entry is off below its height. Which block the entry is in force for is the round
/// rule's, which this crate does not hold.
#[test]
fn the_stored_milestone_file_of_a_replay_loads_complete() {
    let all = records("ac-rules");
    let chosen: Vec<&Value> = (of_op(&all, "replay").into_iter())
        .filter(|record| record["input"]["milestones"]["file"].is_object())
        .collect();
    assert_eq!(chosen.len(), 1);
    for record in chosen {
        let schedule = &record["input"]["milestones"];
        let members: Vec<&String> = schedule.as_object().expect("an object").keys().collect();
        assert_eq!(members, ["file", "parent"], "{}", record["id"]);
        let text = schedule["file"].to_string();
        let milestones = Milestones::load_seedbed(&text, Hrp::Tice, 27_668)
            .unwrap_or_else(|error| panic!("{}: {}", record["id"], error.code()));
        milestones.require_complete().expect("a complete file");
        assert_eq!(milestones.seats(), 4);
        assert_eq!(milestones.entries()[0].values.rounds_by_slot, Some(true));
        let entries = schedule["file"]["milestones"].as_array().expect("entries");
        assert_eq!(entries.len(), 2);
        let height = u32::try_from(entries[1]["height"].as_u64().expect("a height")).expect("u32");
        assert_eq!(height, 22);
        assert!(!milestones.at(height - 1).seedbed_features().assets);
        assert!(!milestones.at(1).seedbed_features().assets);
    }
}

/// `field.entry_minimum`: `minEntryWholeUnits x 10^decimals`, which always fits `u128`.
#[test]
fn entry_minimums_answer_every_record() {
    let all = records("ac-fields");
    let chosen = of_op(&all, "field.entry_minimum");
    assert_eq!(chosen.len(), 20);
    judged("field.entry_minimum", 20);
    for record in chosen {
        let input = &record["input"];
        let decimals = u8::try_from(input["decimals"].as_u64().expect("decimals")).expect("u8");
        let units = input["min_entry_whole_units"].as_u64().expect("u64");
        let minimum = entry_minimum(units, Decimals::new(decimals).expect("decimals"));
        let answer = json!({ "base_units": minimum.to_string(), "fits_u128": true });
        assert_eq!(answer, record["output"], "{}", record["id"]);
    }
}

/// A file that names no key of the asset release loads alike through both loaders: the ID cases
/// of the configuration vectors that name none (`tests/vectors/config-cases.jsonl`).
#[test]
fn files_without_release_keys_load_alike_through_both_loaders() {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "vectors",
        "config-cases.jsonl",
    ]
    .iter()
    .collect();
    let text = std::fs::read_to_string(&path).expect("the configuration cases");
    let release_keys = [
        "seedbed.",
        "timeLocks.",
        "htlc.",
        "assetCreate",
        "timeLockTransfer",
    ];
    let mut compared = 0;
    for line in text.lines() {
        let case: Value = serde_json::from_str(line).expect("a JSON line");
        let body = case["text"].as_str().expect("text");
        if case["kind"] != "milestones" || release_keys.iter().any(|key| body.contains(key)) {
            continue;
        }
        let hrp = Hrp::from_text(case["hrp"].as_str().unwrap_or("tice")).unwrap_or(Hrp::Tice);
        for chain_id in [27_668, 17_668, 7_668] {
            let id = Milestones::load(body, hrp).map_err(|e| e.code());
            let release = Milestones::load_seedbed(body, hrp, chain_id).map_err(|e| e.code());
            assert_eq!(id, release, "{body:.120}");
        }
        compared += 1;
    }
    assert!(compared > 100, "{compared} cases compared");
}

/// The count line the vector runner of the test harness reads: this file compared every one of
/// the `records` records of `op` it names. A record that differs fails its test, and the lines of
/// a file with a failed test do not count.
fn judged(op: &str, records: usize) {
    println!("vector records judged: {op} {records}");
}
