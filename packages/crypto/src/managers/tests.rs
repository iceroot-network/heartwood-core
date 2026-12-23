//! The loaders against the specification: the worked example, the vector classes I01 (address
//! text) and I16 (milestone schema refusals), and the cases `config-cases.jsonl` records from the
//! independent reference (`tools/idref`), whose answers the loaders must equal.

use serde_json::{Map, Value, json};

use heartwood_primitives::hex;

use super::*;
use crate::errors::ConfigCode;

const CASES: &str = include_str!("../../tests/vectors/config-cases.jsonl");
const I01: &str = include_str!("../../../../vectors/id/I01.jsonl");
const I16: &str = include_str!("../../../../vectors/id/I16.jsonl");
const CONFIG_SPEC: &str = include_str!("../../../../docs/spec/config.md");

fn records(file: &str) -> Vec<Value> {
    (file.lines().skip(1))
        .map(|line| serde_json::from_str(line).expect("a JSON line"))
        .collect()
}

fn hrp_of(name: &str) -> Hrp {
    if name == "ice" { Hrp::Ice } else { Hrp::Tice }
}

fn texts<T>(values: &[T], f: impl Fn(&T) -> Value) -> Value {
    Value::Array(values.iter().map(f).collect())
}

/// The values an entry sets, with the key names and value forms of the reference's answers
/// (amounts as decimal strings).
fn values_json(values: &Values) -> Value {
    let mut map = Map::new();
    let mut put = |key: &str, value: Value| {
        map.insert(key.to_owned(), value);
    };
    if let Some(list) = &values.header_versions {
        put("block.headerVersions", json!(list));
    }
    if let Some(list) = &values.transaction_formats {
        put("transaction.formats", json!(list));
    }
    if let Some(v) = values.active_validators {
        put("activeValidators", json!(v));
    }
    if let Some(v) = values.block_time {
        put("blockTime", json!(v));
    }
    if let Some(tiers) = values.reward_tiers {
        put("reward.tiers", texts(&tiers, |t| json!(t.to_string())));
    }
    if let Some(v) = values.reward_secondary {
        put("reward.secondary", json!(v.to_string()));
    }
    if let Some(list) = &values.donations {
        let item = |d: &Donation| json!({"address": hex::encode(&d.address), "basisPoints": d.basis_points});
        put("donations", texts(list, item));
    }
    if let Some(v) = values.fee_basis_points {
        put("feeBasisPoints", json!(v));
    }
    if let Some(v) = values.min_fee {
        put("dynamicFees.minFee", json!(v.to_string()));
    }
    if let Some(v) = values.witness_allowance {
        put("dynamicFees.witnessAllowance", json!(v));
    }
    if let Some(names) = &values.addon_bytes {
        put("dynamicFees.addonBytes", json!(names));
    }
    if let Some(v) = values.burn_minimum_amount {
        put("burn.minimumAmount", json!(v.to_string()));
    }
    if let Some(v) = values.revoke_delay {
        put("validator.revokeDelay", json!(v));
    }
    if let Some(v) = values.vote {
        put(
            "vote",
            json!({"minEntries": v.min_entries, "maxEntries": v.max_entries,
                   "maxBasisPointsPerValidator": v.max_basis_points_per_validator,
                   "maxContentBytes": v.max_content_bytes}),
        );
    }
    let numbers = [
        (
            "voteWeight.supplyThresholdBasisPoints",
            values.supply_threshold_basis_points.map(u64::from),
        ),
        (
            "names.listVersion",
            values.names_list_version.map(u64::from),
        ),
        (
            "block.maxTransactions",
            values.max_transactions.map(u64::from),
        ),
        ("block.maxPayload", values.max_payload.map(u64::from)),
        (
            "block.maxTransactionBytes",
            values.max_transaction_bytes.map(u64::from),
        ),
        ("multisig.maxKeys", values.multisig_max_keys.map(u64::from)),
        ("protocolVersion", values.protocol_version.map(u64::from)),
        (
            "finality.electionCheckRounds",
            values.election_check_rounds.map(u64::from),
        ),
        (
            "finality.stallAlertRounds",
            values.stall_alert_rounds.map(u64::from),
        ),
        (
            "finality.stallPauseRounds",
            values.stall_pause_rounds.map(u64::from),
        ),
        (
            "finality.jailElectionChecks",
            values.jail_election_checks.map(u64::from),
        ),
        (
            "finality.withheldRounds",
            values.withheld_rounds.map(u64::from),
        ),
        (
            "finality.inactivityRounds",
            values.inactivity_rounds.map(u64::from),
        ),
    ];
    for (key, value) in numbers {
        if let Some(value) = value {
            put(key, json!(value));
        }
    }
    let switches = [
        ("seedbed.assets", values.seedbed_assets),
        ("seedbed.timeLocks", values.seedbed_time_locks),
        ("seedbed.htlc", values.seedbed_htlc),
        ("seedbed.swaps", values.seedbed_swaps),
        ("finality.roundsBySlot", values.rounds_by_slot),
        ("finality.fieldsFrom", values.fields_from),
        ("finality.rulesFrom", values.rules_from),
    ];
    for (key, value) in switches {
        if let Some(value) = value {
            put(key, json!(value));
        }
    }
    let parameters = [
        ("timeLocks.maxEntries", values.time_locks_max_entries),
        (
            "timeLocks.minEntryWholeUnits",
            values.time_locks_min_entry_whole_units,
        ),
        ("htlc.minLockBlocks", values.htlc_min_lock_blocks),
    ];
    for (key, value) in parameters {
        if let Some(value) = value {
            put(key, json!(i64::try_from(value).expect("a small parameter")));
        }
    }
    if let Some(list) = &values.minimum_versions {
        put("p2p.minimumVersions", json!(list));
    }
    Value::Object(map)
}

/// Whether `text` is a milestone file with an entry that lists header version 2.
#[cfg(feature = "migration-drill")]
fn names_the_drill_version(text: &str) -> bool {
    serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|file| file["milestones"].as_array().cloned())
        .is_some_and(|entries| {
            entries.iter().any(|entry| {
                entry["block.headerVersions"]
                    .as_array()
                    .is_some_and(|list| list.iter().any(|version| version == 2))
            })
        })
}

#[test]
fn loaders_equal_the_reference_on_every_recorded_case() {
    let (mut accepted, mut refused) = (0, 0);
    for (index, line) in CASES.lines().enumerate() {
        let case: Value = serde_json::from_str(line).expect("a JSON line");
        let text = case["text"].as_str().expect("text");
        let expect = &case["expect"];
        let label = format!("case {} ({}): {text:.120}", index + 1, case["kind"]);
        // The drill build lays out a header version the reference's release does not: the cases the
        // reference refuses as `unknown_version` for naming it are answered by the drill tests
        // below; every other recorded case keeps its verdict.
        #[cfg(feature = "migration-drill")]
        if names_the_drill_version(text)
            && expect.get("refusal").and_then(Value::as_str) == Some("unknown_version")
        {
            continue;
        }
        let (code, answer) = match case["kind"].as_str() {
            Some("network") => match Network::load(text) {
                Ok(network) => (None, json!({"accepted": network.to_json()})),
                Err(error) => (Some(error.code()), Value::Null),
            },
            _ => match Milestones::load(text, hrp_of(case["hrp"].as_str().unwrap_or("tice"))) {
                Ok(loaded) => {
                    let entries = loaded.entries().iter().map(|entry| {
                        json!({"fingerprint": hex::encode(&entry.fingerprint), "height": entry.height,
                               "values": values_json(&entry.values)})
                    });
                    (None, json!({"accepted": entries.collect::<Vec<_>>()}))
                }
                Err(error) => (Some(error.code()), Value::Null),
            },
        };
        match (code, expect.get("refusal").and_then(Value::as_str)) {
            (Some(got), Some(want)) => {
                assert_eq!(got, want, "{label}");
                refused += 1;
            }
            (None, None) => {
                assert_eq!(&answer["accepted"], &expect["accepted"], "{label}");
                accepted += 1;
            }
            (got, want) => panic!("{label}: got {got:?}, the reference says {want:?}"),
        }
    }
    assert!(accepted >= 100 && refused >= 300, "{accepted} {refused}");
}

/// The answer form the recorded cases are compared in names every finality key an entry sets,
/// with the value the file wrote, so a recorded case that carries one is compared on it.
#[test]
fn the_compared_answer_names_every_finality_key_an_entry_sets() {
    let first = json!({
        "height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": true,
        "finality.rulesFrom": true, "finality.electionCheckRounds": 1,
        "finality.stallAlertRounds": 30, "finality.stallPauseRounds": 100,
        "finality.jailElectionChecks": 3, "finality.withheldRounds": 4_294_967_295_u64,
    });
    let later = json!({"height": 9, "finality.rulesFrom": true});
    let text = json!({"milestones": [first.clone(), later.clone()]}).to_string();
    let loaded = Milestones::load(&text, Hrp::Tice).expect("loads");
    for (entry, written) in loaded.entries().iter().zip([first, later]) {
        let Value::Object(mut map) = written else {
            panic!("an object")
        };
        map.remove("height");
        assert_eq!(values_json(&entry.values), Value::Object(map));
    }
}

#[test]
fn address_text_equals_the_reference_on_class_i01() {
    let mut checked = 0;
    for record in records(I01) {
        if record["op"] != "address_text_parse" {
            continue;
        }
        let input = &record["input"];
        let hrp = hrp_of(input["network_prefix"].as_str().expect("a prefix"));
        let got = address_text::parse(input["text"].as_str().expect("text"), hrp);
        let note = &record["note"];
        match (got, record["output"].get("refusal").and_then(Value::as_str)) {
            (Ok(address), None) => {
                assert_eq!(
                    json!(hex::encode(&address)),
                    record["output"]["address"],
                    "{note}"
                );
            }
            (Err(code), Some(want)) => assert_eq!(code.as_str(), want, "{note}"),
            (got, want) => panic!("{note}: got {got:?}, want {want:?}"),
        }
        checked += 1;
    }
    assert_eq!(checked, 53);
}

/// The loader's reading of the donation list of an I16 record, as a refusal code or acceptance.
fn donations_load(input: &Value) -> Result<(), ConfigCode> {
    let items: Vec<Value> = (input["donations"].as_array().expect("a list"))
        .iter()
        .map(|item| {
            let bytes: [u8; 32] = hex::decode_array(item["address"].as_str().expect("hex")).expect("32 bytes");
            json!({"address": address_text::text(&bytes, Hrp::Tice), "basisPoints": item["basis_points"]})
        })
        .collect();
    let text = json!({"milestones": [{"height": 1, "donations": items}]}).to_string();
    Milestones::load(&text, Hrp::Tice)
        .map(|_| ())
        .map_err(|error| error.code)
}

#[test]
fn milestone_schema_refusals_equal_the_reference_on_class_i16() {
    let (mut donations, mut versions, mut loaders, mut networks) = (0, 0, 0, 0);
    for record in records(I16) {
        let input = &record["input"];
        let note = &record["note"];
        let want = record["output"].get("refusal").and_then(Value::as_str);
        match record["op"].as_str() {
            Some("donations_load") => {
                let got = donations_load(input).err().map(ConfigCode::as_str);
                assert_eq!(got, want, "{note}");
                donations += 1;
            }
            Some("version_listed") => {
                let listed: Vec<u8> =
                    serde_json::from_value(input["listed"].clone()).expect("a list");
                let version =
                    u8::try_from(input["version"].as_u64().expect("a version")).expect("a byte");
                let (accepted, code) = match input["kind"].as_str() {
                    Some("header") => {
                        let values = Values {
                            header_versions: Some(listed),
                            ..Values::default()
                        };
                        (
                            values.lists_header_version(version),
                            "header_version_unlisted",
                        )
                    }
                    _ => {
                        let values = Values {
                            transaction_formats: Some(listed),
                            ..Values::default()
                        };
                        (values.lists_transaction_format(version), "format_unlisted")
                    }
                };
                assert_eq!(
                    accepted.then_some(()).map_or(Some(code), |()| None),
                    want,
                    "{note}"
                );
                versions += 1;
            }
            Some("milestones_load") => {
                let text = json!({"milestones": input["milestones"]}).to_string();
                let got = Milestones::load(&text, Hrp::Tice)
                    .err()
                    .map(|error| error.code.as_str());
                assert_eq!(got, want, "{note}");
                loaders += 1;
            }
            // The network.json records are judged against `Network::load` by the vector runner
            // (gate G-VEC, operation `network_load`, all of them in full); they are only counted here.
            Some("network_load") => networks += 1,
            other => panic!("unknown operation {other:?}"),
        }
    }
    assert_eq!((donations, versions, loaders, networks), (23, 10, 7, 14));
}

/// The entry of the worked example in `config.md`: one seat, devnet limits, one donation.
fn example_entry() -> Value {
    let donation = address_text::text(
        &std::array::from_fn(|i| 0x60 + u8::try_from(i).expect("small")),
        Hrp::Tice,
    );
    json!({
        "height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1],
        "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
        "block.maxPayload": 4_194_304, "block.maxTransactionBytes": 32768,
        "dynamicFees.minFee": "31250000000000",
        "donations": [{"address": donation, "basisPoints": 500}],
    })
}

#[test]
fn the_worked_fingerprint_example_of_the_specification() {
    let block = CONFIG_SPEC
        .split("```example milestone_fingerprint\n")
        .nth(1)
        .and_then(|rest| rest.split("\n```").next())
        .expect("the example block");
    let field = |name: &str| {
        let prefix = format!("{name} = ");
        block
            .lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .expect("a field")
            .to_owned()
    };
    let entry = example_entry();
    let Value::Object(map) = &entry else {
        panic!("an object")
    };
    let loaded = Milestones::load(
        &json!({"milestones": [entry.clone()]}).to_string(),
        Hrp::Tice,
    )
    .expect("loads");
    let values = &loaded.entries().first().expect("an entry").values;
    assert_eq!(canonical_for_test(map, values), field("canonical_json"));
    assert_eq!(
        canonical_for_test(map, values).len().to_string(),
        field("canonical_json_length")
    );
    let fingerprint = loaded.entries().first().expect("an entry").fingerprint;
    assert_eq!(hex::encode(&fingerprint), field("fingerprint"));
}

fn canonical_for_test(map: &Map<String, Value>, values: &Values) -> String {
    config::canonical_text(map, values)
}

#[test]
fn network_scope_keys_do_not_change_a_fingerprint() {
    let base = |extra: Value| {
        let mut entry = example_entry();
        if let (Value::Object(map), Value::Object(more)) = (&mut entry, extra) {
            map.extend(more);
        }
        let text = json!({"milestones": [entry]}).to_string();
        Milestones::load(&text, Hrp::Tice).expect("loads").entries()[0].fingerprint
    };
    let plain = base(json!({}));
    assert_eq!(base(json!({"protocolVersion": 2})), plain);
    assert_eq!(base(json!({"p2p.minimumVersions": [">=0.4.2"]})), plain);
    assert_ne!(base(json!({"blockTime": 9})), plain);
    assert_ne!(base(json!({"validator.revokeDelay": 106})), plain);
}

#[test]
fn an_entry_takes_effect_at_the_first_round_start() {
    let text = json!({"milestones": [
        {"height": 1, "activeValidators": 5, "blockTime": 8},
        {"height": 6, "blockTime": 9},
        {"height": 7, "blockTime": 10},
        {"height": 20, "blockTime": 11},
    ]})
    .to_string();
    let milestones = Milestones::load(&text, Hrp::Tice).expect("loads");
    let effective: Vec<u64> = milestones
        .all()
        .iter()
        .map(Params::effective_height)
        .collect();
    assert_eq!(effective, [1, 6, 11, 21]);
    let at = |height: u32| milestones.at(height).block_time;
    assert_eq!(
        [at(0), at(1), at(5), at(6), at(10), at(11), at(20), at(21)],
        [
            Some(8),
            Some(8),
            Some(8),
            Some(9),
            Some(9),
            Some(10),
            Some(10),
            Some(11)
        ]
    );
    assert_eq!(milestones.at(7).height(), 6);
}

#[test]
fn a_node_asks_for_the_complete_set_before_it_starts() {
    let partial = Milestones::load(
        &json!({"milestones": [example_entry()]}).to_string(),
        Hrp::Tice,
    )
    .expect("loads");
    let error = partial
        .require_complete()
        .expect_err("the example sets no rewards");
    assert_eq!(error.code, ConfigCode::MissingKey);
    assert!(error.detail.starts_with("reward.tiers"), "{error}");
}

#[test]
fn epochs_round_trip_the_calendar() {
    assert_eq!(epoch_seconds("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(epoch_seconds("2026-01-01T00:00:00Z"), Some(1_767_225_600));
    assert_eq!(epoch_seconds("2106-02-07T06:28:15Z"), Some(u32::MAX));
    assert_eq!(epoch_seconds("2106-02-07T06:28:16Z"), None);
    assert_eq!(epoch_seconds("2024-02-29T00:00:00Z"), Some(1_709_164_800));
    assert_eq!(epoch_seconds("2023-02-29T00:00:00Z"), None);
}

#[test]
fn old_names_carry_their_replacement() {
    for (old, new) in [
        ("activeDelegates", "activeValidators"),
        ("nethash", "chainId"),
        ("delegateUpdate", "validatorUpdate"),
    ] {
        let text = json!({"milestones": [{"height": 1, old: 1}]}).to_string();
        let error = Milestones::load(&text, Hrp::Tice).expect_err("refused");
        assert_eq!(error.code, ConfigCode::RenamedKey);
        assert!(error.detail.contains(new), "{error}");
    }
    let error = Network::load(r#"{"networkByte": 23}"#).expect_err("refused");
    assert_eq!(error.code, ConfigCode::RenamedKey);
    assert!(error.detail.contains("no network byte"), "{error}");
}

/// `config.md`, Loader bounds: `timeLockTransfer` counts `timeLocks.maxEntries` times while the
/// switch is on. The reference does not apply that multiplier (it is no case of `config-cases`).
#[test]
fn the_loader_bound_counts_the_per_entry_surcharge_of_time_locks() {
    let min_fee = (1_u128 << 86).to_string();
    let load = |switch: bool| {
        let entry = json!({"height": 1, "dynamicFees.minFee": min_fee, "seedbed.timeLocks": switch,
            "timeLocks.maxEntries": 4, "dynamicFees.addonBytes": {"timeLockTransfer": 1_u64 << 40}});
        Milestones::load(&json!({"milestones": [entry]}).to_string(), Hrp::Tice)
    };
    assert!(load(false).is_ok());
    assert_eq!(
        load(true).expect_err("overflows").code,
        ConfigCode::AmountOverflow
    );
}

/// `config.md`, Loader bounds: an entry that names none of `minFee`, the `addonBytes` or the block
/// limit is checked with the values it inherits, so switching the time locks on can overflow the
/// floor.
#[test]
fn an_entry_with_no_fee_key_is_checked_against_the_loader_bound() {
    let first = json!({"height": 1, "dynamicFees.minFee": (1_u64 << 40).to_string(),
        "dynamicFees.addonBytes": {"timeLockTransfer": 1_u64 << 40}});
    let load = |second: Value| {
        Milestones::load(
            &json!({"milestones": [first, second]}).to_string(),
            Hrp::Tice,
        )
    };
    let switch =
        |count: u64| json!({"height": 5, "seedbed.timeLocks": true, "timeLocks.maxEntries": count});
    assert!(load(switch(4)).is_ok());
    assert_eq!(
        load(switch(1_u64 << 63)).expect_err("overflows").code,
        ConfigCode::AmountOverflow
    );
    let mut restated = switch(1_u64 << 63);
    restated["dynamicFees.minFee"] = json!((1_u64 << 40).to_string());
    assert_eq!(
        load(restated).expect_err("overflows").code,
        ConfigCode::AmountOverflow
    );
    assert!(load(json!({"height": 6, "protocolVersion": 2})).is_ok());
}

/// `fees.md`, section 1: `minFee` is an integer above 0.
#[test]
fn a_base_rate_of_zero_is_refused() {
    let load = |rate: &str, second: bool| {
        let mut list =
            vec![json!({"height": 1, "dynamicFees.minFee": if second { "1" } else { rate }})];
        if second {
            list.push(json!({"height": 2, "dynamicFees.minFee": rate}));
        }
        Milestones::load(&json!({"milestones": list}).to_string(), Hrp::Tice)
    };
    assert!(load("1", false).is_ok());
    for second in [false, true] {
        assert_eq!(
            load("0", second).expect_err("refused").code,
            ConfigCode::BadValue
        );
    }
}

/// `config.md`, the key `finality.roundsBySlot`: a boolean switch of the finality release. Like
/// the other switches it is read, merged by replacement and carried to the later entries; it may
/// be `false` before it is `true`, and `true` again after `true`.
#[test]
fn the_rounds_by_slot_switch_is_read_and_merged_like_any_switch() {
    let list = json!({"milestones": [
        {"height": 1, "finality.roundsBySlot": false},
        {"height": 5, "finality.roundsBySlot": true},
        {"height": 9, "finality.roundsBySlot": true},
        {"height": 12, "protocolVersion": 2},
    ]});
    let loaded = Milestones::load(&list.to_string(), Hrp::Tice).expect("loads");
    assert_eq!(loaded.at(4).rounds_by_slot, Some(false));
    assert_eq!(loaded.at(5).rounds_by_slot, Some(true));
    assert_eq!(loaded.at(8).rounds_by_slot, Some(true));
    assert_eq!(loaded.at(9).rounds_by_slot, Some(true));
    assert_eq!(loaded.at(12).rounds_by_slot, Some(true));
}

/// `config.md`, the key `finality.roundsBySlot`: the switch to rounds by slot is one way. An entry
/// that sets it to `false` after an earlier entry set it to `true` is refused at load, whatever
/// lies between, with its own code.
#[test]
fn the_rounds_by_slot_switch_does_not_go_back() {
    for list in [
        json!([{"height": 1, "finality.roundsBySlot": true},
               {"height": 5, "finality.roundsBySlot": false}]),
        json!([{"height": 1},
               {"height": 5, "finality.roundsBySlot": true},
               {"height": 9, "protocolVersion": 2},
               {"height": 12, "finality.roundsBySlot": false}]),
    ] {
        let error = Milestones::load(&json!({"milestones": list}).to_string(), Hrp::Tice)
            .expect_err("refused");
        assert_eq!(error.code, ConfigCode::RoundsBySlotReverted);
        assert_eq!(error.code(), "rounds_by_slot_reverted");
    }
}

/// `config.md`, the key `finality.roundsBySlot`: in a file whose rounds are by slot the round
/// length is the first entry's `activeValidators`, so an entry with another value is refused with
/// its own code, wherever the switch stands in the file (before, at or after the entry) and also
/// when the first entry sets none (a round length of 1). The same value again is accepted.
#[test]
fn a_file_by_slot_refuses_an_active_validators_other_than_the_firsts() {
    for list in [
        json!([{"height": 1, "activeValidators": 4, "finality.roundsBySlot": true},
               {"height": 5, "activeValidators": 5}]),
        json!([{"height": 1, "activeValidators": 4},
               {"height": 5, "activeValidators": 5},
               {"height": 9, "finality.roundsBySlot": true}]),
        json!([{"height": 1, "activeValidators": 4},
               {"height": 5, "finality.roundsBySlot": true},
               {"height": 9, "activeValidators": 3}]),
        json!([{"height": 1, "finality.roundsBySlot": true},
               {"height": 5, "activeValidators": 4}]),
    ] {
        let error = Milestones::load(&json!({"milestones": list}).to_string(), Hrp::Tice)
            .expect_err("refused");
        assert_eq!(error.code, ConfigCode::ActiveValidatorsChanged, "{list}");
        assert_eq!(error.code(), "active_validators_changed");
    }
    let same = json!({"milestones": [
        {"height": 1, "activeValidators": 4, "finality.roundsBySlot": true},
        {"height": 5, "activeValidators": 4},
    ]});
    let loaded = Milestones::load(&same.to_string(), Hrp::Tice).expect("loads");
    assert_eq!(loaded.seats(), 4);
}

/// `config.md`, the key `finality.roundsBySlot`: in a file whose rounds are by slot the block time
/// is the first entry's `blockTime`, so an entry with another value is refused with its own code,
/// wherever the switch stands in the file, and also when the first entry sets none. The same
/// value again is accepted.
#[test]
fn a_file_by_slot_refuses_a_block_time_other_than_the_firsts() {
    for list in [
        json!([{"height": 1, "blockTime": 8, "finality.roundsBySlot": true},
               {"height": 5, "blockTime": 6}]),
        json!([{"height": 1, "blockTime": 8},
               {"height": 5, "blockTime": 6},
               {"height": 9, "finality.roundsBySlot": true}]),
        json!([{"height": 1, "blockTime": 8},
               {"height": 5, "finality.roundsBySlot": true},
               {"height": 9, "blockTime": 10}]),
        json!([{"height": 1, "finality.roundsBySlot": true},
               {"height": 5, "blockTime": 8}]),
    ] {
        let error = Milestones::load(&json!({"milestones": list}).to_string(), Hrp::Tice)
            .expect_err("refused");
        assert_eq!(error.code, ConfigCode::BlockTimeChanged, "{list}");
        assert_eq!(error.code(), "block_time_changed");
    }
    let same = json!({"milestones": [
        {"height": 1, "blockTime": 8, "finality.roundsBySlot": true},
        {"height": 5, "blockTime": 8},
    ]});
    Milestones::load(&same.to_string(), Hrp::Tice).expect("loads");
}

/// The previous release's files still load: with no entry setting `finality.roundsBySlot` to
/// `true` a changing `blockTime` is accepted exactly as before, also next to a `false` switch.
#[test]
fn a_file_by_height_keeps_accepting_a_changing_block_time() {
    for list in [
        json!([{"height": 1, "blockTime": 8},
               {"height": 9, "blockTime": 6}]),
        json!([{"height": 1, "blockTime": 8, "finality.roundsBySlot": false},
               {"height": 9, "blockTime": 6}]),
        json!([{"height": 1},
               {"height": 9, "blockTime": 10}]),
    ] {
        let loaded =
            Milestones::load(&json!({"milestones": list}).to_string(), Hrp::Tice).expect("loads");
        assert_eq!(
            loaded.at(9).block_time,
            list[1]["blockTime"]
                .as_u64()
                .map(|n| u16::try_from(n).unwrap())
        );
    }
}

/// `blocks.md`: `activeValidators` is fixed from height 1 and no milestone changes it. A file by
/// height that sets another value in a later entry is refused as a file by slot is: the round
/// length would stay the first entry's while the seats, the producer, the resignation guard and
/// the key enactment read the later one. The same value again still loads.
#[test]
fn a_file_by_height_refuses_an_active_validators_other_than_the_firsts() {
    for list in [
        json!([{"height": 1, "activeValidators": 53},
               {"height": 54, "activeValidators": 10}]),
        json!([{"height": 1, "activeValidators": 10},
               {"height": 54, "activeValidators": 53}]),
        json!([{"height": 1, "activeValidators": 4, "finality.roundsBySlot": false},
               {"height": 9, "activeValidators": 6}]),
    ] {
        let error = Milestones::load(&json!({"milestones": list}).to_string(), Hrp::Tice)
            .expect_err("refused");
        assert_eq!(error.code, ConfigCode::ActiveValidatorsChanged, "{list}");
    }
    let same = json!({"milestones": [
        {"height": 1, "activeValidators": 4},
        {"height": 9, "activeValidators": 4},
    ]});
    let loaded = Milestones::load(&same.to_string(), Hrp::Tice).expect("loads");
    assert_eq!(loaded.seats(), 4);
}

/// A file of the previous release that changes `activeValidators` no longer loads, also when
/// its first entry sets none (a round length of 1) and next to a `false` switch.
#[test]
fn a_file_by_height_no_longer_accepts_a_changing_active_validators() {
    for list in [
        json!([{"height": 1, "activeValidators": 4},
               {"height": 9, "activeValidators": 6}]),
        json!([{"height": 1},
               {"height": 9, "activeValidators": 53}]),
    ] {
        let error = Milestones::load(&json!({"milestones": list}).to_string(), Hrp::Tice)
            .expect_err("refused");
        assert_eq!(error.code(), "active_validators_changed", "{list}");
    }
}

/// `config.md`, the key `finality.roundsBySlot`: a switch is a boolean and never an integer or a
/// text, whatever it spells.
#[test]
fn the_rounds_by_slot_switch_is_a_boolean_only() {
    for value in [json!(1), json!(0), json!("true"), json!(1.5)] {
        let list = json!({"milestones": [{"height": 1, "finality.roundsBySlot": value}]});
        let error = Milestones::load(&list.to_string(), Hrp::Tice).expect_err("refused");
        assert_eq!(error.code, ConfigCode::BadValue, "{value}");
    }
}

/// The key is consensus scope, so it is part of the entry's fingerprint: with the switch on, with it
/// off and without it the three fingerprints differ, and they equal those of the Python reference
/// (`tools/idref`, `config.fingerprint`) for the same entries.
#[test]
fn the_rounds_by_slot_switch_is_part_of_the_fingerprint_of_its_entry() {
    let fingerprint_of = |entry: Value| {
        let loaded = Milestones::load(&json!({"milestones": [entry]}).to_string(), Hrp::Tice)
            .expect("loads");
        hex::encode(&loaded.entries().first().expect("an entry").fingerprint)
    };
    let without = fingerprint_of(json!({"height": 1}));
    let on = fingerprint_of(json!({"height": 1, "finality.roundsBySlot": true}));
    let off = fingerprint_of(json!({"height": 1, "finality.roundsBySlot": false}));
    assert_eq!(
        without,
        "9b1c62640cff3b2404a47eeb93392d17c0145ef8bbea5f9f7d8350cc370aaf6e"
    );
    assert_eq!(
        on,
        "1bc5379f8ed372049c2f35b3c17d403ceb9336dcd52f3d27ceb21b403296db71"
    );
    assert_eq!(
        off,
        "a1ae4b8981759f4273491575c07525e751715401a86567b260dc49fe646b3c63"
    );
}

/// `config.md`, the key `finality.fieldsFrom`: a boolean switch of the finality release, read,
/// merged by replacement and carried to the later entries like any switch. The header's finality
/// fields are lifted exactly where the merged value is `true`.
#[test]
fn the_fields_from_switch_is_read_and_merged_like_any_switch() {
    let list = json!({"milestones": [
        {"height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": true},
        {"height": 5, "finality.fieldsFrom": true},
        {"height": 9, "protocolVersion": 2},
    ]});
    let loaded = Milestones::load(&list.to_string(), Hrp::Tice).expect("loads");
    assert_eq!(loaded.at(1).fields_from, Some(true));
    assert!(loaded.at(1).lifts_finality_fields());
    assert_eq!(loaded.at(5).fields_from, Some(true));
    assert!(loaded.at(5).lifts_finality_fields());
    assert!(loaded.at(12).lifts_finality_fields());
    let off = json!({"milestones": [
        {"height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": false},
        {"height": 5, "protocolVersion": 2},
    ]});
    let off = Milestones::load(&off.to_string(), Hrp::Tice).expect("loads");
    assert_eq!(off.at(4).fields_from, Some(false));
    assert!(!off.at(4).lifts_finality_fields());
    assert!(!off.at(12).lifts_finality_fields());
    let without = Milestones::load(
        &json!({"milestones": [{"height": 1}]}).to_string(),
        Hrp::Tice,
    )
    .expect("loads");
    assert_eq!(without.at(1).fields_from, None);
    assert!(!without.at(1).lifts_finality_fields());
}

/// `config.md`, the key `finality.fieldsFrom`: a switch is a boolean and never an integer or a
/// text, whatever it spells.
#[test]
fn the_fields_from_switch_is_a_boolean_only() {
    for value in [json!(1), json!(0), json!("true"), json!(1.5)] {
        let list = json!({"milestones": [{"height": 1, "finality.fieldsFrom": value}]});
        let error = Milestones::load(&list.to_string(), Hrp::Tice).expect_err("refused");
        assert_eq!(error.code, ConfigCode::BadValue, "{value}");
    }
}

/// The key is consensus scope, so it is part of the entry's fingerprint: with the switch on, with
/// it off and without it the three fingerprints differ, and they equal those of the Python
/// reference (`tools/idref`, `config.fingerprint`) for the same entries. The switch is on only
/// together with rounds by slot (the file rules of the key), so the entry with it on is compared
/// with the same entry without it as well.
#[test]
fn the_fields_from_switch_is_part_of_the_fingerprint_of_its_entry() {
    let fingerprint_of = |entry: Value| {
        let loaded = Milestones::load(&json!({"milestones": [entry]}).to_string(), Hrp::Tice)
            .expect("loads");
        hex::encode(&loaded.entries().first().expect("an entry").fingerprint)
    };
    assert_eq!(
        fingerprint_of(json!({"height": 1})),
        "9b1c62640cff3b2404a47eeb93392d17c0145ef8bbea5f9f7d8350cc370aaf6e"
    );
    assert_eq!(
        fingerprint_of(json!({"height": 1, "finality.roundsBySlot": true})),
        "1bc5379f8ed372049c2f35b3c17d403ceb9336dcd52f3d27ceb21b403296db71"
    );
    assert_eq!(
        fingerprint_of(
            json!({"height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": true})
        ),
        "f388b9ecc9e34fcebb6398714b955c3386cbbb8c9a0e62fad17495129291c05c"
    );
    assert_eq!(
        fingerprint_of(json!({"height": 1, "finality.fieldsFrom": false})),
        "5733e468d781131144f5130aa9ca1d143279dd71a9ce90fb1884a631343c6519"
    );
}

/// Load `entries` as a milestone file and return the refusal code, or `None` when it loads.
fn verdict(entries: &Value) -> Option<ConfigCode> {
    Milestones::load(&json!({"milestones": entries}).to_string(), Hrp::Tice)
        .err()
        .map(|error| error.code)
}

/// `config.md`, the key `finality.fieldsFrom`: the switch goes one way. An entry that sets it to
/// `false` after an earlier entry set it to `true` is refused at load with its own code, whatever
/// lies between; the same value again, and `false` after `false`, are accepted.
#[test]
fn the_fields_from_switch_does_not_go_back() {
    for list in [
        json!([{"height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": true},
               {"height": 5, "finality.fieldsFrom": false}]),
        json!([{"height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": true},
               {"height": 5, "protocolVersion": 2},
               {"height": 9, "finality.fieldsFrom": true},
               {"height": 12, "finality.fieldsFrom": false}]),
    ] {
        let error = Milestones::load(&json!({"milestones": list}).to_string(), Hrp::Tice)
            .expect_err("refused");
        assert_eq!(error.code, ConfigCode::FieldsFromReverted, "{list}");
        assert_eq!(error.code(), "fields_from_reverted");
        assert!(error.detail.contains("finality.fieldsFrom"), "{error}");
    }
    for list in [
        json!([{"height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": true},
               {"height": 5, "finality.fieldsFrom": true}]),
        json!([{"height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": false},
               {"height": 5, "finality.fieldsFrom": false}]),
    ] {
        assert_eq!(verdict(&list), None, "{list}");
    }
}

/// `config.md`, the key `finality.fieldsFrom`: in a file whose rounds are by slot the switch is
/// turned on only by the first entry. A later entry that turns it on is refused with its own code,
/// also when that entry is the one that switches the rounds to slots, and also when the switch to
/// slots comes after it. The first entry turning it on, a later entry setting it to `true` again,
/// and a later `false` while it was never on, are accepted.
#[test]
fn on_a_chain_by_slot_the_fields_from_switch_turns_on_only_in_the_first_entry() {
    for list in [
        json!([{"height": 1, "finality.roundsBySlot": true},
               {"height": 5, "finality.fieldsFrom": true}]),
        json!([{"height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": false},
               {"height": 5, "finality.fieldsFrom": true}]),
        json!([{"height": 1},
               {"height": 5, "finality.roundsBySlot": true, "finality.fieldsFrom": true}]),
        json!([{"height": 1},
               {"height": 5, "finality.fieldsFrom": true},
               {"height": 9, "finality.roundsBySlot": true}]),
    ] {
        let error = Milestones::load(&json!({"milestones": list}).to_string(), Hrp::Tice)
            .expect_err("refused");
        assert_eq!(error.code, ConfigCode::FieldsFromNotAtStart, "{list}");
        assert_eq!(error.code(), "fields_from_not_at_start");
        assert!(error.detail.contains("finality.fieldsFrom"), "{error}");
    }
    for list in [
        json!([{"height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": true}]),
        json!([{"height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": true},
               {"height": 5, "finality.fieldsFrom": true}]),
        json!([{"height": 1, "finality.roundsBySlot": true},
               {"height": 5, "finality.fieldsFrom": false}]),
    ] {
        assert_eq!(verdict(&list), None, "{list}");
    }
}

/// `config.md`, the key `finality.fieldsFrom`: an entry that sets the switch to `true` needs
/// `finality.roundsBySlot` set to `true` in force at that entry (its own value, or the last
/// earlier entry's), so the lift by height cannot arise. Without it, with it `false`, and with it
/// only from a later entry, the file is refused with its own code; `false` needs nothing.
#[test]
fn the_fields_from_switch_needs_rounds_by_slot_in_force() {
    for list in [
        json!([{"height": 1, "finality.fieldsFrom": true}]),
        json!([{"height": 1, "finality.roundsBySlot": false, "finality.fieldsFrom": true}]),
        json!([{"height": 1, "finality.fieldsFrom": true},
               {"height": 5, "finality.roundsBySlot": true}]),
        json!([{"height": 1, "finality.fieldsFrom": false},
               {"height": 5, "finality.fieldsFrom": true}]),
    ] {
        let error = Milestones::load(&json!({"milestones": list}).to_string(), Hrp::Tice)
            .expect_err("refused");
        assert_eq!(
            error.code,
            ConfigCode::FieldsFromWithoutSlotRounds,
            "{list}"
        );
        assert_eq!(error.code(), "fields_from_without_slot_rounds");
        assert!(error.detail.contains("finality.fieldsFrom"), "{error}");
    }
    for list in [
        json!([{"height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": true}]),
        json!([{"height": 1, "finality.fieldsFrom": false}]),
        json!([{"height": 1, "finality.roundsBySlot": false, "finality.fieldsFrom": false},
               {"height": 5, "protocolVersion": 2}]),
    ] {
        assert_eq!(verdict(&list), None, "{list}");
    }
}

/// The refusals of the three rules name the key and the entry, in the same text as the reference
/// (`tools/idref`, `test_the_fields_from_refusals_name_the_key_and_the_entry`).
#[test]
fn the_fields_from_refusals_name_the_key_and_the_entry() {
    for (list, want) in [
        (
            json!([{"height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": true},
                   {"height": 5, "finality.fieldsFrom": false}]),
            "fields_from_reverted: finality.fieldsFrom at height 5",
        ),
        (
            json!([{"height": 1, "finality.roundsBySlot": true},
                   {"height": 7, "finality.fieldsFrom": true}]),
            "fields_from_not_at_start: finality.fieldsFrom at height 7",
        ),
        (
            json!([{"height": 1, "finality.fieldsFrom": true}]),
            "fields_from_without_slot_rounds: finality.fieldsFrom at height 1",
        ),
    ] {
        let error = Milestones::load(&json!({"milestones": list}).to_string(), Hrp::Tice)
            .expect_err("refused");
        assert_eq!(error.to_string(), want);
    }
}

/// `config.md`: the three rules of `finality.fieldsFrom` come after the rules of rounds by slot
/// and are judged in their order: one way, then the first entry only, then rounds by slot in
/// force.
#[test]
fn the_rules_of_the_fields_from_switch_are_judged_in_their_order() {
    // The rounds are switched back and the fields switch is in a later entry: rounds first.
    let list = json!([{"height": 1, "finality.roundsBySlot": true},
                      {"height": 5, "finality.roundsBySlot": false, "finality.fieldsFrom": true}]);
    assert_eq!(verdict(&list), Some(ConfigCode::RoundsBySlotReverted));
    // On without rounds by slot, then off: one way first.
    let list = json!([{"height": 1, "finality.fieldsFrom": true},
                      {"height": 5, "finality.fieldsFrom": false}]);
    assert_eq!(verdict(&list), Some(ConfigCode::FieldsFromReverted));
    // On in a later entry of a file by slot, before the switch to slots: the first entry only
    // comes before rounds by slot in force.
    let list = json!([{"height": 1},
                      {"height": 5, "finality.fieldsFrom": true},
                      {"height": 9, "finality.roundsBySlot": true}]);
    assert_eq!(verdict(&list), Some(ConfigCode::FieldsFromNotAtStart));
}

// ---- the migration drill's test key and header version (feature `migration-drill`) ------------------

/// A two-entry file: the second entry activates `versions` and, when `migrate`, the drill key.
fn drill_file(versions: &Value, migrate: Option<bool>) -> String {
    let mut second = json!({"height": 7, "block.headerVersions": versions});
    if let Some(on) = migrate {
        second["drill.migration"] = json!(on);
    }
    json!({"milestones": [example_entry(), second]}).to_string()
}

/// Without the feature a release knows neither the test header version nor the test key: both are
/// refused by the loader at the start, with the codes of the specification.
#[cfg(not(feature = "migration-drill"))]
#[test]
fn a_release_without_the_drill_refuses_its_header_version_and_its_key() {
    let refused = |text: String| {
        Milestones::load(&text, Hrp::Tice)
            .err()
            .map(|error| error.code.as_str())
    };
    assert_eq!(
        refused(drill_file(&json!([2]), None)),
        Some("unknown_version")
    );
    assert_eq!(
        refused(drill_file(&json!([1, 2]), None)),
        Some("unknown_version")
    );
    assert_eq!(
        refused(drill_file(&json!([1]), Some(true))),
        Some("unknown_key")
    );
    assert_eq!(refused(drill_file(&json!([1]), None)), None);
}

/// The same description of a release, one that has a layout for version 1 only, answers the same
/// in a build that has the test layout: the list that names version 2 is the loader's refusal.
#[cfg(feature = "migration-drill")]
#[test]
fn a_release_that_lays_out_version_one_only_refuses_a_list_naming_version_two() {
    let list = json!([2]);
    let only_one = config::versions_in(&list, "block.headerVersions", &[1]).unwrap_err();
    assert_eq!(only_one.code.as_str(), "unknown_version");
    assert_eq!(
        config::versions_in(&json!([1]), "block.headerVersions", &[1]).unwrap(),
        vec![1]
    );
    // The transaction formats never get a second version from the drill.
    let formats = Milestones::load(
        &json!({"milestones": [example_entry(), {"height": 7, "transaction.formats": [2]}]})
            .to_string(),
        Hrp::Tice,
    );
    assert_eq!(
        formats.err().map(|e| e.code.as_str()),
        Some("unknown_version")
    );
}

#[cfg(feature = "migration-drill")]
#[test]
fn the_drill_build_loads_the_test_version_and_the_test_key_and_fingerprints_them() {
    let loaded = Milestones::load(&drill_file(&json!([2]), Some(true)), Hrp::Tice).unwrap();
    let plain = Milestones::load(&drill_file(&json!([2]), None), Hrp::Tice).unwrap();
    // Heights 1 and 7 with one seat: both entries take effect at their own height.
    assert_eq!(loaded.at(6).header_versions, Some(vec![1]));
    assert_eq!(loaded.at(7).header_versions, Some(vec![2]));
    assert!(loaded.at(7).starts_drill_migration());
    assert!(!loaded.at(6).starts_drill_migration());
    assert!(!plain.at(7).starts_drill_migration());
    // The key is consensus scope: it is part of the entry's fingerprint.
    let (a, b) = (loaded.entries(), plain.entries());
    assert_eq!(a[0].fingerprint, b[0].fingerprint);
    assert_ne!(a[1].fingerprint, b[1].fingerprint);
    // A later entry that does not name the key does not start the migration again, though the
    // merged value stays set.
    let text = json!({"milestones": [
        example_entry(),
        {"height": 7, "block.headerVersions": [2], "drill.migration": true},
        {"height": 11, "block.maxTransactions": 100},
    ]})
    .to_string();
    let three = Milestones::load(&text, Hrp::Tice).unwrap();
    assert_eq!(three.at(11).drill_migration, Some(true));
    assert!(!three.at(11).starts_drill_migration());
    assert!(three.at(7).starts_drill_migration());
    // Two entries that take effect at one block (three seats: heights 5 and 6 both start at 7):
    // the migration starts there though the entry `at` answers for does not set the key.
    let mut first = example_entry();
    first["activeValidators"] = json!(3);
    let shared = json!({"milestones": [
        first,
        {"height": 5, "drill.migration": true},
        {"height": 6, "block.maxTransactions": 100},
    ]})
    .to_string();
    let shared = Milestones::load(&shared, Hrp::Tice).unwrap();
    assert_eq!(shared.at(7).effective_height(), 7);
    assert!(shared.at(7).starts_drill_migration());
    assert!(!shared.at(6).starts_drill_migration());
    // The height of the latest entry that sets the key itself follows the later entries, which
    // do not set it, and moves on to a later entry that does.
    assert_eq!(shared.at(1).drill_since(), None);
    assert_eq!(shared.all()[1].drill_since(), Some(5));
    assert_eq!(shared.at(7).drill_since(), Some(5));
    assert_eq!(three.at(11).drill_since(), Some(7));
    // The value of the key is a switch.
    let bad =
        json!({"milestones": [example_entry(), {"height": 7, "drill.migration": 1}]}).to_string();
    assert_eq!(
        Milestones::load(&bad, Hrp::Tice)
            .err()
            .map(|e| e.code.as_str()),
        Some("bad_value")
    );
}

/// The seats of the chain are the `activeValidators` of the first entry, 1 when it sets none; a
/// later entry may set the key again only to the same value.
#[test]
fn the_seats_of_the_chain_are_the_first_entries() {
    let seats_of = |list: Value| {
        Milestones::load(&list.to_string(), Hrp::Tice)
            .expect("loads")
            .seats()
    };
    assert_eq!(seats_of(json!({"milestones": [{"height": 1}]})), 1);
    assert_eq!(
        seats_of(json!({"milestones": [{"height": 1, "activeValidators": 6}]})),
        6
    );
    assert_eq!(
        seats_of(json!({"milestones": [
            {"height": 1, "activeValidators": 6},
            {"height": 40, "activeValidators": 6},
        ]})),
        6
    );
}
