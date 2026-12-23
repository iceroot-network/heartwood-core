//! The milestone keys of enforced finality (`docs/spec/config.md`): the switch
//! `finality.rulesFrom` with its three file rules, judged after those of `finality.fieldsFrom`.
//! Every case is a plain milestone file; the answers are those of the reference
//! (`tools/idref`, `config.parse_milestones`).

use serde_json::{Value, json};

use super::config::{Entry, Values, check_transaction_rules, election_milestone};
use super::{FinalityParameters, Hrp, Milestones};
use crate::errors::ConfigCode;

/// Load `entries` as a milestone file and return the refusal code, or `None` when it loads.
fn verdict(entries: &Value) -> Option<ConfigCode> {
    Milestones::load(&json!({"milestones": entries}).to_string(), Hrp::Tice)
        .err()
        .map(|error| error.code)
}

/// Load `entries`, which must load.
fn loaded(entries: &Value) -> Milestones {
    Milestones::load(&json!({"milestones": entries}).to_string(), Hrp::Tice).expect("loads")
}

/// Assert that every file of `refused` is refused with `code` and a detail naming the switch, and
/// that every file of `accepted` loads.
fn judged(code: ConfigCode, refused: &[Value], accepted: &[Value]) {
    for list in refused {
        let error = Milestones::load(&json!({"milestones": list}).to_string(), Hrp::Tice)
            .expect_err("refused");
        assert_eq!(error.code, code, "{list}");
        assert!(error.detail.contains("finality.rulesFrom"), "{error}");
    }
    for list in accepted {
        assert_eq!(verdict(list), None, "{list}");
    }
}

/// The first entry of a chain by slot whose finality fields are lifted, with `more` added.
fn lifted(more: Value) -> Value {
    let mut entry =
        json!({"height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": true});
    if let (Some(entry), Value::Object(more)) = (entry.as_object_mut(), more) {
        entry.extend(more);
    }
    entry
}

/// `config.md`, the key `finality.rulesFrom`: a boolean switch, read and merged by replacement
/// like any switch, and never an integer or a text.
#[test]
fn the_rules_from_switch_is_a_boolean_read_and_merged_like_any_switch() {
    let chain = loaded(&json!([
        lifted(json!({"finality.rulesFrom": true})),
        {"height": 5, "protocolVersion": 2},
        {"height": 9, "finality.rulesFrom": true},
    ]));
    for height in [1, 4, 5, 9, 40] {
        assert_eq!(chain.at(height).rules_from, Some(true), "{height}");
        assert_eq!(chain.at(height).rules_from, Some(true), "{height}");
    }
    let off = loaded(&json!([lifted(json!({"finality.rulesFrom": false}))]));
    assert_eq!(off.at(3).rules_from, Some(false));
    assert!(!off.enforces_finality_rules_at(3));
    let without = loaded(&json!([lifted(json!({}))]));
    assert_eq!(without.at(3).rules_from, None);
    assert!(!without.enforces_finality_rules_at(3));
    for value in [json!(1), json!(0), json!("true"), json!(1.5)] {
        let list = json!([lifted(json!({"finality.rulesFrom": value}))]);
        assert_eq!(verdict(&list), Some(ConfigCode::BadValue), "{value}");
    }
}

/// `config.md`: the switch goes one way. An entry that sets it to `false` after an earlier entry
/// set it to `true` is refused, whatever lies between; the same value again, and `false` after
/// `false`, are accepted.
#[test]
fn the_rules_from_switch_does_not_go_back() {
    judged(
        ConfigCode::RulesFromReverted,
        &[
            json!([lifted(json!({"finality.rulesFrom": true})),
                   {"height": 5, "finality.rulesFrom": false}]),
            json!([lifted(json!({"finality.rulesFrom": true})),
                   {"height": 5, "protocolVersion": 2},
                   {"height": 9, "finality.rulesFrom": true},
                   {"height": 12, "finality.rulesFrom": false}]),
        ],
        &[
            json!([lifted(json!({"finality.rulesFrom": true})),
                   {"height": 5, "finality.rulesFrom": true}]),
            json!([lifted(json!({"finality.rulesFrom": false})),
                   {"height": 5, "finality.rulesFrom": false}]),
        ],
    );
}

/// `config.md`: in a file whose finality fields are lifted only the first entry turns the switch
/// on. A later entry that turns it on is refused, also when it names the lift again and when the
/// first entry set the switch to `false`. The first entry turning it on, a later entry setting it
/// to `true` again, and a later `false` while it was never on, are accepted.
#[test]
fn in_a_lifted_file_the_rules_from_switch_turns_on_only_in_the_first_entry() {
    judged(
        ConfigCode::RulesFromNotAtStart,
        &[
            json!([lifted(json!({})), {"height": 5, "finality.rulesFrom": true}]),
            json!([lifted(json!({"finality.rulesFrom": false})),
                   {"height": 5, "finality.rulesFrom": true}]),
            json!([lifted(json!({})),
                   {"height": 5, "finality.fieldsFrom": true, "finality.rulesFrom": true}]),
        ],
        &[
            json!([lifted(json!({"finality.rulesFrom": true}))]),
            json!([lifted(json!({"finality.rulesFrom": true})),
                   {"height": 5, "finality.rulesFrom": true}]),
            json!([lifted(json!({})), {"height": 5, "finality.rulesFrom": false}]),
        ],
    );
}

/// `config.md`: an entry that sets the switch to `true` needs `finality.fieldsFrom` set to `true`
/// in force at that entry (its own value, or the last earlier entry's). Without it, with it
/// `false`, and in a file that never lifts the fields, the file is refused; `false` needs nothing.
#[test]
fn the_rules_from_switch_needs_the_lifted_fields_in_force() {
    judged(
        ConfigCode::RulesFromWithoutFieldsFrom,
        &[
            json!([{"height": 1, "finality.rulesFrom": true}]),
            json!([{"height": 1, "finality.roundsBySlot": true, "finality.rulesFrom": true}]),
            json!([{"height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": false,
                    "finality.rulesFrom": true}]),
            json!([{"height": 1, "finality.rulesFrom": false},
                   {"height": 5, "finality.rulesFrom": true}]),
            json!([{"height": 1, "finality.roundsBySlot": true},
                   {"height": 5, "finality.rulesFrom": true}]),
        ],
        &[
            json!([lifted(json!({"finality.rulesFrom": true}))]),
            json!([{"height": 1, "finality.rulesFrom": false}]),
            json!([{"height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": false,
                    "finality.rulesFrom": false},
                   {"height": 5, "protocolVersion": 2}]),
        ],
    );
}

/// The refusals of the three rules name the key and the entry, in the same text as the reference
/// (`tools/idref`, `test_the_rules_from_refusals_name_the_key_and_the_entry`).
#[test]
fn the_rules_from_refusals_name_the_key_and_the_entry() {
    for (list, want) in [
        (
            json!([lifted(json!({"finality.rulesFrom": true})),
                   {"height": 5, "finality.rulesFrom": false}]),
            "rules_from_reverted: finality.rulesFrom at height 5",
        ),
        (
            json!([lifted(json!({})), {"height": 7, "finality.rulesFrom": true}]),
            "rules_from_not_at_start: finality.rulesFrom at height 7",
        ),
        (
            json!([{"height": 1, "finality.rulesFrom": true}]),
            "rules_from_without_fields_from: finality.rulesFrom at height 1",
        ),
    ] {
        let error = Milestones::load(&json!({"milestones": list}).to_string(), Hrp::Tice)
            .expect_err("refused");
        assert_eq!(error.to_string(), want);
    }
}

/// `config.md`: the three rules of `finality.rulesFrom` come after the rules of rounds by slot and
/// of `finality.fieldsFrom`, and are judged in their order: one way, then the first entry only,
/// then the lifted fields in force.
#[test]
fn the_rules_of_the_rules_from_switch_are_judged_in_their_order() {
    // The lift is turned on by a later entry of a file by slot: the rules of the lift first.
    let list = json!([{"height": 1, "finality.roundsBySlot": true, "finality.rulesFrom": true},
                      {"height": 5, "finality.fieldsFrom": true}]);
    assert_eq!(verdict(&list), Some(ConfigCode::FieldsFromNotAtStart));
    // On without the lift, then off: one way first.
    let list = json!([{"height": 1, "finality.rulesFrom": true},
                      {"height": 5, "finality.rulesFrom": false}]);
    assert_eq!(verdict(&list), Some(ConfigCode::RulesFromReverted));
    // On in a later entry of a lifted file, then off: one way first.
    let list = json!([lifted(json!({})),
                      {"height": 5, "finality.rulesFrom": true},
                      {"height": 9, "finality.rulesFrom": false}]);
    assert_eq!(verdict(&list), Some(ConfigCode::RulesFromReverted));
}

/// The reader for a block: on a chain whose first entry sets the switch the rules are enforced
/// from the first block above the genesis block, at every later height, whatever the round length
/// and whatever later entries hold; the genesis block (height 1) is judged only by `genesis.md`.
#[test]
fn the_rules_are_enforced_from_the_block_above_the_genesis_block() {
    for seats in [1, 4, 53] {
        let chain = loaded(&json!([
            lifted(json!({"activeValidators": seats, "finality.rulesFrom": true})),
            {"height": 60, "protocolVersion": 2},
            {"height": 200, "finality.rulesFrom": true},
        ]));
        assert!(!chain.enforces_finality_rules_at(0), "{seats}");
        assert!(!chain.enforces_finality_rules_at(1), "{seats}");
        for height in [2, 3, seats + 1, 54, 60, 120, 200, 10_000, u32::MAX] {
            assert!(chain.enforces_finality_rules_at(height), "{seats} {height}");
        }
    }
}

/// On a chain without the switch the rules are enforced nowhere: a chain that lifts the fields
/// without it (the shadow), one that sets it to `false`, one by slot without the lift and one by
/// height.
#[test]
fn without_the_switch_the_rules_are_enforced_at_no_height() {
    for list in [
        json!([lifted(json!({}))]),
        json!([lifted(json!({"finality.rulesFrom": false})),
               {"height": 9, "finality.rulesFrom": false}]),
        json!([{"height": 1, "finality.roundsBySlot": true}]),
        json!([{"height": 1, "activeValidators": 4}, {"height": 9, "activeValidators": 4}]),
    ] {
        let chain = loaded(&list);
        for height in [0, 1, 2, 3, 9, 54, 10_000, u32::MAX] {
            assert!(!chain.enforces_finality_rules_at(height), "{list} {height}");
        }
    }
}

// ---- the five parameter keys of enforced finality ------------------------------------------------

/// The five keys, in the order of the key table.
const PARAMETERS: [&str; 5] = [
    "finality.electionCheckRounds",
    "finality.stallAlertRounds",
    "finality.stallPauseRounds",
    "finality.jailElectionChecks",
    "finality.withheldRounds",
];

/// The first entry of an enforcing chain with `more` added.
fn enforcing(more: Value) -> Value {
    let mut entry = lifted(json!({"finality.rulesFrom": true}));
    if let (Some(entry), Value::Object(more)) = (entry.as_object_mut(), more) {
        entry.extend(more);
    }
    entry
}

/// `{key: value}` as an object.
fn one(key: &str, value: Value) -> Value {
    let mut map = serde_json::Map::new();
    map.insert(key.to_owned(), value);
    Value::Object(map)
}

/// `config.md`: the values when a key is absent are the defaults 24 (the election check), 4 and 24
/// (the stall alert and pause), 8 and 128 (`J` and `R`), on an enforcing chain and on any other.
#[test]
fn an_absent_parameter_reads_as_its_default() {
    let defaults = FinalityParameters {
        election_check_rounds: 24,
        stall_alert_rounds: 4,
        stall_pause_rounds: 24,
        jail_election_checks: 8,
        withheld_rounds: 128,
        inactivity_rounds: None,
    };
    assert_eq!(FinalityParameters::DEFAULT, defaults);
    assert_eq!(FinalityParameters::default(), defaults);
    for list in [
        json!([enforcing(json!({})), {"height": 5, "protocolVersion": 2}]),
        json!([lifted(json!({}))]),
        json!([{"height": 1}]),
    ] {
        assert_eq!(loaded(&list).finality_parameters(), defaults, "{list}");
    }
    let some = loaded(&json!([enforcing(
        json!({"finality.electionCheckRounds": 1, "finality.withheldRounds": 1})
    )]));
    assert_eq!(
        some.finality_parameters(),
        FinalityParameters {
            election_check_rounds: 1,
            withheld_rounds: 1,
            ..defaults
        }
    );
}

/// The values the first entry writes are read, for a gate devnet's reduced values, the public
/// networks' values and the upper bounds of the ranges; the merged values of every entry carry
/// them.
#[test]
fn the_parameters_the_first_entry_writes_are_read() {
    for (written, want) in [
        ([1, 1, 2, 1, 1], [1, 1, 2, 1, 1]),
        ([24, 4, 24, 8, 128], [24, 4, 24, 8, 128]),
        (
            [
                u64::from(u32::MAX),
                u64::from(u32::MAX) - 1,
                u64::from(u32::MAX),
                u64::from(u32::MAX),
                u64::from(u32::MAX),
            ],
            [u32::MAX, u32::MAX - 1, u32::MAX, u32::MAX, u32::MAX],
        ),
    ] {
        let mut more = serde_json::Map::new();
        for (key, value) in PARAMETERS.iter().zip(written) {
            more.insert((*key).to_owned(), json!(value));
        }
        let chain =
            loaded(&json!([enforcing(Value::Object(more)), {"height": 9, "protocolVersion": 2}]));
        let read = chain.finality_parameters();
        assert_eq!(
            [
                read.election_check_rounds,
                read.stall_alert_rounds,
                read.stall_pause_rounds,
                read.jail_election_checks,
                read.withheld_rounds
            ],
            want
        );
        let merged = chain.at(20);
        assert_eq!(merged.election_check_rounds, Some(want[0]));
        assert_eq!(merged.withheld_rounds, Some(want[4]));
    }
}

/// `config.md`: each key is an integer from 1 to 2^32 - 1; zero, a value above the range, a
/// negative or fractional number, a boolean and a text are `bad_value`, naming the key. The other
/// stall threshold is set so that only the range is judged.
#[test]
fn each_parameter_is_an_integer_from_one_to_the_largest_u32() {
    let companion = |key: &str| match key {
        "finality.stallAlertRounds" => json!({"finality.stallPauseRounds": u32::MAX}),
        "finality.stallPauseRounds" => json!({"finality.stallAlertRounds": 1}),
        _ => json!({}),
    };
    let with = |key: &str, value: Value| {
        let mut entry = enforcing(companion(key));
        entry[key] = value;
        json!([entry])
    };
    for key in PARAMETERS {
        for value in [
            json!(0),
            json!(4_294_967_296_u64),
            json!(-1),
            json!(1.5),
            json!(true),
            json!("24"),
        ] {
            let error = Milestones::load(
                &json!({"milestones": with(key, value.clone())}).to_string(),
                Hrp::Tice,
            )
            .expect_err("refused");
            assert_eq!(error.code, ConfigCode::BadValue, "{key} {value}");
            assert!(error.detail.contains(key), "{error}");
        }
        let lowest = if key == "finality.stallPauseRounds" {
            2
        } else {
            1
        };
        assert_eq!(verdict(&with(key, json!(lowest))), None, "{key}");
        let highest = if key == "finality.stallAlertRounds" {
            u32::MAX - 1
        } else {
            u32::MAX
        };
        assert_eq!(verdict(&with(key, json!(highest))), None, "{key}");
    }
}

/// `config.md`: the stall alert is below the pause (`bad_value` otherwise). A threshold the entry
/// does not write is judged at its default (4 for the alert, 24 for the pause).
#[test]
fn the_stall_alert_is_below_the_stall_pause() {
    let stall = |alert: Option<u32>, pause: Option<u32>| {
        let mut entry = enforcing(json!({}));
        if let Some(alert) = alert {
            entry["finality.stallAlertRounds"] = json!(alert);
        }
        if let Some(pause) = pause {
            entry["finality.stallPauseRounds"] = json!(pause);
        }
        json!([entry])
    };
    for (alert, pause) in [
        (Some(24), None),
        (Some(25), None),
        (None, Some(4)),
        (None, Some(3)),
        (Some(5), Some(5)),
        (Some(6), Some(5)),
        (Some(u32::MAX), Some(u32::MAX)),
    ] {
        let error = Milestones::load(
            &json!({"milestones": stall(alert, pause)}).to_string(),
            Hrp::Tice,
        )
        .expect_err("refused");
        assert_eq!(error.code, ConfigCode::BadValue, "{alert:?} {pause:?}");
        assert_eq!(
            error.to_string(),
            "bad_value: finality.stallAlertRounds: below finality.stallPauseRounds"
        );
    }
    for (alert, pause) in [
        (Some(23), None),
        (None, Some(5)),
        (Some(1), Some(2)),
        (Some(4), Some(24)),
        (Some(u32::MAX - 1), Some(u32::MAX)),
    ] {
        assert_eq!(verdict(&stall(alert, pause)), None, "{alert:?} {pause:?}");
    }
}

/// `config.md`: an entry other than the first that sets one of the five keys is refused, also with
/// the value the first entry wrote; the same file with the key in the first entry only loads.
#[test]
fn a_parameter_is_set_only_by_the_first_entry() {
    for key in PARAMETERS {
        let value = if key == "finality.stallPauseRounds" {
            30
        } else {
            2
        };
        for list in [
            json!([enforcing(json!({})), one_at(5, key, value)]),
            json!([enforcing(one(key, json!(value))), one_at(5, key, value)]),
            json!([enforcing(json!({})), {"height": 5, "protocolVersion": 2}, one_at(9, key, value)]),
        ] {
            assert_eq!(
                verdict(&list),
                Some(ConfigCode::FinalityParameterNotAtStart),
                "{list}"
            );
        }
        let list = json!([enforcing(one(key, json!(value))), {"height": 5, "protocolVersion": 2}]);
        assert_eq!(verdict(&list), None, "{list}");
    }
}

/// `{"height": height, key: value}`.
fn one_at(height: u32, key: &str, value: u32) -> Value {
    let mut entry = one(key, json!(value));
    entry["height"] = json!(height);
    entry
}

/// `config.md`: a first entry that sets one of the five keys without setting `finality.rulesFrom`
/// to `true` is refused: on a chain by height, on a chain by slot, on a lifted chain without the
/// switch and with the switch `false`. With the switch `true` the same entry loads.
#[test]
fn a_parameter_needs_the_rules_switch_in_the_first_entry() {
    for key in PARAMETERS {
        let value = json!(if key == "finality.stallPauseRounds" {
            30
        } else {
            2
        });
        let with = |mut entry: Value| {
            entry[key] = value.clone();
            json!([entry])
        };
        for list in [
            with(json!({"height": 1})),
            with(json!({"height": 1, "finality.roundsBySlot": true})),
            with(lifted(json!({}))),
            with(lifted(json!({"finality.rulesFrom": false}))),
        ] {
            assert_eq!(
                verdict(&list),
                Some(ConfigCode::FinalityParameterWithoutRules),
                "{list}"
            );
        }
        assert_eq!(verdict(&with(enforcing(json!({})))), None, "{key}");
    }
}

/// The refusals name the key (the first of the table the entry sets) and the entry, in the same
/// text as the reference (`tools/idref`, `test_the_parameter_refusals_name_the_key_and_the_entry`).
#[test]
fn the_parameter_refusals_name_the_key_and_the_entry() {
    for (list, want) in [
        (
            json!([enforcing(json!({})),
                   {"height": 5, "finality.withheldRounds": 2, "finality.jailElectionChecks": 2}]),
            "finality_parameter_not_at_start: finality.jailElectionChecks at height 5",
        ),
        (
            json!([lifted(
                json!({"finality.withheldRounds": 2, "finality.electionCheckRounds": 1})
            )]),
            "finality_parameter_without_rules: finality.electionCheckRounds at height 1",
        ),
    ] {
        let error = Milestones::load(&json!({"milestones": list}).to_string(), Hrp::Tice)
            .expect_err("refused");
        assert_eq!(error.to_string(), want);
    }
}

/// `config.md`: the values are judged with the entry, before every file rule (the stall thresholds
/// against those in force at the entry); the rules of the parameters come after the three rules of
/// `finality.rulesFrom`, the later entries' first.
#[test]
fn the_rules_of_the_parameters_are_judged_in_their_order() {
    // A later entry's alert at or above the pause in force (the default 24): the value first.
    let list = json!([enforcing(json!({})), {"height": 5, "finality.stallAlertRounds": 30}]);
    assert_eq!(verdict(&list), Some(ConfigCode::BadValue));
    // The same alert below the pause the first entry wrote: only the file rule refuses it.
    let list = json!([enforcing(json!({"finality.stallPauseRounds": 100})),
                      {"height": 5, "finality.stallAlertRounds": 30}]);
    assert_eq!(
        verdict(&list),
        Some(ConfigCode::FinalityParameterNotAtStart)
    );
    // A later pause at or below the alert the first entry wrote: the value first.
    let list = json!([enforcing(json!({"finality.stallAlertRounds": 20})),
                      {"height": 5, "finality.stallPauseRounds": 10}]);
    assert_eq!(verdict(&list), Some(ConfigCode::BadValue));
    // The rules switch without the lift, with a parameter: the rules of the switch first.
    let list =
        json!([{"height": 1, "finality.rulesFrom": true, "finality.electionCheckRounds": 1}]);
    assert_eq!(verdict(&list), Some(ConfigCode::RulesFromWithoutFieldsFrom));
    let list = json!([enforcing(json!({})),
                      {"height": 5, "finality.rulesFrom": false, "finality.electionCheckRounds": 1}]);
    assert_eq!(verdict(&list), Some(ConfigCode::RulesFromReverted));
    // A parameter in the first entry without the switch and another in a later entry: the later
    // entry's refusal first.
    let list = json!([lifted(json!({"finality.electionCheckRounds": 1})),
                      {"height": 5, "finality.electionCheckRounds": 1}]);
    assert_eq!(
        verdict(&list),
        Some(ConfigCode::FinalityParameterNotAtStart)
    );
}

// ---- the fingerprint and byte identity ----------------------------------------------------------

/// The entry of the worked example in `config.md` (one seat, devnet limits, one donation) with
/// `more` added.
fn example_with(more: Value) -> Value {
    let donation = super::address_text::text(
        &std::array::from_fn(|i| 0x60 + u8::try_from(i).expect("small")),
        Hrp::Tice,
    );
    let mut entry = json!({
        "height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1],
        "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
        "block.maxPayload": 4_194_304, "block.maxTransactionBytes": 32768,
        "dynamicFees.minFee": "31250000000000",
        "donations": [{"address": donation, "basisPoints": 500}],
    });
    if let (Some(entry), Value::Object(more)) = (entry.as_object_mut(), more) {
        entry.extend(more);
    }
    entry
}

/// The canonical JSON length and the fingerprint (hex) of a one-entry file.
fn canonical_of(entry: &Value) -> (usize, String) {
    let chain = loaded(&json!([entry]));
    let first = chain.entries().first().expect("an entry");
    let Value::Object(map) = entry else {
        panic!("an object")
    };
    let length = super::config::canonical_text(map, &first.values).len();
    (
        length,
        heartwood_primitives::hex::encode(&first.fingerprint),
    )
}

/// The keys are consensus scope, so they enter the canonical JSON of the entry that sets them
/// (`config.md`, Fingerprint). The two worked values of the enforcement form: the published example
/// with the lift (416 bytes) and with the lift and the rules switch (442 bytes); the published
/// example itself is unchanged. The values agree with the reference (`tools/idref`,
/// `test_the_worked_values_of_the_enforcement_form`).
#[test]
fn the_worked_fingerprints_of_the_enforcement_form() {
    assert_eq!(
        canonical_of(&example_with(json!({}))),
        (
            360,
            "7417052ba07ce4d1357658b20ecb31213c400653b1a589023f422e5e21738d3f".to_owned()
        )
    );
    let lift = json!({"finality.roundsBySlot": true, "finality.fieldsFrom": true});
    assert_eq!(
        canonical_of(&example_with(lift)),
        (
            416,
            "e6c1611172059eaa14516e33265e35f56b02190a3a01f5f08a73f253ed243589".to_owned()
        )
    );
    let rules = json!({"finality.roundsBySlot": true, "finality.fieldsFrom": true,
                       "finality.rulesFrom": true});
    assert_eq!(
        canonical_of(&example_with(rules)),
        (
            442,
            "6422c24be463bb6ef6d1a9c132e67207a606139a429cf5dc97261ce4aa8c06c7".to_owned()
        )
    );
}

/// A network that writes the parameter keys has them in its fingerprint, as written: the public
/// networks' values and a gate devnet's reduced values give two values, each agreed with the
/// reference, and both differ from the entry without them although the public values equal the
/// defaults.
#[test]
fn the_parameter_keys_enter_the_fingerprint_as_written() {
    let with = |values: [u32; 5]| {
        let mut more = serde_json::Map::new();
        for (key, value) in PARAMETERS.iter().zip(values) {
            more.insert((*key).to_owned(), json!(value));
        }
        for key in [
            "finality.roundsBySlot",
            "finality.fieldsFrom",
            "finality.rulesFrom",
        ] {
            more.insert(key.to_owned(), json!(true));
        }
        canonical_of(&example_with(Value::Object(more)))
    };
    assert_eq!(
        with([24, 4, 24, 8, 128]),
        (
            599,
            "2b2eaf6b9773e976164905353acedb74dbb19e6b89590ad4c04c9b564b6ba884".to_owned()
        )
    );
    assert_eq!(
        with([1, 1, 2, 1, 1]),
        (
            595,
            "93265c054b55be483173ade8660216f2d25b94cb0b0248aa8a4abb04f1e2f412".to_owned()
        )
    );
}

/// Byte identity: a file without the new keys loads to values that hold none of them, reads the
/// rules as enforced nowhere and the parameters at their defaults, and its entries keep the
/// fingerprints pinned before the keys existed (the worked example of `config.md`, and the four
/// entries pinned by the tests of `finality.roundsBySlot` and `finality.fieldsFrom`).
#[test]
fn a_file_without_the_new_keys_is_byte_identical() {
    for (entry, pinned) in [
        (
            example_with(json!({})),
            "7417052ba07ce4d1357658b20ecb31213c400653b1a589023f422e5e21738d3f",
        ),
        (
            json!({"height": 1}),
            "9b1c62640cff3b2404a47eeb93392d17c0145ef8bbea5f9f7d8350cc370aaf6e",
        ),
        (
            json!({"height": 1, "finality.roundsBySlot": true}),
            "1bc5379f8ed372049c2f35b3c17d403ceb9336dcd52f3d27ceb21b403296db71",
        ),
        (
            lifted(json!({})),
            "f388b9ecc9e34fcebb6398714b955c3386cbbb8c9a0e62fad17495129291c05c",
        ),
        (
            json!({"height": 1, "finality.fieldsFrom": false}),
            "5733e468d781131144f5130aa9ca1d143279dd71a9ce90fb1884a631343c6519",
        ),
    ] {
        assert_eq!(canonical_of(&entry).1, pinned, "{entry}");
        let chain = loaded(&json!([entry, {"height": 9, "protocolVersion": 2}]));
        for params in chain.all() {
            assert_eq!(params.rules_from, None);
            assert_eq!(params.election_check_rounds, None);
            assert_eq!(params.stall_alert_rounds, None);
            assert_eq!(params.stall_pause_rounds, None);
            assert_eq!(params.jail_election_checks, None);
            assert_eq!(params.withheld_rounds, None);
            assert_eq!(params.inactivity_rounds, None);
        }
        assert!(!chain.enforces_finality_rules_at(2));
        assert_eq!(chain.finality_parameters(), FinalityParameters::DEFAULT);
    }
}

#[test]
fn scheduled_election_pins_consensus_and_both_network_settings() {
    let height = super::config::ELECTION_MILESTONE_HEIGHT.unwrap();
    assert_eq!(height, 36_000);
    let entry = election_milestone(height);
    assert_eq!(entry["protocolVersion"], 3);
    assert_eq!(entry["p2p.minimumVersions"], json!([">=0.2.0"]));
    let chain = loaded(&json!([enforcing(json!({})), entry]));
    assert_eq!(
        heartwood_primitives::hex::encode(&chain.entries()[1].fingerprint),
        "5868ce3a5bce6b4bb7071346ccd6e4715403e3fe287c7a979d2fe5982a95b572"
    );
}

#[test]
fn election_milestone_takes_all_three_settings_together_and_preserves_others() {
    let first = enforcing(json!({"finality.stallAlertRounds": 3, "finality.withheldRounds": 100}));
    let election = election_milestone(7);
    assert_eq!(election["protocolVersion"], 3);
    assert_eq!(election["p2p.minimumVersions"], json!([">=0.2.0"]));
    let chain = loaded(&json!([first, election, {"height": 9, "feeBasisPoints": 8000}]));
    let old = chain.finality_parameters();
    assert_eq!(
        old,
        FinalityParameters {
            stall_alert_rounds: 3,
            withheld_rounds: 100,
            ..FinalityParameters::DEFAULT
        }
    );
    let active = FinalityParameters {
        election_check_rounds: 3,
        jail_election_checks: 68,
        inactivity_rounds: Some(24),
        ..old
    };
    assert_eq!(FinalityParameters::of(chain.at(6)), old);
    assert_eq!(FinalityParameters::of(chain.at(7)), active);
    assert_eq!(FinalityParameters::of(chain.at(9)), active);
    assert_eq!(
        heartwood_primitives::hex::encode(&chain.entries()[1].fingerprint),
        "392fb7fcfb56eee020a83ba004afead991e60b622acc1c8d1e03ee980276976f"
    );
    let mut genesis = enforcing(election_milestone(1));
    genesis["finality.stallAlertRounds"] = json!(3);
    genesis["finality.withheldRounds"] = json!(100);
    assert_eq!(loaded(&json!([genesis])).finality_parameters(), active);
}

#[test]
fn election_milestone_is_single_and_isolated_on_an_enforced_chain() {
    let first = enforcing(json!({}));
    let election = election_milestone(7);
    let refused = Some(ConfigCode::FinalityParameterNotAtStart);
    for key in [
        "finality.electionCheckRounds",
        "finality.jailElectionChecks",
        "finality.inactivityRounds",
    ] {
        let mut partial = election.clone();
        partial.as_object_mut().unwrap().remove(key);
        assert_eq!(verdict(&json!([first, partial])), refused);
        for value in [
            json!(0),
            json!(4_294_967_296_u64),
            json!("24"),
            json!(true),
            json!(-1),
            json!(24.5),
        ] {
            partial[key] = value;
            assert_eq!(
                verdict(&json!([first, partial])),
                Some(ConfigCode::BadValue)
            );
        }
        partial[key] = json!(1);
        assert_eq!(verdict(&json!([first, partial])), refused);
    }
    for (key, value) in [
        ("finality.stallAlertRounds", 4),
        ("finality.stallPauseRounds", 24),
        ("finality.withheldRounds", 128),
        ("feeBasisPoints", 9000),
    ] {
        let mut mixed = election.clone();
        mixed[key] = json!(value);
        assert_eq!(verdict(&json!([first, mixed])), refused);
    }
    for off in [json!({"height": 1}), lifted(json!({}))] {
        assert_eq!(
            verdict(&json!([off, election])),
            Some(ConfigCode::FinalityParameterWithoutRules)
        );
    }
    assert_eq!(
        verdict(&json!([enforcing(
            json!({"finality.inactivityRounds": 24})
        )])),
        Some(ConfigCode::BadValue)
    );
    assert_eq!(
        verdict(&json!([first, election, election_milestone(8)])),
        refused
    );
    assert_eq!(
        verdict(&json!([enforcing(election_milestone(1)), election])),
        refused
    );
    let mut conflict = election;
    conflict["finality.recovery"] = json!({"round": 9, "setId": 2,
        "anchor": {"height": 6, "blockId": "11".repeat(32)}, "validators": ["22".repeat(32)]});
    assert_eq!(
        verdict(&json!([first, conflict])),
        Some(ConfigCode::RecoveryNotAlone)
    );
}

// ---- the transaction rules of a file that enforces finality (J1-03) ---------------------------

/// The refusal of `entries` read as validated entries: a file that lists another transaction
/// format cannot be written as text (`unknown_version`), so the check is judged on the values.
fn transaction_rules_refusal(entries: &[(u32, Values)]) -> Option<(ConfigCode, String)> {
    let entries: Vec<Entry> = entries
        .iter()
        .map(|(height, values)| Entry {
            height: *height,
            values: values.clone(),
            fingerprint: [0; 32],
            recovery: None,
        })
        .collect();
    check_transaction_rules(&entries)
        .err()
        .map(|error| (error.code, error.detail))
}

fn enforcing_values() -> Values {
    Values {
        rules_from: Some(true),
        ..Values::default()
    }
}

/// A later entry that lists a transaction format other than the first is refused on a network
/// that enforces finality, naming the key and the height.
#[test]
fn a_later_entry_with_another_transaction_format_is_refused_when_finality_is_enforced() {
    for formats in [vec![1, 2], vec![2], vec![2, 3]] {
        let later = Values {
            transaction_formats: Some(formats.clone()),
            ..Values::default()
        };
        assert_eq!(
            transaction_rules_refusal(&[(1, enforcing_values()), (9, later)]),
            Some((
                ConfigCode::TransactionRulesNotDefault,
                "transaction.formats at height 9".to_owned()
            )),
            "{formats:?}"
        );
    }
}

/// A later entry with a transaction limit above 32,768 is refused on a network that enforces
/// finality; 32,768 and anything below it load.
#[test]
fn a_later_entry_with_a_transaction_limit_above_the_default_is_refused_when_finality_is_enforced() {
    let later = |bytes: u32| json!([enforcing(json!({})), {"height": 9, "block.maxTransactionBytes": bytes}]);
    let error = Milestones::load(&json!({"milestones": later(32_769)}).to_string(), Hrp::Tice)
        .expect_err("refused");
    assert_eq!(error.code, ConfigCode::TransactionRulesNotDefault);
    assert_eq!(error.detail, "block.maxTransactionBytes at height 9");
    for bytes in [1, 100, 32_768] {
        assert_eq!(verdict(&later(bytes)), None, "{bytes}");
    }
    // the first entry is not judged: the candidate vectors of the asset release load it
    let first = json!([lifted(
        json!({"finality.rulesFrom": true, "block.maxTransactionBytes": 65_536})
    )]);
    assert_eq!(verdict(&first), None);
}

/// The rule binds only a network that enforces finality: a file without the switch, or with it
/// off, keeps accepting the larger limit.
#[test]
fn another_transaction_limit_still_loads_where_finality_is_not_enforced() {
    for first in [
        lifted(json!({})),
        lifted(json!({"finality.rulesFrom": false})),
    ] {
        let list = json!([first, {"height": 9, "block.maxTransactionBytes": 65_536}]);
        assert_eq!(verdict(&list), None, "{list}");
    }
    let plain = json!([{"height": 1}, {"height": 9, "block.maxTransactionBytes": 65_536}]);
    assert_eq!(verdict(&plain), None);
}

/// A default-rules milestone still loads on a network that enforces finality: the listed first
/// format, the default limit, a lower limit, and entries that name neither key.
#[test]
fn a_milestone_with_the_default_rules_still_loads_when_finality_is_enforced() {
    let list = json!([
        enforcing(json!({})),
        {"height": 5, "transaction.formats": [1], "block.maxTransactionBytes": 32_768},
        {"height": 9, "block.maxTransactionBytes": 9_000},
        {"height": 12, "feeBasisPoints": 1},
    ]);
    assert_eq!(verdict(&list), None);
    let formats = Values {
        transaction_formats: Some(vec![1]),
        ..Values::default()
    };
    assert_eq!(
        transaction_rules_refusal(&[(1, enforcing_values()), (9, formats)]),
        None
    );
}

#[test]
fn the_transaction_rules_code_is_the_ruled_name() {
    assert_eq!(
        ConfigCode::TransactionRulesNotDefault.as_str(),
        "transaction_rules_not_default"
    );
}
