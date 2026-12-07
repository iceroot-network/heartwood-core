//! The recovery record of a milestone entry (`docs/finality.md` section 14.2, the key
//! `finality.recovery`): its reader, its canonical text and its hash on plain values. The hashes
//! are the finality reference's (`tools/finality-ref`, `recovery.recovery_hash`); the shape and the
//! ranges are those of the ruled key row.

use serde_json::{Value, json};

use heartwood_primitives::{Address, hex};

use super::recovery::{Recovery, validators_in_shape};
use crate::blocks::BlockId;
use crate::errors::ConfigCode;

/// The genesis hash stand-in of the specification's examples (`docs/spec/README.md`).
const STANDIN: &str = "bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e";

fn hex32(byte: u8) -> String {
    hex::encode(&[byte; 32])
}

fn account(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

/// The record of the review's worked case A: one seat.
fn case_a() -> Value {
    json!({"round": 9, "setId": 2, "anchor": {"height": 40, "blockId": hex32(0x11)},
           "validators": [hex32(0x22)]})
}

/// A record of three seats.
fn three() -> Value {
    json!({"round": 2900, "setId": 7, "anchor": {"height": 117_301, "blockId": hex32(0xab)},
           "validators": [hex32(3), hex32(7), hex32(9)]})
}

/// The refusal of `value` read for `seats` seats: its code and detail.
fn refusal(value: &Value, seats: u32) -> (ConfigCode, String) {
    let error = Recovery::from_value(value, seats).expect_err("refused");
    (error.code, error.detail)
}

/// `value` with the member at `path` (dotted) set to `item`, or removed when `item` is `None`.
fn with(value: &Value, path: &str, item: Option<Value>) -> Value {
    let mut out = value.clone();
    let mut parts: Vec<&str> = path.split('.').collect();
    let last = parts.pop().expect("a member");
    let mut at = &mut out;
    for part in parts {
        at = at.get_mut(part).expect("an object member");
    }
    let map = at.as_object_mut().expect("an object");
    match item {
        Some(item) => {
            map.insert(last.to_owned(), item);
        }
        None => {
            map.remove(last);
        }
    }
    out
}

#[test]
fn the_worked_record_reads_writes_its_canonical_text_and_hashes_as_the_reference() {
    let record = Recovery::from_value(&case_a(), 1).expect("reads");
    assert_eq!(
        (record.round(), record.set_id(), record.anchor_height()),
        (9, 2, 40)
    );
    assert_eq!(record.anchor_id(), BlockId::from_bytes([0x11; 32]));
    assert_eq!(record.validators(), &[account(0x22)]);
    let text = format!(
        "{{\"anchor\":{{\"blockId\":\"{}\",\"height\":40}},\"round\":9,\"setId\":2,\"validators\":[\"{}\"]}}",
        hex32(0x11),
        hex32(0x22)
    );
    assert_eq!(record.encode(), text);
    assert_eq!(text.len(), 203);
    assert_eq!(Recovery::decode(text.as_bytes(), 1), Ok(record.clone()));
    assert_eq!(
        Recovery::from_value(&record.to_value(), 1),
        Ok(record.clone())
    );
    let genesis = hex::decode_array::<32>(STANDIN).expect("the stand-in");
    assert_eq!(
        hex::encode(&record.hash(1, &genesis)),
        "704142f592104002d1132e36016095256ccd5a44bf5614ffad3e30fd3e107386"
    );
}

#[test]
fn a_record_of_three_seats_hashes_as_the_reference_and_the_hash_covers_every_member() {
    let record = Recovery::from_value(&three(), 3).expect("reads");
    let hash = record.hash(27_668, &[4; 32]);
    assert_eq!(
        hex::encode(&hash),
        "e36c97b1505598012f3a454e208495a011e8ed1c4a131665848a80d12138825d"
    );
    assert_ne!(record.hash(27_669, &[4; 32]), hash);
    assert_ne!(record.hash(27_668, &[5; 32]), hash);
    for (path, item) in [
        ("round", json!(2901)),
        ("setId", json!(8)),
        ("anchor.height", json!(117_302)),
        ("anchor.blockId", json!(hex32(0xac))),
        ("validators", json!([hex32(3), hex32(7), hex32(10)])),
    ] {
        let other = Recovery::from_value(&with(&three(), path, Some(item)), 3).expect("reads");
        assert_ne!(other.hash(27_668, &[4; 32]), hash, "{path}");
    }
}

#[test]
fn the_ranges_of_the_members_are_the_key_rows() {
    let accepted = [
        ("round", json!(2)),
        ("round", json!(u32::MAX)),
        ("setId", json!(1)),
        ("setId", json!(u32::MAX)),
        ("anchor.height", json!(1)),
        ("anchor.height", json!(u32::MAX - 1)),
    ];
    for (path, item) in accepted {
        let value = with(&three(), path, Some(item.clone()));
        assert!(Recovery::from_value(&value, 3).is_ok(), "{path} {item}");
    }
    let refused = [
        ("round", json!(1), "round"),
        ("round", json!(0), "round"),
        ("round", json!(u64::from(u32::MAX) + 1), "round"),
        ("setId", json!(0), "setId"),
        ("setId", json!(u64::from(u32::MAX) + 1), "setId"),
        ("anchor.height", json!(0), "anchor.height"),
        ("anchor.height", json!(u32::MAX), "anchor.height"),
        // A boolean, a text, a fraction or a negative number is never an integer.
        ("round", json!(true), "round"),
        ("round", json!("2900"), "round"),
        ("round", json!(2900.5), "round"),
        ("setId", json!(-7), "setId"),
        ("anchor.height", json!(null), "anchor.height"),
    ];
    for (path, item, member) in refused {
        let (code, detail) = refusal(&with(&three(), path, Some(item.clone())), 3);
        assert_eq!(code, ConfigCode::BadValue, "{path} {item}");
        assert!(
            detail.starts_with(&format!("finality.recovery.{member}: ")),
            "{detail}"
        );
    }
}

#[test]
fn the_record_and_its_anchor_have_exactly_their_members() {
    for (path, item, named) in [
        ("round", None, "finality.recovery: "),
        ("validators", None, "finality.recovery: "),
        ("extra", Some(json!(1)), "finality.recovery: "),
        ("anchor.height", None, "finality.recovery.anchor: "),
        ("anchor.extra", Some(json!(1)), "finality.recovery.anchor: "),
    ] {
        let (code, detail) = refusal(&with(&three(), path, item), 3);
        assert_eq!(code, ConfigCode::BadValue, "{path}");
        assert!(detail.starts_with(named), "{path}: {detail}");
    }
    for value in [json!(null), json!([]), json!("record"), json!(3)] {
        assert_eq!(refusal(&value, 3).0, ConfigCode::BadValue, "{value}");
    }
    let anchor_not_object = with(&three(), "anchor", Some(json!(117_301)));
    assert!(
        refusal(&anchor_not_object, 3)
            .1
            .starts_with("finality.recovery.anchor: ")
    );
}

#[test]
fn ids_and_accounts_are_sixty_four_lowercase_hexadecimal_digits() {
    let upper = hex32(0xab).to_uppercase();
    let short = hex::encode(&[0xab; 31]);
    let long = hex::encode(&[0xab; 33]);
    for item in [
        json!(upper),
        json!(short),
        json!(long),
        json!(0xab),
        json!("0x".to_owned() + &hex::encode(&[0xab; 31])),
    ] {
        let value = with(&three(), "anchor.blockId", Some(item.clone()));
        assert_eq!(
            refusal(&value, 3),
            (
                ConfigCode::BadValue,
                "finality.recovery.anchor.blockId: 64 lowercase hexadecimal digits".to_owned()
            ),
            "{item}"
        );
        let list = with(
            &three(),
            "validators",
            Some(json!([hex32(3), item, hex32(9)])),
        );
        assert_eq!(
            refusal(&list, 3).1,
            "finality.recovery.validators: 64 lowercase hexadecimal digits",
            "{list}"
        );
    }
}

#[test]
fn the_validators_are_exactly_the_seats_in_strictly_ascending_order() {
    for list in [
        json!([hex32(3), hex32(7)]),
        json!([hex32(3), hex32(7), hex32(9), hex32(11)]),
        json!([hex32(3), hex32(9), hex32(7)]),
        json!([hex32(3), hex32(7), hex32(7)]),
        json!([]),
    ] {
        let value = with(&three(), "validators", Some(list.clone()));
        assert_eq!(
            refusal(&value, 3),
            (
                ConfigCode::BadValue,
                "finality.recovery.validators: exactly 3 accounts in strictly ascending order"
                    .to_owned()
            ),
            "{list}"
        );
    }
    assert_eq!(
        refusal(&with(&three(), "validators", Some(json!(hex32(3)))), 3).1,
        "finality.recovery.validators: a list"
    );
    // The same record reads for its own seats only.
    assert!(Recovery::from_value(&three(), 3).is_ok());
    assert!(Recovery::from_value(&three(), 2).is_err());
    assert!(Recovery::from_value(&three(), 4).is_err());
    assert!(validators_in_shape(&[account(1), account(2)], 2));
    assert!(!validators_in_shape(&[account(2), account(1)], 2));
    assert!(!validators_in_shape(&[account(1), account(1)], 2));
    assert!(!validators_in_shape(&[account(1)], 2));
    assert!(validators_in_shape(&[], 0));
}

#[test]
fn the_production_constructor_refuses_what_the_reader_refuses() {
    let ok = |round, set_id, height, validators: Vec<Address>| {
        Recovery::new(
            round,
            set_id,
            height,
            BlockId::from_bytes([1; 32]),
            validators,
            2,
        )
    };
    assert!(ok(2, 1, 1, vec![account(1), account(2)]).is_ok());
    for refused in [
        ok(1, 1, 1, vec![account(1), account(2)]),
        ok(2, 0, 1, vec![account(1), account(2)]),
        ok(2, 1, 0, vec![account(1), account(2)]),
        ok(2, 1, u32::MAX, vec![account(1), account(2)]),
        ok(2, 1, 1, vec![account(2), account(1)]),
        ok(2, 1, 1, vec![account(1)]),
    ] {
        assert_eq!(refusal_code(refused), Some(ConfigCode::BadValue));
    }
    let record = ok(5, 3, 77, vec![account(1), account(2)]).expect("built");
    assert_eq!(Recovery::decode(record.encode().as_bytes(), 2), Ok(record));
    // A chain has at least one seat: no record of none, though an empty list has that shape.
    let none = Recovery::new(2, 1, 1, BlockId::from_bytes([1; 32]), Vec::new(), 0);
    assert_eq!(refusal_code(none), Some(ConfigCode::BadValue));
}

fn refusal_code<T>(result: Result<T, crate::errors::ConfigError>) -> Option<ConfigCode> {
    result.err().map(|error| error.code)
}

#[test]
fn the_text_reader_refuses_what_is_not_json_and_reads_any_spacing_to_the_same_record() {
    assert_eq!(
        Recovery::decode(b"{\"round\":", 3).map_err(|error| error.code),
        Err(ConfigCode::BadJson)
    );
    let spaced = serde_json::to_string_pretty(&three()).expect("text");
    let record = Recovery::decode(spaced.as_bytes(), 3).expect("reads");
    assert_eq!(
        Recovery::decode(record.encode().as_bytes(), 3),
        Ok(record.clone())
    );
    assert_ne!(record.encode(), spaced);
    assert_eq!(record.encode(), {
        let mut sorted = String::new();
        // The canonical text is the value's keys sorted bytewise at every level.
        sorted.push_str(&format!(
            "{{\"anchor\":{{\"blockId\":\"{}\",\"height\":117301}},\"round\":2900,\"setId\":7,",
            hex32(0xab)
        ));
        sorted.push_str(&format!(
            "\"validators\":[\"{}\",\"{}\",\"{}\"]}}",
            hex32(3),
            hex32(7),
            hex32(9)
        ));
        sorted
    });
}

// ---- the key `finality.recovery` in a milestone file ------------------------------------------

use heartwood_primitives::domain::{DomainTag, tagged_hash};

use super::{Hrp, Milestones};

/// The first entry of a chain by slot that enforces finality, with `seats` seats.
fn enforcing(seats: u8) -> Value {
    json!({"height": 1, "activeValidators": seats, "finality.roundsBySlot": true,
           "finality.fieldsFrom": true, "finality.rulesFrom": true})
}

fn load(entries: &Value) -> Result<Milestones, crate::errors::ConfigError> {
    Milestones::load(&json!({ "milestones": entries }).to_string(), Hrp::Tice)
}

/// The code and detail of the refusal of `entries`.
fn file_refusal(entries: &Value) -> (ConfigCode, String) {
    let error = load(entries).expect_err("refused");
    (error.code, error.detail)
}

/// A record of three seats with the round and set id given.
fn record(round: u32, set_id: u32) -> Value {
    with(
        &with(&three(), "round", Some(json!(round))),
        "setId",
        Some(json!(set_id)),
    )
}

#[test]
fn a_later_entry_carries_its_record_as_an_event_beside_the_keys_of_network_scope() {
    let entries = json!([
        enforcing(3),
        {"height": 10, "protocolVersion": 2, "p2p.minimumVersions": [">=0.2.0"],
         "finality.recovery": three()},
        {"height": 20, "protocolVersion": 3},
    ]);
    let chain = load(&entries).expect("loads");
    let expected = Recovery::from_value(&three(), 3).expect("reads");
    assert_eq!(chain.entries()[1].recovery.as_ref(), Some(&expected));
    assert_eq!(chain.entries()[0].recovery, None);
    assert_eq!(chain.entries()[2].recovery, None);
    assert_eq!(chain.recoveries().collect::<Vec<_>>(), vec![&expected]);
    // Not a value in force: the merged values are those of the same file without the record.
    let mut without = entries.clone();
    without[1]
        .as_object_mut()
        .expect("an entry")
        .remove("finality.recovery");
    let plain = load(&without).expect("loads");
    for height in [1, 9, 10, 19, 20, 40] {
        assert_eq!(**chain.at(height), **plain.at(height), "{height}");
    }
    assert_eq!(chain.at(10).protocol_version, Some(2));
    // The fingerprint covers the record, in its canonical text; the entries without one are as
    // before.
    let text = format!(
        "{{\"finality.recovery\":{},\"height\":10}}",
        expected.encode()
    );
    assert_eq!(
        chain.entries()[1].fingerprint,
        tagged_hash(DomainTag::MilestoneEntry, &[text.as_bytes()])
    );
    assert_ne!(
        chain.entries()[1].fingerprint,
        plain.entries()[1].fingerprint
    );
    assert_eq!(
        chain.entries()[0].fingerprint,
        plain.entries()[0].fingerprint
    );
    assert_eq!(
        chain.entries()[2].fingerprint,
        plain.entries()[2].fingerprint
    );
}

#[test]
fn the_worked_entry_has_the_reference_fingerprint() {
    let chain = load(&json!([
        enforcing(1),
        {"height": 300, "protocolVersion": 2, "finality.recovery": case_a()},
    ]))
    .expect("loads");
    assert_eq!(
        hex::encode(&chain.entries()[1].fingerprint),
        "1f958c5f4b40a9f0aaf0b2e342aab4ce3fcfbeed33c79245229d3f10e04446f3"
    );
}

#[test]
fn the_record_holds_the_first_entry_s_seats_and_is_judged_at_the_key_s_place() {
    // The first entry's activeValidators, 1 when it sets none.
    assert!(load(&json!([enforcing(3), {"height": 10, "finality.recovery": three()}])).is_ok());
    let (code, detail) = file_refusal(&json!([
        enforcing(4),
        {"height": 10, "finality.recovery": three()},
    ]));
    assert_eq!(code, ConfigCode::BadValue);
    assert!(
        detail.starts_with("finality.recovery.validators: exactly 4 accounts"),
        "{detail}"
    );
    let first = json!({"height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": true,
                       "finality.rulesFrom": true});
    assert!(load(&json!([first, {"height": 300, "finality.recovery": case_a()}])).is_ok());
    // A key earlier in the table is judged first; the record's shape before every file rule.
    let (code, detail) = file_refusal(&json!([
        enforcing(3),
        {"height": 10, "blockTime": 0, "finality.recovery": with(&three(), "round", Some(json!(1)))},
    ]));
    assert_eq!(
        (code, detail.starts_with("blockTime")),
        (ConfigCode::BadValue, true)
    );
    let (code, detail) = file_refusal(&json!([
        {"height": 1, "activeValidators": 3},
        {"height": 10, "finality.recovery": with(&three(), "round", Some(json!(1)))},
    ]));
    assert_eq!(code, ConfigCode::BadValue);
    assert!(detail.starts_with("finality.recovery.round"), "{detail}");
}

#[test]
fn a_record_needs_enforced_finality_in_force_at_its_entry() {
    for first in [
        json!({"height": 1, "activeValidators": 3}),
        json!({"height": 1, "activeValidators": 3, "finality.roundsBySlot": true}),
        json!({"height": 1, "activeValidators": 3, "finality.roundsBySlot": true,
               "finality.fieldsFrom": true}),
        json!({"height": 1, "activeValidators": 3, "finality.roundsBySlot": true,
               "finality.fieldsFrom": true, "finality.rulesFrom": false}),
    ] {
        assert_eq!(
            file_refusal(&json!([first, {"height": 10, "finality.recovery": three()}])),
            (
                ConfigCode::RecoveryWithoutRules,
                "finality.recovery at height 10".to_owned()
            ),
            "{first}"
        );
    }
    // The first rule comes before the rule of the first entry.
    let mut both = json!({"height": 1, "activeValidators": 3, "finality.recovery": three()});
    assert_eq!(
        file_refusal(&json!([both.clone()])).0,
        ConfigCode::RecoveryWithoutRules
    );
    both["finality.roundsBySlot"] = json!(true);
    both["finality.fieldsFrom"] = json!(true);
    both["finality.rulesFrom"] = json!(true);
    assert_eq!(
        file_refusal(&json!([both, {"height": 10, "protocolVersion": 2}])),
        (
            ConfigCode::RecoveryInFirstEntry,
            "finality.recovery at height 1".to_owned()
        )
    );
}

#[test]
fn a_record_is_the_only_key_of_consensus_scope_of_its_entry() {
    for (key, value) in [
        ("feeBasisPoints", json!(9000)),
        ("names.listVersion", json!(2)),
        ("finality.rulesFrom", json!(true)),
        ("block.maxTransactions", json!(150)),
    ] {
        let mut entry = json!({"height": 10, "finality.recovery": three()});
        entry[key] = value;
        assert_eq!(
            file_refusal(&json!([enforcing(3), entry])),
            (
                ConfigCode::RecoveryNotAlone,
                "finality.recovery at height 10".to_owned()
            ),
            "{key}"
        );
    }
    // The rule of the first entry comes before it.
    let mut first = enforcing(3);
    first["finality.recovery"] = three();
    assert_eq!(
        file_refusal(&json!([first, {"height": 10, "names.listVersion": 2, "finality.recovery": record(30, 9)}])).0,
        ConfigCode::RecoveryInFirstEntry
    );
}

#[test]
fn every_record_is_above_the_earlier_records_in_round_and_in_set_id() {
    let file = |a: (u32, u32), b: (u32, u32)| {
        json!([
            enforcing(3),
            {"height": 10, "finality.recovery": record(a.0, a.1)},
            {"height": 20, "protocolVersion": 2},
            {"height": 30, "finality.recovery": record(b.0, b.1)},
        ])
    };
    let chain = load(&file((9, 2), (10, 3))).expect("loads");
    let ids: Vec<(u32, u32)> = chain
        .recoveries()
        .map(|r| (r.round(), r.set_id()))
        .collect();
    assert_eq!(ids, vec![(9, 2), (10, 3)]);
    for (a, b) in [
        ((9, 2), (9, 3)),
        ((9, 2), (10, 2)),
        ((9, 2), (8, 1)),
        ((9, 2), (9, 2)),
    ] {
        assert_eq!(
            file_refusal(&file(a, b)),
            (
                ConfigCode::RecoveryNotIncreasing,
                "finality.recovery at height 30".to_owned()
            ),
            "{a:?} then {b:?}"
        );
    }
    // The rule of a lone record comes before it.
    assert_eq!(
        file_refusal(&json!([
            enforcing(3),
            {"height": 10, "finality.recovery": record(9, 2)},
            {"height": 20, "feeBasisPoints": 1, "finality.recovery": record(30, 9)},
            {"height": 30, "finality.recovery": record(8, 1)},
        ]))
        .0,
        ConfigCode::RecoveryNotAlone
    );
}

#[test]
fn the_codes_are_the_ruled_names() {
    for (code, text) in [
        (ConfigCode::RecoveryWithoutRules, "recovery_without_rules"),
        (ConfigCode::RecoveryInFirstEntry, "recovery_in_first_entry"),
        (ConfigCode::RecoveryNotAlone, "recovery_not_alone"),
        (ConfigCode::RecoveryNotIncreasing, "recovery_not_increasing"),
    ] {
        assert_eq!(code.as_str(), text);
    }
}

// ---- the record beside the asset release's rules over the file --------------------------------

/// The code of `load_seedbed`'s refusal of `entries` on a development network, `None` when it loads.
fn seedbed_refusal(entries: &Value) -> Option<&'static str> {
    let text = json!({ "milestones": entries }).to_string();
    (Milestones::load_seedbed(&text, Hrp::Tice, 27_668).err()).map(|error| error.code())
}

#[test]
fn the_records_file_rules_come_before_the_releases_file_rules() {
    let addon = json!({
        "assetCreate": 2_400_000, "assetMetadataUpdate": 32_000, "authorityPropose": 32_000,
        "authorityAccept": 32_000, "authorityCancel": 32_000, "authorityRenounce": 32_000,
        "assetExit": 0, "timeLockTransfer": 32_000, "timeLockClaim": 0, "htlcLock": 32_000,
        "htlcClaim": 0, "htlcRefund": 0,
    });
    // A record beside `seedbed.assets` turned on without its surcharges.
    let beside = |record: bool| {
        let mut entry = json!({"height": 10, "seedbed.assets": true});
        if record {
            entry["finality.recovery"] = three();
        }
        json!([enforcing(3), entry])
    };
    // Hash locks turned on before enforced finality, and a later record.
    let mut early = json!({"height": 1, "activeValidators": 3, "finality.roundsBySlot": true,
                           "finality.fieldsFrom": true, "dynamicFees.minFee": "31250000000000"});
    early["dynamicFees.addonBytes"] = addon;
    let switches = json!({"height": 5, "seedbed.assets": true, "seedbed.timeLocks": true,
                          "seedbed.htlc": true, "timeLocks.maxEntries": 256,
                          "timeLocks.minEntryWholeUnits": 1, "htlc.minLockBlocks": 10});
    let without_rules = |record: bool| {
        let mut entries = vec![early.clone(), switches.clone()];
        if record {
            entries.push(json!({"height": 10, "finality.recovery": three()}));
        }
        Value::from(entries)
    };
    // A parameter before its switch, and two records with a falling round.
    let falling = |last: (u32, u32)| {
        json!([
            enforcing(3),
            {"height": 5, "timeLocks.maxEntries": 256},
            {"height": 10, "finality.recovery": record(9, 2)},
            {"height": 20, "finality.recovery": record(last.0, last.1)},
        ])
    };
    for (entries, first) in [
        (beside(true), "recovery_not_alone"),
        (without_rules(true), "recovery_without_rules"),
        (falling((8, 1)), "recovery_not_increasing"),
    ] {
        assert_eq!(seedbed_refusal(&entries), Some(first), "{entries}");
        assert_eq!(
            refusal_code(load(&entries)).map(|c| c.as_str()),
            Some(first)
        );
    }
    // Each file's release rule fires on its own once the record's fault is gone.
    assert_eq!(seedbed_refusal(&beside(false)), Some("feature_missing_key"));
    assert_eq!(
        seedbed_refusal(&without_rules(false)),
        Some("feature_dependency")
    );
    assert_eq!(
        seedbed_refusal(&falling((10, 3))),
        Some("key_before_feature")
    );
}
