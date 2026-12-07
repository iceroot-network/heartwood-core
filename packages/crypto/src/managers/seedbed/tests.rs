use serde_json::{Value, json};

use super::*;
use crate::managers::{Hrp, Milestones};

const DEVNET: u64 = 27_668;

/// The surcharges of the asset release at the base rate 3.125 x 10^13 (`assets.md` section 8).
fn addon_bytes() -> Value {
    json!({
        "assetCreate": 2_400_000, "assetMetadataUpdate": 32_000, "authorityPropose": 32_000,
        "authorityAccept": 32_000, "authorityCancel": 32_000, "authorityRenounce": 32_000,
        "timeLockTransfer": 32_000, "timeLockClaim": 0, "htlcLock": 32_000, "htlcClaim": 0,
        "htlcRefund": 0, "swap": 0, "assetExit": 0,
    })
}

/// A first entry that turns every feature on with its parameters, as a development network has it:
/// it enforces finality, which hash locks need.
fn all_features(min_lock_blocks: u64) -> Value {
    json!({
        "height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": true,
        "finality.rulesFrom": true,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.addonBytes": addon_bytes(),
        "seedbed.assets": true, "seedbed.timeLocks": true, "seedbed.htlc": true, "seedbed.swaps": true,
        "timeLocks.maxEntries": 256, "timeLocks.minEntryWholeUnits": 1,
        "htlc.minLockBlocks": min_lock_blocks,
    })
}

fn file(entries: &[Value]) -> String {
    json!({ "milestones": entries }).to_string()
}

fn refusal(entries: &[Value], chain_id: u64) -> Option<&'static str> {
    Milestones::load_seedbed(&file(entries), Hrp::Tice, chain_id)
        .err()
        .map(|error| error.code())
}

#[test]
fn a_file_without_release_keys_loads_as_before() {
    let text = file(&[
        json!({"height": 1, "dynamicFees.minFee": "31250000000000", "activeValidators": 4}),
        json!({"height": 9, "dynamicFees.addonBytes": {"transfer": 85}}),
    ]);
    let before = Milestones::load(&text, Hrp::Tice).expect("loads");
    let release = Milestones::load_seedbed(&text, Hrp::Tice, DEVNET).expect("loads");
    assert_eq!(before, release);
    let params = release.at(20);
    assert_eq!(params.seedbed_features(), SeedbedFeatures::default());
    assert!(!params.seedbed_features().any());
    assert_eq!(params.time_lock_params(), None);
    assert_eq!(params.htlc_params(), None);
}

#[test]
fn every_feature_on_from_the_first_entry_loads_with_its_values() {
    let milestones = Milestones::load_seedbed(&file(&[all_features(10)]), Hrp::Tice, DEVNET)
        .expect("a development network's file");
    let params = milestones.at(1);
    let features = params.seedbed_features();
    assert!(features.assets && features.time_locks && features.htlc && features.swaps);
    let locks = params.time_lock_params().expect("time-lock parameters");
    assert_eq!(locks.max_entries(), 256);
    assert_eq!(locks.min_entry_whole_units(), 1);
    let decimals = |d: u8| Decimals::new(d).expect("decimals");
    assert_eq!(locks.min_entry_base_units(decimals(0)), 1);
    assert_eq!(locks.min_entry_base_units(decimals(18)), 10_u128.pow(18));
    assert_eq!(
        params.htlc_params(),
        Some(HtlcParams {
            min_lock_blocks: 10
        })
    );
}

#[test]
fn the_public_networks_hold_the_lock_minimum_at_900() {
    for chain_id in PUBLIC_CHAIN_IDS {
        assert_eq!(
            refusal(&[all_features(899)], chain_id),
            Some("min_lock_blocks_too_low")
        );
        assert_eq!(refusal(&[all_features(900)], chain_id), None);
    }
    assert_eq!(refusal(&[all_features(1)], DEVNET), None);
    assert_eq!(
        refusal(&[all_features(0)], DEVNET),
        Some("min_lock_blocks_too_low")
    );
    assert_eq!(
        refusal(&[all_features(1_u64 << 32)], DEVNET),
        Some("bad_value")
    );
}

#[test]
fn a_feature_is_never_switched_off() {
    let mut entry = all_features(10);
    entry["seedbed.swaps"] = json!(false);
    assert_eq!(refusal(&[entry], DEVNET), Some("feature_switched_off"));
    let later = json!({"height": 5, "seedbed.assets": false});
    assert_eq!(
        refusal(&[all_features(10), later], DEVNET),
        Some("feature_switched_off")
    );
    let again = json!({"height": 5, "seedbed.assets": true});
    assert_eq!(refusal(&[all_features(10), again], DEVNET), None);
}

#[test]
fn the_parameters_keep_their_ranges() {
    for (key, value, code) in [
        ("timeLocks.maxEntries", json!(0), "max_entries_out_of_range"),
        (
            "timeLocks.maxEntries",
            json!(257),
            "max_entries_out_of_range",
        ),
        (
            "timeLocks.minEntryWholeUnits",
            json!(0),
            "min_entry_out_of_range",
        ),
        (
            "timeLocks.minEntryWholeUnits",
            json!(-1),
            "min_entry_out_of_range",
        ),
    ] {
        let mut entry = all_features(10);
        entry[key] = value;
        assert_eq!(refusal(&[entry], DEVNET), Some(code), "{key}");
    }
}

#[test]
fn a_feature_needs_its_dependencies_keys_and_its_parameters_their_feature() {
    let first = json!({"height": 1, "dynamicFees.addonBytes": addon_bytes()});
    let swaps_alone = json!({"height": 2, "seedbed.swaps": true});
    assert_eq!(
        refusal(&[first.clone(), swaps_alone], DEVNET),
        Some("feature_dependency")
    );
    let htlc_on_assets = json!({"height": 2, "seedbed.assets": true, "seedbed.htlc": true,
        "htlc.minLockBlocks": 10});
    assert_eq!(
        refusal(&[first.clone(), htlc_on_assets], DEVNET),
        Some("feature_dependency")
    );
    let bare = json!({"height": 1, "seedbed.assets": true});
    assert_eq!(refusal(&[bare], DEVNET), Some("feature_missing_key"));
    let locks_without_parameters = json!({"height": 2, "seedbed.assets": true,
        "seedbed.timeLocks": true});
    assert_eq!(
        refusal(&[first.clone(), locks_without_parameters], DEVNET),
        Some("feature_missing_key")
    );
    let early_parameter = json!({"height": 2, "timeLocks.maxEntries": 16});
    assert_eq!(
        refusal(&[first.clone(), early_parameter], DEVNET),
        Some("key_before_feature")
    );
    // A later entry may turn a feature on when the keys it needs were set earlier.
    let assets = json!({"height": 2, "seedbed.assets": true});
    let locks = json!({"height": 3, "seedbed.timeLocks": true, "timeLocks.maxEntries": 16,
        "timeLocks.minEntryWholeUnits": 2});
    let milestones = Milestones::load_seedbed(&file(&[first, assets, locks]), Hrp::Tice, DEVNET)
        .expect("features turned on in steps");
    assert!(!milestones.at(2).seedbed_features().time_locks);
    let at_three = milestones.at(3);
    assert!(at_three.seedbed_features().time_locks);
    assert_eq!(
        at_three.time_lock_params().map(|p| p.max_entries()),
        Some(16)
    );
}

/// Section 7 (c): for a feature the entry turns on, rule 2 (its dependencies) is judged before rule
/// 3 (its required keys), so a feature that lacks both is `feature_dependency`.
#[test]
fn a_missing_dependency_is_answered_before_a_missing_key() {
    for switch in ["seedbed.timeLocks", "seedbed.swaps"] {
        let lacking_both = json!({"height": 1, switch: true});
        assert_eq!(
            refusal(&[lacking_both], DEVNET),
            Some("feature_dependency"),
            "{switch}"
        );
    }
    let assets = json!({"height": 1, "dynamicFees.addonBytes": addon_bytes(),
        "seedbed.assets": true});
    let htlc_lacking_both = json!({"height": 2, "seedbed.htlc": true});
    assert_eq!(
        refusal(&[assets, htlc_lacking_both], DEVNET),
        Some("feature_dependency")
    );
}

/// Rule 2: `seedbed.htlc` needs `finality.rulesFrom` true in force where it turns on, after
/// `seedbed.timeLocks` (`feature_dependency`); the other features do not need enforcement.
#[test]
fn hash_locks_need_enforced_finality() {
    let without = |keys: &[&str]| {
        let mut entry = all_features(10);
        let object = entry.as_object_mut().expect("an object");
        for key in keys {
            object.remove(*key);
        }
        entry
    };
    let finality = [
        "finality.roundsBySlot",
        "finality.fieldsFrom",
        "finality.rulesFrom",
    ];
    assert_eq!(
        refusal(&[without(&finality)], DEVNET),
        Some("feature_dependency")
    );
    assert_eq!(
        refusal(&[without(&["finality.rulesFrom"])], DEVNET),
        Some("feature_dependency")
    );
    let mut switched_off = all_features(10);
    switched_off["finality.rulesFrom"] = json!(false);
    assert_eq!(refusal(&[switched_off], DEVNET), Some("feature_dependency"));
    assert_eq!(
        refusal(&[without(&["htlc.minLockBlocks"])], DEVNET),
        Some("feature_missing_key")
    );
    let mut lacking_both = without(&finality);
    (lacking_both.as_object_mut().expect("an object")).remove("htlc.minLockBlocks");
    assert_eq!(refusal(&[lacking_both], DEVNET), Some("feature_dependency"));
    let no_hash_locks = without(&[
        "finality.roundsBySlot",
        "finality.fieldsFrom",
        "finality.rulesFrom",
        "seedbed.htlc",
        "htlc.minLockBlocks",
    ]);
    assert_eq!(refusal(&[no_hash_locks], DEVNET), None);
    // Enforcement from the first entry lets a later entry turn hash locks on.
    let earlier = without(&["seedbed.htlc", "htlc.minLockBlocks"]);
    let later = json!({"height": 9, "seedbed.htlc": true, "htlc.minLockBlocks": 10});
    let milestones = Milestones::load_seedbed(&file(&[earlier, later]), Hrp::Tice, DEVNET)
        .expect("hash locks turned on later");
    assert!(!milestones.at(8).seedbed_features().htlc);
    assert!(milestones.at(9).seedbed_features().htlc);
}

/// Order of the checks: `config.md`'s rules of the finality keys over the file, stage (b), answer
/// before the hash-lock rule of stage (c), so a file that turns hash locks on without enforcement
/// in force and also breaks one of those rules gets the `config.md` code.
#[test]
fn the_rules_of_the_finality_keys_come_before_the_hash_lock_rule() {
    let without_rules = || {
        let mut entry = all_features(10);
        (entry.as_object_mut().expect("an object")).remove("finality.rulesFrom");
        entry
    };
    let later = json!({"height": 9, "finality.rulesFrom": true});
    assert_eq!(
        refusal(&[without_rules(), later], DEVNET),
        Some("rules_from_not_at_start")
    );
    let mut withheld = without_rules();
    withheld["finality.withheldRounds"] = json!(128);
    assert_eq!(
        refusal(&[withheld], DEVNET),
        Some("finality_parameter_without_rules")
    );
    // The same file without the broken rule is answered by the hash-lock rule.
    assert_eq!(
        refusal(&[without_rules()], DEVNET),
        Some("feature_dependency")
    );
}

#[test]
fn the_entry_minimum_fits_u128_at_every_bound() {
    let most = entry_minimum(u64::MAX, Decimals::new(18).expect("decimals"));
    assert_eq!(most, u128::from(u64::MAX) * 10_u128.pow(18));
    assert_eq!(entry_minimum(1, Decimals::new(0).expect("decimals")), 1);
}

/// The bound on the fee floor is made where `config.md` makes it, after the entry's own checks of
/// `config.md` and before the release's rules of the entry: an entry that overflows the floor and
/// names an out-of-range `timeLocks.maxEntries` is `amount_overflow`.
#[test]
fn the_bound_on_the_floor_comes_before_the_releases_entry_rules() {
    let first = json!({"height": 1, "dynamicFees.minFee": "1099511627776",
        "dynamicFees.addonBytes": {"timeLockTransfer": 1_u64 << 40}});
    let later =
        json!({"height": 5, "seedbed.timeLocks": true, "timeLocks.maxEntries": 1_u64 << 63});
    assert_eq!(
        refusal(&[first.clone(), later], DEVNET),
        Some("amount_overflow")
    );
    let inside = json!({"height": 5, "seedbed.timeLocks": true, "timeLocks.maxEntries": 300});
    assert_eq!(
        refusal(&[first, inside], DEVNET),
        Some("max_entries_out_of_range")
    );
}
