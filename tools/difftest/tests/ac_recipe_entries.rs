//! The milestone entries of every recipe, loaded as a node loads them: the recipe's `init` words
//! make the milestones file the way `devnet init` makes it (the settings at height 1 into the first
//! entry, the others as later entries), the upgrade run's late entries are appended as the executor
//! writes them (`entry_files`), and the whole file goes through the loader and the start-time rules
//! of the asset release that the node applies when it reads `milestones.json`
//! (`Milestones::load_seedbed`), so a recipe whose entry the node refuses at start fails here and
//! not on a devnet. Nothing here starts a process.

use std::path::{Path, PathBuf};

use heartwood_crypto::Milestones;
use heartwood_crypto::genesis::devnet::{self, DevnetSeeds, EntrySetting};
use heartwood_difftest::live_id::ac_stage_exec::{entry_files, split_entries};
use heartwood_primitives::Hrp;
use serde_json::Value;

/// The chain id of the development network `devnet init` writes into `network.json`.
const DEVNET_CHAIN_ID: u64 = 27_668;

fn recipes() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("recipes")
}

/// Every recipe file under `recipes/` (the stage and the milestone directories, and any other that
/// holds a list of `init` words) with the words it gives `devnet init`.
fn with_init_words() -> Vec<(String, Vec<String>)> {
    let mut found = Vec::new();
    let mut dirs = vec![recipes()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("a recipes directory") {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                // Drafts are plans for later; they are not run.
                if path.file_name().is_some_and(|name| name != "drafts") {
                    dirs.push(path);
                }
                continue;
            }
            if path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("a recipe file");
            let value: Value = serde_json::from_str(&text).expect("a recipe is JSON");
            let words: Option<Vec<String>> = value.get("init").and_then(Value::as_array).map(|a| {
                a.iter()
                    .map(|w| w.as_str().expect("an init word is text").to_owned())
                    .collect()
            });
            if let Some(words) = words {
                let name = path.strip_prefix(recipes()).expect("under recipes");
                found.push((name.display().to_string(), words));
            }
        }
    }
    found.sort();
    found
}

fn seeds() -> DevnetSeeds {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../devnet-fixtures/devnet-seeds.json"
    );
    DevnetSeeds::parse(&std::fs::read_to_string(path).expect("the fixture")).expect("the fixture")
}

/// The settings among `words`, `--milestone-entry H:KEY=VALUE`.
fn settings(words: &[String]) -> Vec<EntrySetting> {
    words
        .windows(2)
        .filter(|pair| pair[0] == "--milestone-entry")
        .map(|pair| {
            pair[1]
                .parse()
                .unwrap_or_else(|e| panic!("{}: {e}", pair[1]))
        })
        .collect()
}

/// The milestones file of the recipe's chain as a node starts with it: what `init` writes from
/// `kept` words, and, for the upgrade run, the late entries appended as files.
fn file_of(words: &[String]) -> String {
    let (kept, late) = split_entries(words);
    let by_slot = kept.iter().any(|w| w == "--rounds-by-slot");
    let fields_from = kept.iter().any(|w| w == "--fields-from");
    let text = devnet::milestones_json_fields(
        &seeds(),
        Hrp::Tice,
        53,
        None,
        by_slot,
        fields_from,
        &settings(&kept),
    )
    .expect("init's milestones text");
    let mut file: Value = serde_json::from_str(&text).expect("JSON");
    let list = file["milestones"]
        .as_array_mut()
        .expect("a list of entries");
    list.extend(entry_files(&late).into_iter().map(|(_, entry)| entry));
    file.to_string()
}

#[test]
fn every_recipe_with_milestone_entries_makes_a_file_the_node_starts_with() {
    let all = with_init_words();
    let with_entries: Vec<_> = all
        .iter()
        .filter(|(_, words)| words.iter().any(|w| w == "--milestone-entry"))
        .collect();
    assert!(
        with_entries.len() >= 9,
        "the stage and milestone recipes are found: {:?}",
        all.iter().map(|(n, _)| n).collect::<Vec<_>>()
    );
    for (name, words) in with_entries {
        let text = file_of(words);
        if let Err(e) = Milestones::load_seedbed(&text, Hrp::Tice, DEVNET_CHAIN_ID) {
            panic!("{name}: milestones.json: {e}");
        }
    }
}

#[test]
fn the_upgrade_run_appends_its_late_entry_with_the_surcharge_its_switch_needs() {
    let all = with_init_words();
    let (_, words) = all
        .iter()
        .find(|(name, _)| name.ends_with("ac-upg.json"))
        .expect("the upgrade recipe");
    let (_, late) = split_entries(words);
    assert!(
        late.iter()
            .any(|(h, key, _)| *h == 50 && key == "seedbed.assets"),
        "the upgrade turns the asset release on above the tip of the node upgraded in place"
    );
    let file: Value = serde_json::from_str(&file_of(words)).expect("JSON");
    let entries = file["milestones"].as_array().expect("entries");
    let last = entries.last().expect("an entry");
    assert_eq!(last["height"], 50);
    assert!(
        last["dynamicFees.addonBytes"]["assetCreate"].is_u64(),
        "{last}"
    );
}

#[test]
fn a_late_entry_that_turns_a_switch_on_without_its_surcharge_is_refused_as_the_node_refuses_it() {
    let words: Vec<String> = [
        "--rounds-by-slot",
        "--fields-from",
        "--milestone-entry",
        "1:finality.rulesFrom=true",
        "--milestone-entry",
        "1:finality.electionCheckRounds=1",
        "--milestone-entry",
        "2:seedbed.assets=true",
    ]
    .map(str::to_owned)
    .to_vec();
    let refused = Milestones::load_seedbed(&file_of(&words), Hrp::Tice, DEVNET_CHAIN_ID)
        .expect_err("the file the first upgrade recipe wrote");
    assert!(
        refused.to_string().contains("feature_missing_key"),
        "{refused}"
    );
}
