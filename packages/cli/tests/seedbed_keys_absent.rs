//! No network of this build turns on a feature of the asset release: the operations' rules are
//! skeletons until their groups build them (a node does not start on milestones that turn one on,
//! `heartwood_core::config::refuse_unbuilt_seedbed_at_start`). So no profile this build carries,
//! no output of the development network generator and no milestones file in the tree names a
//! `seedbed.*` key. Kept until the asset release turns its first feature on.

use std::fs;
use std::path::{Path, PathBuf};

use heartwood_cli::network::generate;
use heartwood_cli::{GenerateOptions, Profile};
use heartwood_kernel::ManualClock;
use heartwood_kernel::config::embedded::{EMBEDDED_NAMES, embedded};
use serde_json::Value;

/// A directory of its own under the system's temporary directory, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let path =
            std::env::temp_dir().join(format!("hw-seedbed-absent-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("a directory");
        Dir(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The keys of `value` and of every object inside it that name a switch or a parameter of the
/// asset release.
fn seedbed_keys(value: &Value) -> Vec<String> {
    let mut found = Vec::new();
    match value {
        Value::Object(map) => {
            for (key, inner) in map {
                if key.starts_with("seedbed.")
                    || key.starts_with("timeLocks.")
                    || key.starts_with("htlc.")
                {
                    found.push(key.clone());
                }
                found.extend(seedbed_keys(inner));
            }
        }
        Value::Array(items) => found.extend(items.iter().flat_map(seedbed_keys)),
        _ => {}
    }
    found
}

#[test]
fn the_development_generator_writes_no_seedbed_key_in_any_shape() {
    let clock = ManualClock::new(0);
    for (name, rounds_by_slot, fields_from) in [
        ("by-height", false, false),
        ("by-slot", true, false),
        ("lifted", true, true),
    ] {
        let dir = Dir::new(name);
        let options = GenerateOptions {
            network: "iceroot-devnet".into(),
            seed: "unused".into(),
            epoch: Some("2026-01-01T00:00:00.000Z".into()),
            profile: Profile::Devnet,
            hrp: None,
            ceremony_nonce: Some(
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".into(),
            ),
            token: None,
            symbol: None,
            explorer: None,
            out: dir.0.clone(),
            chain_only: true,
            force: false,
            donation_validators: None,
            rounds_by_slot,
            fields_from,
            milestone_entries: Vec::new(),
        };
        let made = generate(&options, &clock).expect("the development network");
        assert!(!made.files.is_empty());
        for file in &made.files {
            let text = fs::read_to_string(dir.0.join(file)).expect("a written file");
            assert!(!text.contains("seedbed."), "{name}: {}", file.display());
            if let Ok(value) = serde_json::from_str::<Value>(&text) {
                assert_eq!(seedbed_keys(&value), Vec::<String>::new(), "{name}");
            }
        }
    }
}

#[test]
fn no_network_this_build_carries_names_a_seedbed_key() {
    for name in EMBEDDED_NAMES {
        if let Some(network) = embedded(name) {
            let value: Value = serde_json::from_str(network.milestones).expect("JSON");
            assert_eq!(seedbed_keys(&value), Vec::<String>::new(), "{name}");
        }
    }
}

/// Every file under `dir` whose name holds `milestone` and ends `.json`, skipping build output
/// and the version control's own directory.
fn milestone_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if !(name.starts_with('.') || name == "target" || name == "node_modules") {
                milestone_files(&path, out);
            }
        } else if name.contains("milestone") && name.ends_with(".json") {
            out.push(path);
        }
    }
}

#[test]
fn no_milestones_file_in_the_tree_names_a_seedbed_key() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    for top in ["packages", "tools", "vectors", "docs", "fuzz"] {
        milestone_files(&root.join(top), &mut files);
    }
    // The node's devnet vector, the corpora's and fixtures' files, the scenario files.
    assert!(files.len() >= 8, "{files:?}");
    for path in files {
        let text = fs::read_to_string(&path).expect("a file");
        let value: Value = serde_json::from_str(&text).expect("JSON");
        assert_eq!(
            seedbed_keys(&value),
            Vec::<String>::new(),
            "{}",
            path.display()
        );
    }
}
