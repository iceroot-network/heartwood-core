//! The table of operations of the asset vectors against the manifest, and the rules the harness's
//! asset modules keep in their source.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use heartwood_difftest::ac_vectors::{ROWS, Vectors};
use heartwood_difftest::subjects::assets::OPS;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The source files of the harness that read the asset vectors or answer their operations.
fn asset_sources() -> Vec<PathBuf> {
    let src = root().join("tools/difftest/src");
    let mut files = vec![
        src.join("ac_vectors.rs"),
        src.join("levels/activation.rs"),
        src.join("levels/ac_model.rs"),
        src.join("levels/nminus1.rs"),
    ];
    for dir in [
        "ac_vectors",
        "subjects",
        "model",
        "strategies/assets",
        "lockstep/mix_assets",
    ] {
        let Ok(listing) = std::fs::read_dir(src.join(dir)) else {
            continue;
        };
        for entry in listing.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if dir != "subjects" || name.starts_with("assets") {
                files.push(entry.path());
            }
        }
    }
    files.sort();
    files
}

#[test]
fn the_rows_are_the_operations_of_the_manifest_and_each_has_one_subject() {
    let vectors = Vectors::stored().expect("the stored vectors load");
    let manifest: BTreeSet<(&str, &str)> = (vectors.classes.iter())
        .flat_map(|class| {
            let ops = class.operations.keys();
            ops.map(move |op| (class.name.as_str(), op.as_str()))
        })
        .collect();
    let rows: BTreeSet<(&str, &str)> = ROWS.iter().map(|row| (row.class, row.op)).collect();
    assert_eq!(rows.len(), ROWS.len(), "a row twice");
    assert_eq!(rows, manifest);
    let named: BTreeSet<&str> = manifest.iter().map(|(_, op)| *op).collect();
    let subjects: BTreeSet<&str> = OPS.iter().map(|(op, _)| *op).collect();
    assert_eq!(subjects.len(), OPS.len(), "a subject twice");
    assert_eq!(subjects, named);
    assert_eq!(OPS.len(), 46);
}

/// The one file of the harness's asset modules that signs.
const KEY_POOL: &str = "model/key_pool.rs";

fn relative(file: &Path) -> String {
    let text = file.to_string_lossy().replace('\\', "/");
    text.split_once("tools/difftest/src/")
        .map_or(text.clone(), |(_, rest)| rest.to_owned())
}

#[test]
fn signing_is_named_in_exactly_one_file_and_the_pool_is_reached_only_by_the_levels_that_build() {
    let files = asset_sources();
    assert!(files.len() >= 13, "{files:?}");
    let mut found_in_pool = false;
    for file in files {
        let name = relative(&file);
        let text = std::fs::read_to_string(&file).expect("a source file");
        let code: String = (text.lines())
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        if name == KEY_POOL {
            found_in_pool = ["sign_deterministic", "MlDsaSeed", "fn sign("]
                .iter()
                .all(|word| code.contains(word));
            continue;
        }
        // (a) no other file defines a signature, names the signer or its test seam.
        for word in [
            "fn sign(",
            "signing::raw",
            "mldsa-deterministic",
            "sign_deterministic",
            "MlDsaSeed",
        ] {
            assert!(!code.contains(word), "{name} names {word}");
        }
        // (b) the pool is named only where a sequence or a chain is built, never by the readers
        // and runners of the stored records: no stored record can be signed again.
        let builds = name == "model/python.rs"
            || name == "levels/ac_model.rs"
            || name.starts_with("lockstep/mix_assets/");
        if !builds {
            assert!(
                !code.contains("key_pool") && !code.contains("KeyPool"),
                "{name} names the key pool"
            );
            assert!(!code.contains(".sign("), "{name} asks for a signature");
        }
    }
    assert!(found_in_pool, "{KEY_POOL} does not hold the signer");
}

#[test]
fn the_public_items_of_the_key_pool_are_new_len_key_and_sign() {
    let text = std::fs::read_to_string(root().join("tools/difftest/src").join(KEY_POOL))
        .expect("the key pool's source");
    let mut public: Vec<String> = (text.lines())
        .map(str::trim_start)
        .filter(|line| line.starts_with("pub "))
        .map(|line| {
            let end = line.find(['(', '{', '<', ';']).unwrap_or(line.len());
            line[..end].trim().to_owned()
        })
        .collect();
    public.sort();
    assert_eq!(
        public,
        [
            "pub fn key",
            "pub fn len",
            "pub fn new",
            "pub fn sign",
            "pub struct KeyPool"
        ]
    );
}

/// The files of `STUB_FILES` in `tools/check-stubs.sh`: the register of the unbuilt files.
fn stub_files() -> BTreeSet<String> {
    let text = std::fs::read_to_string(root().join("tools/check-stubs.sh")).expect("the script");
    let list = text
        .split_once("\nSTUB_FILES=(\n")
        .and_then(|(_, rest)| rest.split_once("\n)\n"))
        .expect("the script lists STUB_FILES")
        .0;
    (list.lines().map(str::trim))
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// The tokens no file decides, and whether each is on: a change of one changes this list.
const STATED: &[(&str, bool)] = &[
    ("ctx", true),
    ("ledger-sections", true),
    ("settlement", true),
    ("key-pool", true),
    ("lockstep-assets", true),
    ("prev-release", false),
    ("sdk-docs", false),
    ("sdk-offer-file", false),
];

#[test]
fn a_token_is_on_exactly_when_its_tie_says_so() {
    use heartwood_difftest::ac_vectors::have::{TOKENS, Tie, on};
    let stubs = stub_files();
    // The register may be empty: every file of the asset stage is built.
    let _ = &stubs;
    let mut stated = Vec::new();
    for token in TOKENS {
        let should = match token.tie {
            Tie::Built(files) => {
                assert!(!files.is_empty(), "{}", token.name);
                for file in files {
                    assert!(root().join(file).is_file(), "{file} is not a file");
                }
                files.iter().all(|file| !stubs.contains(*file))
            }
            Tie::InTree(path) => root().join(path).exists(),
            Tie::Stated => {
                stated.push((token.name, on(token.name)));
                continue;
            }
        };
        assert_eq!(
            on(token.name),
            should,
            "token {}: {}",
            token.name,
            token.stands_for
        );
    }
    assert_eq!(stated, STATED);
}

#[test]
fn every_record_needs_tokens_that_exist_and_a_rule_record_always_the_signed_set() {
    use heartwood_difftest::ac_vectors::have::{TOKENS, needed};
    let vectors = Vectors::stored().expect("the stored vectors load");
    for (class, record) in vectors.records() {
        let tokens = needed(class, record, &vectors.setups);
        assert!(!tokens.is_empty(), "{}", record["id"]);
        for token in &tokens {
            assert!(TOKENS.iter().any(|t| t.name == *token), "{token}");
        }
        let rule = matches!(record["op"].as_str(), Some("apply" | "replay"));
        assert_eq!(tokens.contains("signed-records"), rule, "{}", record["id"]);
    }
}

#[test]
fn nothing_on_the_replay_path_reads_the_values_of_a_height() {
    // What is in force for a block is asked of the round-aware functions of the state crate.
    // `Milestones::at` answers by height alone, which is wrong where the height opens no round.
    let src = root().join("tools/difftest/src");
    for name in [
        "subjects/assets_replay.rs",
        "subjects/assets_apply.rs",
        "levels/activation.rs",
    ] {
        let text = std::fs::read_to_string(src.join(name)).expect("a source file");
        let code: String = (text.lines())
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for word in ["Milestones::at(", ".at(", "milestones.at"] {
            assert!(!code.contains(word), "{name} names {word}");
        }
        assert!(
            code.contains("params_of_round") || code.contains("params_after"),
            "{name} asks no round-aware function"
        );
    }
}
