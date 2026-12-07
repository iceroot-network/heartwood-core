//! The plaintext rule fails closed where it matters: no code that a node runs reads a key file
//! through a loader that accepts plaintext without being asked. `load_keys`, `ValidatorKeysV2::load`
//! and `ValidatorKeysV2::parse` read as a devnet does (they are for tests and the fuzz target); a
//! node's code (the commands, the forger and relay roles) goes through `load_keys_for` and
//! `load_with`, which take the network's policy.

use std::fs;
use std::path::{Path, PathBuf};

fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|e| e == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn no_code_a_node_runs_reads_a_key_file_as_a_devnet_without_asking() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for krate in ["core", "cli"] {
        sources(&root.join(krate).join("src"), &mut files);
    }
    // The forger's own production code, besides the loaders themselves and the difftest child.
    for name in [
        "forger_service.rs",
        "key_signer.rs",
        "attestation.rs",
        "client.rs",
        "options.rs",
    ] {
        files.push(root.join("forger/src").join(name));
    }
    let banned = [
        "load_keys(",
        "ValidatorKeysV2::load(",
        "ValidatorKeysV2::parse(",
        "Plaintext::Allowed",
        // The relay's node key: the loaders that take no policy are for tests and tools.
        "node_key::load(",
        "node_key::parse(",
        "NodeIdentity::load(",
    ];
    for file in files {
        let text = fs::read_to_string(&file).unwrap();
        for word in banned {
            let at = text.find(word);
            assert!(
                at.is_none(),
                "{} reads keys as a devnet does: {word}",
                file.display()
            );
        }
    }
}
