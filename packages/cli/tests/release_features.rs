//! A release artefact is built without the devnet feature and without the test seams that sign
//! deterministically: the default features of the crates that make the binary name none of them,
//! and no regular dependency of those crates turns a seam on. (`make release-check` checks the
//! dependency graph of the library packages; this reads the manifests of the binary's crates.)

use std::fs;
use std::path::Path;

/// The text of the manifest of the crate `name` of the workspace.
fn manifest(name: &str) -> String {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(name);
    fs::read_to_string(dir.join("Cargo.toml")).unwrap()
}

/// The part of `text` from the line `[section]` to the next section header.
fn section<'a>(text: &'a str, section: &str) -> &'a str {
    let header = format!("[{section}]");
    let Some(start) = text.find(&header) else {
        return "";
    };
    let rest = &text[start + header.len()..];
    rest.find("\n[").map_or(rest, |end| &rest[..end])
}

/// The names in the `default = [...]` line of the `[features]` section.
fn defaults(text: &str) -> Vec<String> {
    let features = section(text, "features");
    let line = features
        .lines()
        .find(|line| line.trim_start().starts_with("default"))
        .unwrap_or_default();
    let list = line.split_once('[').map_or("", |(_, rest)| rest);
    let list = list.split_once(']').map_or(list, |(inside, _)| inside);
    list.split(',')
        .map(|name| name.trim().trim_matches('"').to_owned())
        .filter(|name| !name.is_empty())
        .collect()
}

#[test]
fn the_binary_crates_default_to_no_devnet_and_no_seam() {
    for krate in [
        "core",
        "cli",
        "p2p",
        "crypto",
        "primitives",
        "kernel",
        "forger",
    ] {
        let names = defaults(&manifest(krate));
        for forbidden in [
            "devnet",
            "mldsa-deterministic",
            "difftest",
            "test-child",
            "malicious",
        ] {
            assert!(
                !names.iter().any(|name| name == forbidden),
                "{krate} enables {forbidden} by default: {names:?}"
            );
        }
    }
}

#[test]
fn no_regular_dependency_of_a_binary_crate_turns_a_deterministic_signing_seam_on() {
    for krate in [
        "core",
        "cli",
        "p2p",
        "kernel",
        "forger",
        "pool",
        "blockchain",
        "database",
    ] {
        let text = manifest(krate);
        for table in ["dependencies", "build-dependencies"] {
            let regular = section(&text, table);
            assert!(
                !regular.contains("mldsa-deterministic"),
                "{krate} [{table}] enables a deterministic signing seam"
            );
        }
    }
}

#[test]
fn the_devnet_feature_is_the_one_switch_of_the_devnet_commands() {
    // The core crate's feature turns on the commands' and the peer-to-peer crate's.
    let core = manifest("core");
    let devnet = section(&core, "features")
        .lines()
        .find(|line| line.trim_start().starts_with("devnet"))
        .unwrap_or_default()
        .to_owned();
    assert!(devnet.contains("heartwood-cli/devnet"), "{devnet}");
    assert!(devnet.contains("heartwood-p2p/devnet"), "{devnet}");
}
