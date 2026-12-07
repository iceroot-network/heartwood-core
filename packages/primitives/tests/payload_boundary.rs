//! The payload boundary: a payload is built only by `signing`, and no production source signs or
//! verifies raw bytes with the ML-DSA module. The `compile_fail` case is the doctest of
//! `heartwood_primitives::signing`; this file holds the scan of the workspace's sources for a raw
//! ML-DSA call site, with its own proof that it finds each form.
//!
//! `mldsa::sign_hedged` and `mldsa::verify` are public because the differential tools, the
//! benchmarks and the tests (none of them under `packages/*/src`) call them; nothing in a
//! package's sources may, except the module itself, `signing` (which builds the payload first) and
//! the self-test seam. Narrowing them behind a feature is for the stage that wires the node.

use std::fs;
use std::path::{Path, PathBuf};

/// The files that may call the ML-DSA module's own `sign_hedged` and `verify`: the module and its
/// self-test, `signing` (which builds the payload), the difftest seam of the roles, and the
/// signer and the verification algorithm of the peer-to-peer transport's TLS profile, and the TLS
/// payload constructor of `signing` itself (`signing/tls.rs`), which builds the CertificateVerify
/// input before it signs or verifies a byte.
const RAW_ALLOWED: [&str; 6] = [
    "packages/primitives/src/signing.rs",
    "packages/primitives/src/signing/tls.rs",
    "packages/primitives/src/mldsa/mod.rs",
    "packages/primitives/src/mldsa/selftest.rs",
    "packages/core/src/selftest_seams.rs",
    "packages/p2p/src/tls/keys.rs",
];

fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

/// Whether `text` names the ML-DSA module's raw signing or verification: a path ending in
/// `mldsa::sign_hedged` or `mldsa::verify` (not `verify_recorded` and the like), `sign_hedged`
/// anywhere (nothing else is called that), or `verify` or `sign_hedged` among the names a `use`
/// of the module brings in (`mldsa::{.., verify, ..}`).
fn names_raw_mldsa(text: &str) -> bool {
    let word_at = |haystack: &str, word: &str| {
        haystack.match_indices(word).any(|(at, _)| {
            let after = haystack[at + word.len()..].chars().next();
            let before = haystack[..at].chars().next_back();
            !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
                && !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
        })
    };
    if word_at(text, "sign_hedged") || text.contains("mldsa::verify(") {
        return true;
    }
    text.match_indices("mldsa::{").any(|(at, _)| {
        let list = &text[at..];
        let list = &list[..list.find('}').unwrap_or(list.len())];
        word_at(list, "verify") || word_at(list, "sign_hedged")
    }) || text
        .lines()
        .any(|line| line.contains("use ") && line.contains("mldsa::verify;"))
}

/// The files under `root/packages/*/src` outside the allowed files that name the raw ML-DSA calls.
fn call_sites(root: &Path) -> Vec<String> {
    let mut files = Vec::new();
    for package in fs::read_dir(root.join("packages"))
        .into_iter()
        .flatten()
        .flatten()
    {
        sources(&package.path().join("src"), &mut files);
    }
    let mut found = Vec::new();
    for file in files {
        let relative = file
            .strip_prefix(root)
            .unwrap_or(&file)
            .display()
            .to_string();
        let text = fs::read_to_string(&file).unwrap_or_default();
        let raw = !RAW_ALLOWED.contains(&relative.as_str())
            && !relative.starts_with("packages/primitives/src/mldsa/")
            && names_raw_mldsa(&text);
        if raw {
            found.push(relative);
        }
    }
    found.sort();
    found
}

#[test]
fn no_source_outside_the_allowed_files_names_the_raw_ml_dsa_calls() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    assert_eq!(call_sites(&root), Vec::<String>::new());
}

#[test]
fn the_scan_finds_each_form_of_a_raw_ml_dsa_call_in_a_scratch_copy() {
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR")).join("payload-boundary-raw");
    let _ = fs::remove_dir_all(&scratch);
    let src = scratch.join("packages/forger/src");
    fs::create_dir_all(&src).unwrap();
    for (name, text) in [
        (
            "path.rs",
            "fn f() { heartwood_primitives::mldsa::verify(p, k, key, m, s); }",
        ),
        (
            "signer.rs",
            "fn f() { let _ = sign_hedged(&seed, b\"x\"); }",
        ),
        (
            "braced.rs",
            "use heartwood_crypto::mldsa::{AfterAccept, verify};",
        ),
        ("single.rs", "use heartwood_crypto::mldsa::verify;"),
        (
            "multiline.rs",
            "use heartwood_crypto::mldsa::{\n    AfterAccept,\n    sign_hedged,\n};",
        ),
    ] {
        fs::write(src.join(name), text).unwrap();
    }
    // Names that only look alike are not call sites.
    for (name, text) in [
        ("recorded.rs", "fn f() { mldsa::verify_recorded(a, b, c); }"),
        (
            "other.rs",
            "use heartwood_crypto::mldsa::{AfterAccept, verify_recorded, signer};",
        ),
        (
            "scheme.rs",
            "fn f() { sig::verify(a, b); sig::sign_hedged_x(); }",
        ),
    ] {
        fs::write(src.join(name), text).unwrap();
    }
    assert_eq!(
        call_sites(&scratch),
        [
            "packages/forger/src/braced.rs",
            "packages/forger/src/multiline.rs",
            "packages/forger/src/path.rs",
            "packages/forger/src/signer.rs",
            "packages/forger/src/single.rs",
        ]
    );
    // The allowed files are not reported.
    fs::create_dir_all(scratch.join("packages/primitives/src/mldsa")).unwrap();
    fs::write(
        scratch.join("packages/primitives/src/mldsa/mod.rs"),
        "pub fn sign_hedged() {} pub fn verify() {} fn f() { mldsa::verify(1); }",
    )
    .unwrap();
    fs::write(
        scratch.join("packages/primitives/src/signing.rs"),
        "use crate::mldsa::{self, verify}; fn f() { mldsa::sign_hedged(); }",
    )
    .unwrap();
    assert_eq!(call_sites(&scratch).len(), 5);
}
