//! The build has no TLS 1.2: `cargo tree -e features -i rustls` over the whole workspace names no
//! `tls12` feature, so no TLS 1.2 code is compiled into any binary. (`tls.rs` checks the library's
//! own list of versions; this checks the build that makes it.) Skipped with a message when `cargo`
//! cannot be started or cannot read the dependency graph offline.

#![cfg(feature = "node")]

use std::process::Command;

#[test]
fn the_dependency_graph_enables_no_tls_12_feature_of_rustls() {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "tree",
            "--locked",
            "--offline",
            "--workspace",
            "-e",
            "features",
            "-i",
            "rustls",
        ])
        .output();
    let Ok(output) = output else {
        eprintln!("cargo could not be started: skipped");
        return;
    };
    if !output.status.success() {
        eprintln!(
            "cargo tree failed: skipped\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let tree = String::from_utf8_lossy(&output.stdout);
    assert!(
        tree.contains("rustls feature \"std\"") || tree.contains("rustls v"),
        "the tree does not name rustls at all:\n{tree}"
    );
    assert!(
        !tree.contains("tls12"),
        "a tls12 feature is enabled:\n{tree}"
    );
}
