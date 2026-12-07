//! `heartwood forger confirm-record` runs the signature self-test before it dials the relay, as a
//! forger's start does: the authenticated link's handshake checks ML-DSA signatures, and in a
//! process whose self-test has not passed every check is refused ("the ML-DSA-65 self-test has not
//! passed in this process", the first D-7 drill of 30 Nov 2026). The command is run over a
//! one-node devnet that is initialised and never started, so no relay answers.

#![cfg(feature = "devnet")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The devnet's directory for `name`, empty.
fn root(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("confirm-record-selftest")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn heartwood() -> Command {
    Command::new(env!("CARGO_BIN_EXE_heartwood"))
}

/// The variables of `heartwood devnet env 1`, as `NAME=VALUE` lines.
fn node_env(devnet: &Path) -> Vec<(String, String)> {
    let output = heartwood()
        .args(["devnet", "--dir"])
        .arg(devnet)
        .args(["env", "1"])
        .output()
        .unwrap();
    assert!(output.status.success(), "devnet env 1");
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

/// `forger confirm-record` for the node's first validator, with `extra` set as well.
fn confirm_record(dir: &Path, extra: &[(&str, &str)]) -> Output {
    let devnet = dir.join("devnet");
    let keys = std::fs::read_to_string(devnet.join("node1/config/validators.json")).unwrap();
    let keys: serde_json::Value = serde_json::from_str(&keys).unwrap();
    let address = keys["validators"][0]["address"]
        .as_str()
        .unwrap()
        .to_owned();
    let home = dir.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let mut command = heartwood();
    command
        .args([
            "forger",
            "confirm-record",
            "--token",
            "node1",
            "--network",
            "devnet",
        ])
        .args(["--validator", &address, "--yes"])
        .envs(node_env(&devnet))
        .env("HOME", &home)
        .env_remove("OPENSSL_ia32cap")
        .env_remove("SSLKEYLOGFILE");
    for (name, value) in extra {
        command.env(name, value);
    }
    command.output().unwrap()
}

#[test]
fn confirm_record_runs_the_self_test_before_it_dials_the_relay() {
    let dir = root("dial");
    let prefix = std::env::var("HEARTWOOD_DEVNET_PREFIX").unwrap_or_else(|_| "127.10.9".into());
    let init = heartwood()
        .args([
            "devnet",
            "init",
            "--validators",
            "1",
            "--address-prefix",
            &prefix,
        ])
        .arg("--dir")
        .arg(dir.join("devnet"))
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "devnet init: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    // A variable that changes the libraries is refused by the self-test: the command reaches it.
    let refused = confirm_record(&dir, &[("OPENSSL_ia32cap", "0")]);
    let text = String::from_utf8_lossy(&refused.stderr).into_owned()
        + &String::from_utf8_lossy(&refused.stdout);
    assert_eq!(refused.status.code(), Some(1), "{text}");
    assert!(
        text.contains("the self-test refused the start: the variable OPENSSL_ia32cap is set"),
        "{text}"
    );

    // Without it the self-test passes and the command goes on to dial: it fails only because no
    // relay answers, never because the self-test has not passed.
    let dialled = confirm_record(&dir, &[]);
    let text = String::from_utf8_lossy(&dialled.stderr).into_owned()
        + &String::from_utf8_lossy(&dialled.stdout);
    assert_eq!(dialled.status.code(), Some(1), "{text}");
    assert!(!text.contains("self-test"), "{text}");
    assert!(text.contains("didn't respond"), "{text}");
    assert!(!text.contains("The record was written"), "{text}");
}
