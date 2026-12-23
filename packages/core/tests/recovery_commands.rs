//! `pool clear`, `state clear` and `snapshot rollback` through the `heartwood` binary, in a
//! scratch home: each clear command writes its marker into the instance's temp directory and
//! nothing else, asks first unless it is forced, and `snapshot rollback` refuses an instance that
//! has no store. Ordinary invocations only.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// A fresh home for one test, under the target's temporary directory.
fn scratch(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("core-recovery")
        .join(test);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A `heartwood` command with `home` as its home and every directory of the instance under it.
fn heartwood(home: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_heartwood"));
    command.args(args).current_dir(home).env("HOME", home);
    for (name, dir) in [
        ("XDG_DATA_HOME", "data"),
        ("XDG_CONFIG_HOME", "config"),
        ("XDG_CACHE_HOME", "cache"),
        ("XDG_STATE_HOME", "state"),
    ] {
        command.env(name, home.join(dir));
    }
    for kind in ["CONFIG", "DATA", "CACHE", "LOG"] {
        command.env_remove(format!("HEARTWOOD_PATH_{kind}"));
    }
    command.env("HEARTWOOD_PATH_TEMP", home.join("temp"));
    command
}

fn run(home: &Path, args: &[&str]) -> Output {
    heartwood(home, args).output().unwrap()
}

const FLAGS: [&str; 4] = ["--token", "node1", "--network", "devnet"];

fn with_flags<'a>(words: &[&'a str]) -> Vec<&'a str> {
    words.iter().chain(&FLAGS).copied().collect()
}

#[test]
fn a_forced_clear_writes_only_its_marker_in_the_temp_directory() {
    for (words, marker, other) in [
        (
            ["pool", "clear", "--force"],
            "clear-pool.lock",
            "clear-saved-states.lock",
        ),
        (
            ["state", "clear", "--force"],
            "clear-saved-states.lock",
            "clear-pool.lock",
        ),
    ] {
        let home = scratch(marker);
        let out = run(&home, &with_flags(&words));
        assert!(
            out.status.success(),
            "{words:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let temp = home.join("temp");
        assert!(temp.join(marker).is_file(), "{words:?}");
        assert!(!temp.join(other).exists(), "{words:?}");
        assert_eq!(fs::metadata(temp.join(marker)).unwrap().len(), 0);
    }
}

#[test]
fn an_unforced_clear_writes_its_marker_only_after_a_yes() {
    let home = scratch("confirm");
    let marker = home.join("temp").join("clear-pool.lock");
    for (answer, written) in [("n\n", false), ("\n", false), ("y\n", true)] {
        let _ = fs::remove_dir_all(home.join("temp"));
        let mut child = heartwood(&home, &with_flags(&["pool", "clear"]))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(answer.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let asked = String::from_utf8_lossy(&out.stdout);
        assert!(
            asked.contains("Clear all unconfirmed transactions"),
            "{asked}"
        );
        assert_eq!(marker.exists(), written, "answer {answer:?}");
        assert_eq!(out.status.success(), written, "answer {answer:?}");
    }
}

#[test]
fn snapshot_rollback_refuses_an_instance_that_has_no_store() {
    let home = scratch("rollback");
    let out = run(
        &home,
        &with_flags(&["snapshot", "rollback", "--height", "5"]),
    );
    assert_eq!(out.status.code(), Some(1));
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("there is no store in"), "{said}");
}

/// While an indexer of the token runs it holds the relay's lock: `snapshot rollback` names the
/// indexer, not a relay that does not run, as `relay start` does.
#[test]
fn snapshot_rollback_names_the_indexer_that_holds_the_relays_lock() {
    use heartwood_cli::instance::{InstanceFlags, resolve};
    use heartwood_cli::supervisor::{run_dir, signals::take_lock};
    let home = scratch("rollback-held");
    let env = |name: &str| {
        let dir = match name {
            "HOME" => "",
            "XDG_DATA_HOME" => "data",
            "XDG_CONFIG_HOME" => "config",
            "XDG_CACHE_HOME" => "cache",
            "XDG_STATE_HOME" => "state",
            "HEARTWOOD_PATH_TEMP" => "temp",
            _ => return None,
        };
        Some(home.join(dir).display().to_string())
    };
    let flags = InstanceFlags {
        token: Some("node1".into()),
        network: Some("devnet".into()),
    };
    let indexer = resolve(heartwood_cli::Role::Indexer, &flags, &env, &home, &home).unwrap();
    run_dir(&indexer).unwrap();
    let _held = take_lock(&indexer.lock_path()).unwrap().unwrap();
    let out = run(
        &home,
        &with_flags(&["snapshot", "rollback", "--height", "5"]),
    );
    assert_eq!(out.status.code(), Some(1));
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("node1-devnet-indexer"), "{said}");
}
