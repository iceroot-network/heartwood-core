//! A cold restart of a halted network with the operator's own commands (run with `make
//! devnet-smoke`, which passes the address prefix of the worktree's loopback block in
//! `HEARTWOOD_DEVNET_PREFIX`): a three-node devnet forges, every process stops for longer than the
//! follower's freshness limit (three block times), so that no relay can report synced again until a
//! block is forged, and then each node runs `heartwood start all --forger`, as each validator's
//! host would, at the same time. Each run takes its relay, level with its peers on the old tip, as
//! a halted network and starts its forger, and the chain moves on, consistent across the relays.
//!
//! The same on a chain by slot, stopped for more than two rounds (53 seats of 8 s: a round is about
//! seven minutes, so each of these runs takes about twenty): every relay and forger stopped and
//! started, which leaves no relay that kept the validators' attestations, and only the forgers
//! stopped and started while the relays run on. The relay asks its forgers to attest the round of
//! its tip, which is then rounds behind their clocks, and the chain goes on only when they sign
//! it. The devnets of this file run one at a time.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

const VALIDATORS: u32 = 3;
const BLOCK_TIME: Duration = Duration::from_secs(8);
/// The seats of a devnet's chain, and so the slots of a round by slot.
const SEATS: u32 = 53;

/// Held by each test while its devnet runs: they share the loopback block of the address prefix.
static ONE_DEVNET: Mutex<()> = Mutex::new(());

/// A devnet's directory, empty, named for the test and this process; removed when dropped.
struct Root(PathBuf);

impl Root {
    fn new(name: &str) -> Root {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("halted-restart-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Root(dir)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Stops every process of the devnet when dropped.
struct Stop<'a>(&'a Path);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        let _ = Command::new(env!("CARGO_BIN_EXE_heartwood"))
            .args(["devnet", "stop", "--kill", "--dir"])
            .arg(self.0)
            .output();
    }
}

/// The loopback block of the devnet's addresses.
fn prefix() -> String {
    std::env::var("HEARTWOOD_DEVNET_PREFIX").unwrap_or_else(|_| "127.10.0".into())
}

/// `heartwood devnet <args> --dir <root>`, which must succeed.
fn devnet(root: &Path, args: &[&str]) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_heartwood"))
        .arg("devnet")
        .args(args)
        .arg("--dir")
        .arg(root)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "devnet {args:?}: {text}");
    output
}

/// The height the chain of `root` is consistent at across all its relays.
fn consistent_height(root: &Path) -> u32 {
    let status = devnet(root, &["status"]);
    let text = String::from_utf8_lossy(&status.stdout).into_owned();
    let height = text
        .split_once("chain consistent at height ")
        .and_then(|(_, rest)| rest.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|digits| digits.parse().ok());
    let counts = text
        .split_once(" (")
        .and_then(|(_, rest)| rest.split_once(" relays)"))
        .and_then(|(counts, _)| counts.split_once(" of "));
    assert!(matches!(counts, Some((a, b)) if a == b), "{text}");
    height.unwrap_or_else(|| panic!("no consistent height: {text}"))
}

/// The environment `heartwood devnet env` gives node `k`: its directories and its `.env`.
fn node_env(root: &Path, k: u32) -> Vec<(String, String)> {
    let output = devnet(root, &["env", &k.to_string()]);
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let pairs = text.lines().filter_map(|line| line.split_once('='));
    pairs.map(|(k, v)| (k.to_owned(), v.to_owned())).collect()
}

#[test]
#[ignore = "devnet"]
fn a_network_halted_past_the_freshness_limit_restarts_with_start_all_and_forges() {
    let _one = ONE_DEVNET.lock().unwrap_or_else(PoisonError::into_inner);
    let prefix = prefix();
    let scratch = Root::new("by-height");
    let root = scratch.0.clone();
    let count = VALIDATORS.to_string();
    let init = [
        "init",
        "--validators",
        &count,
        "--address-prefix",
        &prefix,
        "--epoch-delay",
        "5",
    ];
    devnet(&root, &init);
    let _stop = Stop(&root);
    devnet(&root, &["start"]);
    devnet(&root, &["wait", "--height", "6", "--timeout", "240"]);
    // A block may still come between this read and the stop: the chain stands at this height or
    // one above it.
    let halted = consistent_height(&root);
    devnet(&root, &["stop"]);

    // Three block times make every relay's tip too old to be synced; a margin on top.
    std::thread::sleep(BLOCK_TIME * 3 + Duration::from_secs(16));

    start_all(&root);

    // Three blocks forged after the halt at least.
    let wanted = (halted + 4).to_string();
    devnet(&root, &["wait", "--height", &wanted, "--timeout", "180"]);
    assert!(consistent_height(&root) >= halted + 4);
    devnet(&root, &["stop"]);
}

/// `heartwood start all --forger` on every validator node at once, as each validator's host runs
/// it after a halt: each must succeed and take its relay as a halted network.
fn start_all(root: &Path) {
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let runs: Vec<_> = (1..=VALIDATORS)
        .map(|k| {
            let token = format!("node{k}");
            let args = ["start", "all", "--forger", "--token", &token];
            Command::new(env!("CARGO_BIN_EXE_heartwood"))
                .args(args)
                .args(["--network", "devnet", "--sync-timeout", "5m"])
                .env("HOME", &home)
                .envs(node_env(root, k))
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    for run in runs {
        let output = run.wait_with_output().unwrap();
        let (out, err) = (
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(output.status.success(), "start all: {out}{err}");
        assert!(out.contains("halted network: "), "{out}");
        assert!(out.contains("started node"), "{out}");
    }
}

/// A devnet by slot of three validator nodes that has forged a few blocks, with the height it
/// stands at.
fn forging_by_slot(root: &Path) -> u32 {
    let (prefix, count) = (prefix(), VALIDATORS.to_string());
    let init = [
        "init",
        "--validators",
        &count,
        "--address-prefix",
        &prefix,
        "--epoch-delay",
        "30",
        "--rounds-by-slot",
    ];
    devnet(root, &init);
    devnet(root, &["start"]);
    devnet(root, &["wait", "--height", "4", "--timeout", "300"]);
    consistent_height(root)
}

/// Longer than two rounds by slot, so that the round of the clock is at least two rounds past the
/// round of the tip whatever slot of its round the tip was in; a margin on top.
fn more_than_two_rounds() -> Duration {
    BLOCK_TIME * (2 * SEATS) + Duration::from_secs(40)
}

/// Takes about twenty minutes, as the next one does.
#[test]
#[ignore = "devnet"]
fn a_network_by_slot_with_every_relay_and_forger_stopped_for_over_two_rounds_restarts_and_forges() {
    let _one = ONE_DEVNET.lock().unwrap_or_else(PoisonError::into_inner);
    let scratch = Root::new("by-slot-all");
    let root = scratch.0.as_path();
    let _stop = Stop(root);
    // Stopped as soon as it is read: the chain stands at this height or one above it.
    let halted = forging_by_slot(root);
    devnet(root, &["stop"]);
    std::thread::sleep(more_than_two_rounds());

    // No relay ran in between: no attestation is left, every one must be signed again.
    start_all(root);
    let wanted = (halted + 4).to_string();
    devnet(root, &["wait", "--height", &wanted, "--timeout", "300"]);
    assert!(consistent_height(root) >= halted + 4);
    devnet(root, &["stop"]);
}

#[test]
#[ignore = "devnet"]
fn a_network_by_slot_with_its_forgers_stopped_for_over_two_rounds_forges_again() {
    let _one = ONE_DEVNET.lock().unwrap_or_else(PoisonError::into_inner);
    let scratch = Root::new("by-slot-forgers");
    let root = scratch.0.as_path();
    let _stop = Stop(root);
    let halted = forging_by_slot(root);
    devnet(root, &["stop", "--role", "forger"]);
    std::thread::sleep(more_than_two_rounds());

    devnet(root, &["start", "--role", "forger", "--keep-epoch"]);
    let wanted = (halted + 4).to_string();
    devnet(root, &["wait", "--height", &wanted, "--timeout", "300"]);
    assert!(consistent_height(root) >= halted + 4);
    devnet(root, &["stop"]);
}
