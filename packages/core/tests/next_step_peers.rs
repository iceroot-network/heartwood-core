//! A node whose release knows only the first of two scheduled protocol steps, started while its
//! peers are past that step (run with `make devnet-next-step`, which passes the address prefix of
//! the worktree's loopback block in `HEARTWOOD_DEVNET_PREFIX`). Five nodes: four validator nodes
//! whose milestones set protocol 2 from height 68 and 3 from 86, and a relay-only node whose
//! milestones set only the step at 68. The four forge past 68; then the fifth starts from its
//! genesis block. It states protocol 1 with the step to 2 at 68 next, and they state 2 with the
//! step to 3 at 86 next, a step it does not know: it takes them as ordinary peers, syncs to their
//! tip below 86 and warns of the step it does not know. With blocks of 8 s the run takes about
//! twelve minutes, so `binary-tests` leaves it out.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The heights of the two steps.
const FIRST_STEP: u32 = 68;
const SECOND_STEP: u32 = 86;

/// A devnet's directory, empty, named for this process; removed when dropped.
struct Root(PathBuf);

impl Root {
    fn new() -> Root {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("next-step-peers-{}", std::process::id()));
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

/// `heartwood devnet wait --height <height> --node <node>`: the height node `node` reached.
fn wait(root: &Path, height: u32, node: u32, timeout: u32) -> u32 {
    let (height, node, timeout) = (height.to_string(), node.to_string(), timeout.to_string());
    let args = [
        "wait",
        "--height",
        &height,
        "--node",
        &node,
        "--timeout",
        &timeout,
    ];
    let output = devnet(root, &args);
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let reached = text
        .trim()
        .strip_prefix("height ")
        .and_then(|h| h.parse().ok());
    reached.unwrap_or_else(|| panic!("no height in {text:?}"))
}

#[test]
#[ignore = "devnet"]
fn a_node_that_knows_only_the_first_of_two_steps_syncs_from_peers_past_it() {
    let prefix = std::env::var("HEARTWOOD_DEVNET_PREFIX").unwrap_or_else(|_| "127.10.0".into());
    let root = Root::new();
    let root = root.0.as_path();
    let first = format!("{FIRST_STEP}:protocolVersion=2");
    let init = [
        "init",
        "--validators",
        "4",
        "--relays",
        "1",
        "--address-prefix",
        &prefix,
        "--epoch-delay",
        "5",
        "--milestone-entry",
        &first,
    ];
    devnet(root, &init);
    // The release of the four validator nodes knows the second step too; node 5's does not.
    let entry = root.join("second-step.json");
    let text = format!(r#"{{"height": {SECOND_STEP}, "protocolVersion": 3}}"#);
    std::fs::write(&entry, text).unwrap();
    let entry = entry.to_str().unwrap();
    devnet(
        root,
        &["milestone-append", "--nodes", "1,2,3,4", "--entry", entry],
    );
    let _stop = Stop(root);
    devnet(
        root,
        &[
            "start", "--node", "1", "--node", "2", "--node", "3", "--node", "4",
        ],
    );

    // Two blocks past the first step: the four state (2, next 86 -> 3).
    let past = wait(root, FIRST_STEP + 2, 1, 900);
    assert!(past < SECOND_STEP, "the run is too late: height {past}");

    // Node 5 starts from its genesis block and states (1, next 68 -> 2). Its peers' blocks come
    // every 8 s: it must reach their height before they reach the second step.
    devnet(root, &["start-node", "5"]);
    let synced = wait(root, past, 5, 90);
    assert!(synced >= past && synced < SECOND_STEP, "node 5 at {synced}");

    // It takes the step to 3 at 86 for an activation it does not know, and says so.
    let logs = devnet(root, &["logs", "--node", "5", "--lines", "100000"]);
    let logs = String::from_utf8_lossy(&logs.stdout);
    let warning = format!(
        "announces an activation at height {SECOND_STEP} to protocol version 3 that this node does not know"
    );
    assert!(logs.contains(&warning), "no warning in node 5's log");
    devnet(root, &["stop"]);
}
