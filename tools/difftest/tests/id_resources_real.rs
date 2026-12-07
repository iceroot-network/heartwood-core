//! The resource sampler of a live run against real node-like processes.
//!
//! A node that holds a key makes itself not dumpable at start (`heartwood_cli::key::harden_process`,
//! which the relay, forger and core call before they read a seed), and the kernel then closes
//! `/proc/<pid>/fd` and `/proc/<pid>/io` to every process that is not root, whoever runs it. The
//! earlier tests of the sampler read the test process's own `/proc` entry, which is dumpable, so
//! they never saw that. Here the nodes are real child processes (this test binary run again, which
//! hardens itself the way a node does), the pid files are the devnet's, and the sampler is the
//! run's own: it must still yield readings for every node.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use heartwood_difftest::live_id::driver::{Clock, SystemClock};
use heartwood_difftest::live_id::flood_resources::{self, Procfs, Sampler};

/// Set in the environment of a child, which then only hardens itself and waits.
const CHILD: &str = "ID_RESOURCES_REAL_CHILD";
const READY: &str = "resources-real-child-ready";
const NODES: [u32; 3] = [1, 2, 3];

/// Not a test of its own: the body of the child processes. Run as a test it does nothing.
#[test]
fn the_process_that_the_sampler_reads() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    // What a node does before it reads a key.
    let hardened = heartwood_cli::key::harden_process();
    println!("{READY} {hardened}");
    // The parent kills this process once it has its readings; this bound is for a parent that died.
    std::thread::sleep(Duration::from_secs(60));
}

/// A scratch directory, removed when it goes out of scope, so a failing run leaves none behind.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch(name: &str) -> Scratch {
    let dir = std::env::temp_dir().join(format!("id-resources-real-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("a scratch directory");
    Scratch(dir)
}

/// A child process, killed (by its recorded handle) when it goes out of scope.
struct Node(Child);

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_node() -> Node {
    let exe = std::env::current_exe().expect("this test binary");
    let mut child = Command::new(exe)
        .args([
            "the_process_that_the_sampler_reads",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the child starts");
    let out = child.stdout.take().expect("a pipe");
    let mut lines = BufReader::new(out).lines();
    let hardened = loop {
        let line = lines
            .next()
            .expect("the child says it is ready")
            .expect("a line");
        // The test harness writes "test <name> ... " before the test's own output on the same line.
        if let Some((_, rest)) = line.split_once(READY) {
            break rest.trim().to_owned();
        }
    };
    assert_eq!(hardened, "true", "the child made itself not dumpable");
    Node(child)
}

fn write_pid(devnet: &Path, node: u32, pid: u32) {
    let file = flood_resources::pid_file(devnet, node, "relay");
    fs::create_dir_all(file.parent().expect("a directory")).expect("the run directory");
    fs::write(&file, format!("{pid}\n")).expect("a pid file");
}

fn is_root() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .and_then(|r| r.split_whitespace().next().map(str::to_owned))
        })
        .is_some_and(|uid| uid == "0")
}

#[test]
fn every_node_that_is_not_dumpable_still_has_a_series_of_three_readings() {
    let (devnet_dir, out_dir) = (scratch("devnet"), scratch("out"));
    let (devnet, out) = (devnet_dir.0.clone(), out_dir.0.clone());
    let nodes: Vec<Node> = NODES.iter().map(|_| start_node()).collect();
    for (&k, node) in NODES.iter().zip(&nodes) {
        write_pid(&devnet, k, node.0.id());
        // The premise: the harness cannot list this process's descriptors (a root harness can).
        let listed = fs::read_dir(format!("/proc/{}/fd", node.0.id())).is_ok();
        assert_eq!(
            listed,
            is_root(),
            "node {k}: /proc/<pid>/fd readable: {listed}"
        );
    }
    let since = SystemClock.now_ms();
    let sampler = Sampler::start(
        Procfs::default(),
        devnet.clone(),
        NODES.to_vec(),
        out.clone(),
        100,
        || SystemClock.now_ms(),
    );
    std::thread::sleep(Duration::from_millis(700));
    let written = sampler.stop().expect("the sampler ran");
    let series = flood_resources::read_series(&out, since).expect("the series");
    for k in NODES {
        let readings = series
            .get(&(k, "relay".to_owned()))
            .map_or(0, std::vec::Vec::len);
        assert!(
            readings >= 3,
            "node {k} has {readings} readings ({written} in all)"
        );
    }
    for ((node, _), readings) in &series {
        for r in readings {
            assert!(r.rss > 0 && r.threads > 0, "node {node}: {r:?}");
            assert!(r.fd_table.is_some_and(|n| n > 0), "node {node}: {r:?}");
            // Not dumpable: the descriptors are not counted and no figure is made up for them.
            assert_eq!(r.fds.is_some(), is_root(), "node {node}: {r:?}");
        }
    }
    let (lines, problems) = flood_resources::record(&out, &NODES, since).expect("the record");
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(lines.len(), NODES.len(), "{lines:?}");
    if !is_root() {
        assert!(
            lines.iter().all(|l| l.contains("fds not readable")),
            "{lines:?}"
        );
    }
    drop(nodes);
}
