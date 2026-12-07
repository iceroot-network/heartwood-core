//! The exit code 3 of the load commands: the node cannot be reached before any post, so that the
//! harness reads the run as NOT RUNNABLE. No network is used: the address is a loopback port that is
//! closed (it refuses at once), or a listener that answers nothing and hangs up.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};

mod ac_common;
use ac_common::{FEES, make};

fn devnet_dir() -> PathBuf {
    static MADE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    MADE.get_or_init(|| {
        make(
            "txgen-load-exit",
            true,
            &[
                "1:finality.rulesFrom=true".to_owned(),
                "2:seedbed.assets=true".to_owned(),
                "2:seedbed.timeLocks=true".to_owned(),
                "2:seedbed.htlc=true".to_owned(),
                "2:seedbed.swaps=true".to_owned(),
                "2:timeLocks.maxEntries=256".to_owned(),
                "2:timeLocks.minEntryWholeUnits=1".to_owned(),
                "2:htlc.minLockBlocks=10".to_owned(),
                format!("2:dynamicFees.addonBytes={FEES}"),
            ],
        );
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("txgen-load-exit")
    })
    .clone()
}

/// A loopback port nothing listens on, checked.
fn closed_port() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("its address");
    drop(listener);
    assert!(
        TcpStream::connect_timeout(&address, std::time::Duration::from_secs(2)).is_err(),
        "{address} is not closed"
    );
    address
}

fn run(node: SocketAddr, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_heartwood-txgen"))
        .arg("--dir")
        .arg(devnet_dir())
        .arg("--node")
        .arg(node.to_string())
        .args(args)
        .output()
        .expect("the command runs")
}

fn says_unreachable(out: &Output) -> bool {
    String::from_utf8_lossy(&out.stderr).contains("cannot be reached")
}

#[test]
fn load_setup_exits_3_when_the_node_refuses_the_connection() {
    let out = run(closed_port(), &["load-setup"]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(says_unreachable(&out), "{out:?}");
    assert!(out.stdout.is_empty(), "nothing was posted: {out:?}");
}

#[test]
fn ramp_exits_3_when_the_node_refuses_the_connection_for_every_mix() {
    for mix in ["root", "transfer", "soak"] {
        let out = run(closed_port(), &["ramp", "--mix", mix, "--steps", "1"]);
        assert_eq!(out.status.code(), Some(3), "{mix}: {out:?}");
        assert!(says_unreachable(&out), "{mix}: {out:?}");
        assert!(out.stdout.is_empty(), "{mix}: nothing was posted: {out:?}");
    }
}

#[test]
fn a_node_that_hangs_up_before_answering_is_not_reached_either() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let node = listener.local_addr().expect("its address");
    let hangup = std::thread::spawn(move || {
        // Two commands, each reading once before the first post.
        for _ in 0..2 {
            if let Ok((stream, _)) = listener.accept() {
                drop(stream);
            }
        }
    });
    let setup = run(node, &["load-setup"]);
    assert_eq!(setup.status.code(), Some(3), "{setup:?}");
    let ramp = run(node, &["ramp", "--mix", "root", "--steps", "1"]);
    assert_eq!(ramp.status.code(), Some(3), "{ramp:?}");
    hangup.join().expect("the listener ends");
}

#[test]
fn a_command_that_is_not_about_the_node_keeps_its_own_codes() {
    // The offline plan of a ramp posts nothing and needs no node: still 0.
    let out = Command::new(env!("CARGO_BIN_EXE_heartwood-txgen"))
        .arg("--dir")
        .arg(devnet_dir())
        .args([
            "--offline",
            "--tip",
            "1",
            "ramp",
            "--mix",
            "root",
            "--steps",
            "2",
        ])
        .output()
        .expect("the command runs");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
}

#[test]
fn load_setup_offline_prints_one_pay_and_its_default_seed_is_the_plan_s() {
    let out = Command::new(env!("CARGO_BIN_EXE_heartwood-txgen"))
        .arg("--dir")
        .arg(devnet_dir())
        .args(["--offline", "--tip", "30", "load-setup"])
        .output()
        .expect("the command runs");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    let pays: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("load-setup"))
        .collect();
    assert_eq!(pays.len(), 1, "{text}");
    assert!(pays[0].contains("TRANSFER"), "{text}");
    assert!(text.contains("count\tload-senders\t12"), "{text}");
    // With the seed named in full the same bytes come out: the default is the plan's seed.
    let named = Command::new(env!("CARGO_BIN_EXE_heartwood-txgen"))
        .arg("--dir")
        .arg(devnet_dir())
        .args([
            "--offline",
            "--tip",
            "30",
            "--seed",
            "stg-load",
            "load-setup",
        ])
        .output()
        .expect("the command runs");
    assert_eq!(out.stdout, named.stdout);
    let other = Command::new(env!("CARGO_BIN_EXE_heartwood-txgen"))
        .arg("--dir")
        .arg(devnet_dir())
        .args(["--offline", "--tip", "30", "--seed", "other", "load-setup"])
        .output()
        .expect("the command runs");
    assert_ne!(out.stdout, other.stdout);
}
