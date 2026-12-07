//! The byte audit of a frozen devnet relay (`devnet.frozen`) that serves (feature `devnet`, run with
//! `make frozen-audit` or `cargo test -p heartwood-core --features devnet --test devnet_frozen_audit
//! -- --ignored`, with the address prefix of the worktree's loopback block in
//! `HEARTWOOD_DEVNET_PREFIX`).
//!
//! A devnet of one validator node and one relay-only node forges a few blocks over this tree's
//! binary and stops. Node 2's relay is frozen (its p2p entry's `devnet` block gets `"frozen": true`,
//! as the test peer writes it), node 1 loses its chain (`devnet reset 1`), and every file of node
//! 2's configuration and data directories is noted (path, size, SHA-256). Then node 2's relay runs
//! frozen and node 1 runs again: node 1 takes the whole chain from node 2 (its only peer: getStatus,
//! getCommonBlocks, getBlocks), forges on, posts its blocks to node 2 and, with the transactions of
//! `heartwood-txgen fund` in its pool, posts transactions to node 2; node 2 refuses both. The files
//! are noted again while node 2 serves, and once more after the devnet stopped.
//!
//! The chain store (`data/database/blockchain.db`) must be byte-identical in all three notes, and
//! every file that changed, appeared or went is named in [`NAMED`] with why, or the test fails.
//! `docs/operating.md` lists the same names beside the freeze.
//!
//! Every block is forged by the devnet's own forger and every transaction is built by the
//! generator from the public fixture's keys: nothing is crafted.

#![cfg(feature = "devnet")]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use heartwood_primitives::hash::sha256;
use serde_json::{Value, json};

/// The chain store of a node, relative to the node's directory.
const STORE: &str = "data/database/blockchain.db";

/// The chain store's write-ahead log, which must hold no frame while the frozen relay runs.
const STORE_LOG: &str = "data/database/blockchain.db-wal";

/// Every file of the frozen relay's configuration and data directories that may change, appear or
/// go while it serves and when it stops, relative to the node's directory, and why. Nothing else
/// may differ from the note taken before the relay started: the whole configuration directory
/// (`peers.json` with it) stays as it was, and no sanction record is written (the sanctions are
/// node-local memory, `p2p/src/conflict.rs`).
const NAMED: &[(&str, &str)] = &[
    (
        STORE_LOG,
        "the chain store's SQLite write-ahead log: the log an earlier run left (frames the store's \
         file already holds) is emptied when the store opens; it holds no frame while the frozen \
         relay runs (asserted), the store's file stays byte-identical and its rows are the same \
         before and after (asserted)",
    ),
    (
        "data/database/blockchain.db-shm",
        "the chain store's SQLite WAL index (shared memory): every open of the store rewrites its \
         header and read marks; it holds no chain data",
    ),
    (
        "data/pool/pool.sqlite-wal",
        "the transaction pool's SQLite write-ahead log: at its start the pool restores its stored \
         transactions (it deletes every row and writes the kept ones again in one transaction; here \
         there are none); the log goes at the stop and `data/pool/pool.sqlite` is byte-identical",
    ),
    (
        "data/pool/pool.sqlite-shm",
        "the transaction pool's SQLite WAL index (shared memory), there while the pool's store is open",
    ),
    (
        "data/run/relay.pid",
        "the relay's PID file, written at its start and removed at its stop",
    ),
    (
        "data/run/relay.state.json",
        "the supervisor's state record of the relay (its PID, start time and restarts)",
    ),
    (
        "data/run/relay.supervisor.lock",
        "the supervisor's lock, written with the supervisor's PID at each start",
    ),
];

/// The devnet's directory, empty.
fn root() -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("devnet-frozen-audit");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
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

/// Stops the devnet when dropped, whether the test passed or not.
struct Stop<'a>(&'a Path);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        let _ = Command::new(env!("CARGO_BIN_EXE_heartwood"))
            .args(["devnet", "stop", "--kill", "--dir"])
            .arg(self.0)
            .output();
    }
}

/// The transaction generator of this workspace, built into this target directory when it is not
/// there yet.
fn txgen() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let dir = exe.parent().and_then(Path::parent).unwrap().to_path_buf();
    let binary = dir.join("heartwood-txgen");
    if !binary.exists() {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let args = ["build", "--locked", "-p", "heartwood-txgen"];
        assert!(Command::new(cargo).args(args).status().unwrap().success());
    }
    binary
}

/// `POST /api<route>` with `body` on the API at `address`: the answer, when there is one.
fn post(address: &str, route: &str, body: &Value) -> Option<Value> {
    let mut stream = TcpStream::connect((address, 27669)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let body = body.to_string();
    let request = format!(
        "POST /api{route} HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    let (head, body) = response.split_once("\r\n\r\n")?;
    head.starts_with("HTTP/1.1 200").then_some(())?;
    serde_json::from_str(body).ok()
}

/// The network identifier of the relay at `address`.
fn network(address: &str) -> Option<Value> {
    let list = post(address, "/network/list", &json!({}))?;
    list["network_identifiers"].get(0).cloned()
}

/// The tip height of the relay at `address`.
fn tip(address: &str) -> Option<u64> {
    let body = json!({ "network_identifier": network(address)? });
    post(address, "/network/status", &body)?["current_block_identifier"]["index"].as_u64()
}

/// The id of block `height` of the relay at `address`.
fn block_id(address: &str, height: u64) -> Option<String> {
    let body = json!({
        "network_identifier": network(address)?,
        "block_identifier": { "index": height },
    });
    let block = post(address, "/block", &body)?;
    block["block"]["block_identifier"]["hash"]
        .as_str()
        .map(str::to_owned)
}

/// Wait until `done` holds, asking every half second for about `limit`; what it gave.
fn wait_for<T>(what: &str, limit: Duration, mut done: impl FnMut() -> Option<T>) -> T {
    let pause = Duration::from_millis(500);
    for _ in 0..=limit.as_millis() / pause.as_millis() {
        if let Some(value) = done() {
            return value;
        }
        std::thread::sleep(pause);
    }
    panic!("no {what} within {limit:?}");
}

/// A file's size and SHA-256 (hexadecimal); a symbolic link as its target.
type Note = BTreeMap<String, (u64, String)>;

/// Every file below `dir`, by its path relative to `base`.
fn note_into(base: &Path, dir: &Path, note: &mut Note) {
    for entry in fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).unwrap();
        let name = path
            .strip_prefix(base)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        if meta.is_dir() {
            note_into(base, &path, note);
        } else if meta.file_type().is_symlink() {
            let target = fs::read_link(&path).unwrap();
            note.insert(name, (0, format!("-> {}", target.display())));
        } else if meta.is_file() {
            // A file that went between the listing and the read is noted as gone.
            if let Ok(bytes) = fs::read(&path) {
                let digest = heartwood_primitives::hex::encode(&sha256(&bytes));
                note.insert(name, (meta.len(), digest));
            }
        }
    }
}

/// Every file of the node's configuration and data directories.
fn note(node: &Path) -> Note {
    let mut note = Note::new();
    for dir in ["config", "data"] {
        note_into(node, &node.join(dir), &mut note);
    }
    note
}

/// The files of `after` that differ from `before`: changed, appeared or gone.
fn differences(before: &Note, after: &Note) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    for (name, value) in after {
        match before.get(name) {
            None => out.push((name.clone(), "appeared")),
            Some(old) if old != value => out.push((name.clone(), "changed")),
            Some(_) => {}
        }
    }
    for name in before.keys().filter(|name| !after.contains_key(*name)) {
        out.push((name.clone(), "gone"));
    }
    out
}

/// The reason [`NAMED`] gives for `name`, if it names it.
fn named(name: &str) -> Option<&'static str> {
    NAMED
        .iter()
        .find_map(|(pattern, why)| (name == *pattern).then_some(*why))
}

/// Every row of every table of the chain store of the node, read from a copy of the store's files
/// (so that the node's own files are not opened): table by table in name order, each table's rows
/// sorted (some tables have no rowid), as SHA-256 of their values.
fn rows(node: &Path, copy: &Path) -> Vec<(String, String)> {
    let _ = fs::remove_dir_all(copy);
    fs::create_dir_all(copy).unwrap();
    for suffix in ["", "-wal", "-shm"] {
        let from = node.join(format!("{STORE}{suffix}"));
        if from.exists() {
            fs::copy(&from, copy.join(format!("blockchain.db{suffix}"))).unwrap();
        }
    }
    let connection = rusqlite::Connection::open(copy.join("blockchain.db")).unwrap();
    let mut tables: Vec<String> = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    tables.retain(|name| !name.starts_with("sqlite_"));
    let mut out = Vec::new();
    for table in tables {
        let mut statement = connection
            .prepare(&format!("SELECT * FROM \"{table}\""))
            .unwrap();
        let columns = statement.column_count();
        let mut lines = Vec::new();
        let mut query = statement.query([]).unwrap();
        while let Some(row) = query.next().unwrap() {
            let mut line = String::new();
            for column in 0..columns {
                let value: rusqlite::types::Value = row.get(column).unwrap();
                line.push_str(&format!("{value:?}|"));
            }
            lines.push(line);
        }
        lines.sort();
        let text = lines.join("\n");
        let digest = heartwood_primitives::hex::encode(&sha256(text.as_bytes()));
        out.push((table, digest));
    }
    out
}

/// The text of node `k`'s relay log.
fn relay_log(root: &Path, k: u32) -> String {
    let path = root.join(format!("node{k}/log/node{k}-devnet-relay-current.log"));
    fs::read_to_string(path).unwrap_or_default()
}

/// Make node 2's relay a frozen one: `"frozen": true` in the `devnet` block of its p2p entry.
fn freeze(node: &Path) {
    let path = node.join("config/app.json");
    let mut app: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let plugins = app["relay"]["plugins"].as_array_mut().unwrap();
    let p2p = plugins
        .iter_mut()
        .find(|plugin| plugin["package"] == "heartwood-p2p")
        .expect("a p2p entry");
    let devnet = p2p["options"]["devnet"]
        .as_object_mut()
        .expect("its devnet block");
    devnet.insert("frozen".into(), Value::Bool(true));
    fs::write(&path, serde_json::to_string_pretty(&app).unwrap() + "\n").unwrap();
}

#[test]
#[ignore = "devnet"]
fn a_frozen_relay_that_serves_leaves_its_store_unchanged_and_names_every_file_it_writes() {
    let prefix = std::env::var("HEARTWOOD_DEVNET_PREFIX").unwrap_or_else(|_| "127.19.31".into());
    let (one, two) = (format!("{prefix}.11"), format!("{prefix}.12"));
    let txgen = txgen();
    let root = root();
    let init = [
        "init",
        "--validators",
        "1",
        "--relays",
        "1",
        "--address-prefix",
        &prefix,
        "--epoch-delay",
        "5",
    ];
    devnet(&root, &init);
    let _stop = Stop(&root);
    devnet(&root, &["start"]);
    devnet(&root, &["wait", "--height", "6", "--timeout", "240"]);
    // The chain node 2 will serve: its ids from height 2 to its tip.
    let height = wait_for("tip of node 2", Duration::from_secs(30), || tip(&two));
    let ids: Vec<String> = (2..=height)
        .map(|h| wait_for("block id", Duration::from_secs(30), || block_id(&two, h)))
        .collect();
    devnet(&root, &["stop"]);

    let node = root.join("node2");
    freeze(&node);
    devnet(&root, &["reset", "1"]);
    let before = note(&node);
    assert!(before.contains_key(STORE), "{before:?}");
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR")).join("devnet-frozen-audit-rows");
    let rows_before = rows(&node, &scratch);
    assert!(!rows_before.is_empty());

    devnet(
        &root,
        &["start", "--node", "2", "--role", "relay", "--keep-epoch"],
    );
    devnet(&root, &["start", "--node", "1", "--keep-epoch"]);
    // Node 1 takes node 2's chain, then forges on and posts its blocks to node 2.
    wait_for("height above node 2's", Duration::from_secs(240), || {
        tip(&one).filter(|&tip| tip >= height + 3)
    });
    let taken: Vec<String> = (2..=height)
        .map(|h| wait_for("block id", Duration::from_secs(30), || block_id(&one, h)))
        .collect();
    assert_eq!(taken, ids, "node 1 holds the blocks node 2 served");
    // Transactions in node 1's pool, posted on to node 2.
    let funded = Command::new(&txgen)
        .arg("--dir")
        .arg(&root)
        .args(["--node", &format!("{one}:27669"), "fund"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&funded.stderr);
    assert!(funded.status.success(), "txgen fund: {text}");
    let log = wait_for("refusals in node 2's log", Duration::from_secs(120), || {
        let log = relay_log(&root, 2);
        let blocks = log.contains(&format!("{one} has downloaded"));
        let posted = log.contains("Devnet freeze: refused a block from ");
        let transactions = log.contains("Devnet freeze: refused transactions from ");
        (blocks && posted && transactions).then_some(log)
    });
    assert!(log.contains("Devnet freeze: this relay takes no block, tip or transaction"));
    // And it serves for a while longer.
    std::thread::sleep(Duration::from_secs(30));
    let serving = note(&node);
    devnet(&root, &["stop"]);
    let stopped = note(&node);

    let mut unnamed = Vec::new();
    for (when, after) in [
        ("while it serves", &serving),
        ("after it stopped", &stopped),
    ] {
        assert_eq!(
            after.get(STORE),
            before.get(STORE),
            "the chain store {when}"
        );
        let frames = after.get(STORE_LOG).map_or(0, |(size, _)| *size);
        assert_eq!(frames, 0, "the chain store's log holds no frame {when}");
        for (name, how) in differences(&before, after) {
            let (was, is) = (before.get(&name), after.get(&name));
            match named(&name) {
                Some(why) => println!("audit: {when}: {name} {how} ({was:?} -> {is:?}): {why}"),
                None => unnamed.push(format!("{when}: {name} {how} ({was:?} -> {is:?})")),
            }
        }
    }
    assert!(
        unnamed.is_empty(),
        "files no name covers:\n{}",
        unnamed.join("\n")
    );
    assert_eq!(
        rows(&node, &scratch),
        rows_before,
        "every row of the chain store"
    );
    let _ = fs::remove_dir_all(&scratch);
}
