//! A relay and an indexer started with a soft limit of 256 open files, well below what their own
//! connection limits allow, serve 400 clients that each hold one connection and ask for the status
//! every two seconds, while the chain moves on, on a chain by height and on a chain by slot (run
//! with `cargo test -p heartwood-core --all-features --test open_files -- --ignored`, with the
//! address prefix of the worktree's loopback block in `HEARTWOOD_DEVNET_PREFIX`).
//!
//! Each role raises its soft limit to the hard limit at its start, before it opens a store or a
//! socket: every question is answered, the role neither stops nor restarts, and it applies blocks
//! all along. A relay whose hard limit is 256 too cannot raise it, and says so at its start with the
//! numbers. The soft limit is set for the child process with `prlimit` (util-linux), which needs no
//! privilege to lower a limit; the cases are skipped, with the reason printed, without it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::Instant;

/// The soft limit of open files the role starts with.
const SOFT: u64 = 256;
/// The clients.
const CLIENTS: usize = 400;
/// The clients that share one source address: the relay's API lets one address hold 16 connections.
const PER_ADDRESS: usize = 10;
/// How often a client asks.
const EVERY: Duration = Duration::from_secs(2);
/// How long the clients ask: about four blocks.
const ASKING: Duration = Duration::from_secs(32);
/// How long one question may wait for its answer.
const ANSWER_WAIT: Duration = Duration::from_secs(10);
/// The devnet's indexer port (`heartwood_cli::devnet::INDEXER_PORT`).
const INDEXER_PORT: u16 = 27_670;

/// The cases share the devnet's addresses: one at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// The first three bytes of the devnet's addresses.
fn prefix() -> [u8; 3] {
    let text = std::env::var("HEARTWOOD_DEVNET_PREFIX").unwrap_or_else(|_| "127.10.0".into());
    let bytes: Vec<u8> = text.split('.').map(|part| part.parse().unwrap()).collect();
    [bytes[0], bytes[1], bytes[2]]
}

/// The address `last` of the devnet's block.
fn address(last: u8) -> IpAddr {
    let [a, b, c] = prefix();
    IpAddr::V4(Ipv4Addr::new(a, b, c, last))
}

/// Node `k`'s address (`127.P.(10+k)`).
fn node_address(k: u8) -> IpAddr {
    address(10 + k)
}

/// `prlimit` is there; otherwise the case says why it is skipped.
fn have_prlimit() -> bool {
    let ran = Command::new("prlimit").arg("--version").output();
    let have = ran.is_ok_and(|output| output.status.success());
    if !have {
        println!("skipped: prlimit is not installed");
    }
    have
}

/// The soft and hard limits of open files of process `pid` (`/proc/<pid>/limits`); `(0, 0)` when
/// the process is gone.
fn open_files(pid: &str) -> (u64, u64) {
    let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/limits")) else {
        return (0, 0);
    };
    let row = text.lines().find_map(|l| l.strip_prefix("Max open files"));
    let mut fields = row
        .unwrap()
        .split_whitespace()
        .map(|f| f.parse().unwrap_or(u64::MAX));
    (fields.next().unwrap(), fields.next().unwrap())
}

/// A devnet of one validator node and one relay-only node in a directory of its own, stopped and
/// removed when it is dropped.
struct Devnet {
    root: PathBuf,
}

impl Devnet {
    fn init(name: &str, by_slot: bool) -> Devnet {
        let dir = format!("open-files-{name}-{}", std::process::id());
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(dir);
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let devnet = Devnet { root };
        let [a, b, c] = prefix();
        let prefix = format!("{a}.{b}.{c}");
        let mut args = vec!["init", "--validators", "1", "--relays", "1"];
        args.extend(["--address-prefix", &prefix, "--epoch-delay", "5"]);
        if by_slot {
            args.push("--rounds-by-slot");
        }
        devnet.run(&args);
        devnet
    }

    /// `heartwood devnet <args> --dir <root>`, which must succeed.
    fn run(&self, args: &[&str]) -> Output {
        self.run_with(&[], args)
    }

    /// [`Devnet::run`] under `prlimit` with `limits` when they are given.
    fn run_with(&self, limits: &[&str], args: &[&str]) -> Output {
        let binary = env!("CARGO_BIN_EXE_heartwood");
        let mut command = match limits {
            [] => Command::new(binary),
            _ => {
                let mut command = Command::new("prlimit");
                command.args(limits).arg("--").arg(binary);
                command
            }
        };
        let output = command
            .arg("devnet")
            .args(args)
            .arg("--dir")
            .arg(&self.root)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "devnet {args:?}: {text}");
        output
    }

    /// Node `k`'s first process (its relay): its pid and restarts, and the node's height.
    fn relay(&self, k: usize) -> (String, u64, u64) {
        let output = self.run(&["status", "--json"]);
        let status: Value = serde_json::from_slice(&output.stdout).unwrap();
        let node = &status["nodes"][k - 1];
        let relay = &node["processes"][0];
        let height = node["api"]["height"].as_u64().unwrap_or(0);
        let pid = relay["pid"].as_u64().map(|p| p.to_string());
        let pid = pid.unwrap_or_else(|| panic!("node {k}'s relay does not run: {status}"));
        (pid, relay["restarts"].as_u64().unwrap(), height)
    }

    /// Node `k`'s directory.
    fn node(&self, k: u32) -> PathBuf {
        self.root.join(format!("node{k}"))
    }
}

impl Drop for Devnet {
    fn drop(&mut self) {
        let _ = Command::new(env!("CARGO_BIN_EXE_heartwood"))
            .args(["devnet", "stop", "--kill", "--dir"])
            .arg(&self.root)
            .output();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// What the clients asked and what was answered.
#[derive(Default)]
struct Tally {
    asked: AtomicU64,
    answered: AtomicU64,
}

/// The status line's code of the answer read from `stream`, its body read to its end.
async fn answer(stream: &mut TcpStream) -> std::io::Result<u16> {
    let bad = || std::io::Error::other("not an HTTP answer");
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    let end = loop {
        if let Some(at) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(bad());
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8_lossy(&buffer[..end]).to_ascii_lowercase();
    let code = head
        .strip_prefix("http/1.1 ")
        .and_then(|rest| rest.get(..3));
    let code: u16 = code.and_then(|code| code.parse().ok()).ok_or_else(bad)?;
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"));
    let length: usize = length.and_then(|n| n.trim().parse().ok()).unwrap_or(0);
    let chunked = head.contains("transfer-encoding: chunked");
    let done = |buffer: &[u8]| match chunked {
        true => buffer.ends_with(b"0\r\n\r\n"),
        false => buffer.len() >= end + length,
    };
    while !done(&buffer) {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(bad());
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    Ok(code)
}

/// One client from `source`: one connection to `target`, kept open, and the question `request`
/// every [`EVERY`] until `until`. A question whose connection could not be made, or whose answer
/// did not come within [`ANSWER_WAIT`], is one without an answer; the connection is made again
/// for the next one.
async fn client(
    source: IpAddr,
    target: SocketAddr,
    request: Arc<Vec<u8>>,
    until: Instant,
    tally: Arc<Tally>,
) {
    let mut held: Option<TcpStream> = None;
    while Instant::now() < until {
        let next = Instant::now() + EVERY;
        tally.asked.fetch_add(1, Ordering::Relaxed);
        let asked = async {
            if held.is_none() {
                let socket = TcpSocket::new_v4()?;
                socket.bind(SocketAddr::new(source, 0))?;
                held = Some(socket.connect(target).await?);
            }
            let stream = held
                .as_mut()
                .ok_or_else(|| std::io::Error::other("no connection"))?;
            stream.write_all(&request).await?;
            answer(stream).await
        };
        match tokio::time::timeout(ANSWER_WAIT, asked).await {
            Ok(Ok(_)) => {
                tally.answered.fetch_add(1, Ordering::Relaxed);
            }
            _ => held = None,
        }
        tokio::time::sleep_until(next).await;
    }
}

/// [`CLIENTS`] clients asking `target` for its status with `body` for [`ASKING`], each address of
/// the block's `.180` and up held by [`PER_ADDRESS`] of them: the questions asked and answered.
fn ask(target: SocketAddr, body: &Value) -> (u64, u64) {
    let body = body.to_string();
    let request = format!(
        "POST /api/network/status HTTP/1.1\r\nHost: {target}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let request = Arc::new(request.into_bytes());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let tally = Arc::new(Tally::default());
    let until = Instant::now() + ASKING;
    runtime.block_on(async {
        let mut clients = Vec::new();
        for n in 0..CLIENTS {
            let source = address(180 + u8::try_from(n / PER_ADDRESS).unwrap());
            let task = client(
                source,
                target,
                Arc::clone(&request),
                until,
                Arc::clone(&tally),
            );
            clients.push(tokio::spawn(task));
            // The clients come in over the first two seconds.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        for task in clients {
            task.await.unwrap();
        }
    });
    let asked = tally.asked.load(Ordering::Relaxed);
    (asked, tally.answered.load(Ordering::Relaxed))
}

/// `POST /api<route>` of `body` to `at`, until it is answered 200 or `wait` has passed.
fn read(at: SocketAddr, route: &str, body: &Value, wait: Duration) -> Value {
    let deadline = Instant::now() + wait;
    let path = format!("/api{route}");
    loop {
        let bytes = body.to_string().into_bytes();
        let response = heartwood_cli::http::post(at, &path, &bytes, Duration::from_secs(5));
        if let Ok(answered) = &response
            && answered.status == 200
        {
            return serde_json::from_slice(&answered.body).unwrap();
        }
        assert!(Instant::now() < deadline, "{at}{path}: {response:?}");
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The body of a status question to the server at `at`: its network, from `/network/list`.
fn status_body(at: SocketAddr) -> Value {
    let list = read(at, "/network/list", &json!({}), Duration::from_secs(120));
    json!({ "network_identifier": list["network_identifiers"][0] })
}

/// The height a status answer reports.
fn current_index(answer: &Value) -> u64 {
    answer["sync_status"]["current_index"].as_u64().unwrap_or(0)
}

/// The hard limit of this process allows the case: the role could not raise its soft limit above
/// it, and the clients need files of their own.
fn hard_limit_allows() -> bool {
    let (_, hard) = open_files("self");
    let allows = hard >= 8_192;
    if !allows {
        println!("skipped: the hard limit of open files is {hard}");
    }
    allows
}

/// The relay of node 2, started with a soft limit of [`SOFT`] beside the forging node 1.
fn relay_case(name: &str, by_slot: bool) {
    let _one = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !have_prlimit() || !hard_limit_allows() {
        return;
    }
    let devnet = Devnet::init(name, by_slot);
    devnet.run(&["start", "--node", "1"]);
    let soft = format!("--nofile={SOFT}:");
    devnet.run_with(&[&soft], &["start", "--node", "2", "--keep-epoch"]);
    devnet.run(&["wait", "--height", "2", "--node", "2", "--timeout", "180"]);
    let target = SocketAddr::new(node_address(2), 27_669);
    let body = status_body(target);
    let (pid, restarts, height) = devnet.relay(2);
    let (soft, hard) = open_files(&pid);
    let (asked, answered) = ask(target, &body);
    let (pid_after, restarts_after, height_after) = devnet.relay(2);
    let row = format!(
        "{name}: soft limit {SOFT} at the start, {soft} of {hard} while serving; {CLIENTS} clients: \
         {answered} of {asked} questions answered; restarts {restarts} -> {restarts_after}, pid \
         {pid} -> {pid_after}, height {height} -> {height_after}"
    );
    println!("{row}");
    assert_eq!(soft, hard, "{row}");
    assert_eq!(answered, asked, "{row}");
    assert_eq!((pid_after, restarts_after), (pid, restarts), "{row}");
    assert!(height_after >= height + 2, "{row}");
}

/// A process killed when dropped.
struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Node 2 made an indexer of node 1's relay: the `indexer` profile of its `app.json` is its relay
/// profile without the pool and the API, with the indexer's server on the node's address.
fn make_indexer(devnet: &Devnet) {
    let path = devnet.node(2).join("config/app.json");
    let mut app: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let relay = app["relay"]["plugins"].as_array().unwrap().clone();
    let skipped = ["heartwood-pool", "heartwood-api"];
    let mut plugins: Vec<Value> = relay
        .into_iter()
        .filter(|entry| !skipped.contains(&entry["package"].as_str().unwrap()))
        .collect();
    for entry in &mut plugins {
        if entry["package"] == "heartwood-p2p" {
            entry["options"]["skipDiscovery"] = json!(true);
            entry["options"]["minimumNetworkReach"] = json!(1);
        }
    }
    let server = json!({ "http": { "host": node_address(2).to_string(), "port": INDEXER_PORT } });
    plugins.push(json!({ "package": "heartwood-indexer", "options": { "server": server } }));
    app["indexer"] = json!({ "plugins": plugins });
    std::fs::write(&path, serde_json::to_vec_pretty(&app).unwrap()).unwrap();
}

/// An indexer of node 1's relay on node 2, started with a soft limit of [`SOFT`].
fn indexer_case(name: &str, by_slot: bool) {
    let _one = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !have_prlimit() || !hard_limit_allows() {
        return;
    }
    let devnet = Devnet::init(name, by_slot);
    make_indexer(&devnet);
    devnet.run(&["start", "--node", "1"]);
    devnet.run(&["wait", "--height", "2", "--node", "1", "--timeout", "180"]);
    let output = devnet.run(&["env", "2"]);
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let env = text.lines().filter_map(|line| line.split_once('='));
    let log = std::fs::File::create(devnet.root.join("indexer.out")).unwrap();
    let child = Command::new("prlimit")
        .arg(format!("--nofile={SOFT}:"))
        .arg("--")
        .arg(env!("CARGO_BIN_EXE_heartwood"))
        .args(["indexer", "run", "--token", "node2", "--network", "devnet"])
        .envs(env)
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    let mut indexer = Killed(child);
    let pid = indexer.0.id().to_string();
    let target = SocketAddr::new(node_address(2), INDEXER_PORT);
    let body = status_body(target);
    let mut height = 0;
    for _ in 0..120 {
        height = current_index(&read(
            target,
            "/network/status",
            &body,
            Duration::from_secs(60),
        ));
        if height >= 2 {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let (asked, answered) = ask(target, &body);
    let exited = indexer.0.try_wait().unwrap();
    let (soft, hard) = match exited {
        None => open_files(&pid),
        Some(_) => (0, 0),
    };
    let after = match exited {
        None => current_index(&read(
            target,
            "/network/status",
            &body,
            Duration::from_secs(30),
        )),
        Some(_) => 0,
    };
    let out = std::fs::read_to_string(devnet.root.join("indexer.out")).unwrap_or_default();
    let tail: String = out.lines().rev().take(5).collect::<Vec<_>>().join(" | ");
    let row = format!(
        "{name}: soft limit {SOFT} at the start, {soft} of {hard} while serving; {CLIENTS} clients: \
         {answered} of {asked} questions answered; exit {exited:?}, height {height} -> {after}; \
         last lines: {tail}"
    );
    println!("{row}");
    assert!(exited.is_none(), "{row}");
    assert_eq!(soft, hard, "{row}");
    assert_eq!(answered, asked, "{row}");
    assert!(after >= height + 2, "{row}");
}

#[test]
#[ignore = "devnet"]
fn a_relay_by_height_held_to_256_open_files_at_its_start_serves_400_clients() {
    relay_case("relay-height", false);
}

#[test]
#[ignore = "devnet"]
fn a_relay_by_slot_held_to_256_open_files_at_its_start_serves_400_clients() {
    relay_case("relay-slot", true);
}

#[test]
#[ignore = "devnet"]
fn an_indexer_by_height_held_to_256_open_files_at_its_start_serves_400_clients() {
    indexer_case("indexer-height", false);
}

#[test]
#[ignore = "devnet"]
fn an_indexer_by_slot_held_to_256_open_files_at_its_start_serves_400_clients() {
    indexer_case("indexer-slot", true);
}

/// A relay whose hard limit is 256 as well keeps 256, and its log says so with what its connection
/// limits need: 1,024 API connections, 512 inbound peers and 256 files at rest.
#[test]
#[ignore = "devnet"]
fn a_relay_whose_hard_limit_is_256_says_so_at_its_start_with_the_numbers() {
    let _one = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !have_prlimit() {
        return;
    }
    let devnet = Devnet::init("relay-hard", false);
    let limit = format!("--nofile={SOFT}:{SOFT}");
    devnet.run_with(&[&limit], &["start", "--node", "2", "--no-wait"]);
    let line = "The limit of open files is 256 (hard limit 256), below the 1792 that this node's \
                connection limits need";
    let logs = devnet.node(2).join("log");
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let found = std::fs::read_dir(&logs)
            .into_iter()
            .flatten()
            .flatten()
            .any(|entry| {
                let text = std::fs::read(entry.path()).unwrap_or_default();
                String::from_utf8_lossy(&text).contains(line)
            });
        if found {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no line {line:?} in {}",
            logs.display()
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}
