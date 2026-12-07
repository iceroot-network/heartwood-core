//! The memory curve of the connect cycles of `wire_cycles`: the same cycle (a client dials a relay
//! over real TLS on loopback, asks one question and closes), run in one process for `CURVE_CYCLES`
//! cycles (default 100) and measured every `CURVE_STEP` cycles (default 50). A leak grows with the
//! number of cycles; a one-time growth (allocator arenas, first-use caches) levels off. Each
//! checkpoint prints one line: cycles done, resident memory, anonymous memory, the heap segment,
//! threads, descriptors, live tasks, the recorded events and the recorded peer calls. The test fails on a socket or a task
//! left behind, never on memory: the curve is the evidence, read by a person. Every peer is a node
//! of this crate with a key of its own; nothing is crafted.
//!
//! Run: `CURVE_CYCLES=4000 cargo test -p heartwood-p2p --features difftest --test wire_curve --
//! --nocapture`. `CURVE_QUIET_MS` waits that long (default 300) before each reading, so that a
//! closing session's writer is finished. With `CURVE_SETTLE=1` each reading waits (up to 40 s)
//! until the live tasks are back at their baseline, the state in which `wire_cycles` reads. With `CURVE_UNRECORDED=1` the server's two test doubles
//! that keep a record of every call (the sockets' events, the peer side's calls and the route
//! handlers' requests, each of which grows by a few entries a cycle) are replaced by doubles that keep a count only: what is left
//! of the curve is the server's, the TLS stack's and the allocator's.

#![cfg(all(feature = "node", feature = "difftest", target_os = "linux"))]

mod server_support;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::future::BoxFuture;
use heartwood_p2p::Peer;
use heartwood_p2p::monitor::CleanseOptions;
use heartwood_p2p::node_services::PeerSide;
use heartwood_p2p::scoring::Violation;
use heartwood_p2p::server::seams::{
    RouteHandlers, ServerRefusal, ServerRequest, SessionEvents, SessionId,
};
use heartwood_p2p::server::{P2pServer, ServerParts};
use heartwood_primitives::Address;

use heartwood_p2p::errors::SessionError;
use heartwood_p2p::nes::{ConnectOptions, Session};
use heartwood_p2p::server::ServerOptions;
use heartwood_p2p::server::wire::NodeWire;
use heartwood_p2p::testing::server::StubAnswer;
use heartwood_p2p::tls::{self, NodeIdentity};
use heartwood_p2p::transport::Dial;
use heartwood_p2p_wire::RouteId;
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use server_support::*;
use tokio::sync::watch;
use tokio::time::sleep;
use zeroize::Zeroizing;

const SOURCES: u8 = 8;

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
}

fn number(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|text| text.parse().ok())
        .filter(|count| *count > 0)
        .unwrap_or(default)
}

fn descriptors() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("the process's descriptors")
        .count()
}

/// A `Key:   123 kB` field of a /proc file, in bytes.
fn field(text: &str, key: &str) -> u64 {
    text.lines()
        .find_map(|line| line.strip_prefix(key))
        .and_then(|rest| rest.trim_start_matches(':').split_whitespace().next())
        .and_then(|digits| digits.parse::<u64>().ok())
        .map_or(0, |kib| kib * 1024)
}

/// The [heap] segment's resident bytes, from /proc/self/smaps.
fn heap_resident() -> u64 {
    let smaps = std::fs::read_to_string("/proc/self/smaps").expect("the process's maps");
    let mut inside = false;
    for line in smaps.lines() {
        if line.contains("[heap]") {
            inside = true;
        } else if inside && line.starts_with("Rss:") {
            return field(line, "Rss");
        }
    }
    0
}

struct Reading {
    resident: u64,
    anonymous: u64,
    heap: u64,
    threads: u64,
}

fn reading() -> Reading {
    let rollup = std::fs::read_to_string("/proc/self/smaps_rollup").expect("the rollup");
    let status = std::fs::read_to_string("/proc/self/status").expect("the status");
    Reading {
        resident: field(&rollup, "Rss"),
        anonymous: field(&rollup, "Anonymous"),
        heap: heap_resident(),
        threads: status
            .lines()
            .find_map(|line| line.strip_prefix("Threads:"))
            .and_then(|rest| rest.trim().parse().ok())
            .unwrap_or(0),
    }
}

async fn session_over(address: SocketAddr, dial: Dial) -> Result<Session, SessionError> {
    let options = ConnectOptions {
        retries: 0,
        ..ConnectOptions::default()
    };
    let hook = Arc::new(|_: SessionError| {});
    let (session, connected) = Session::connect(address, options, hook, dial);
    connected.await.map(|()| session)
}

/// The sockets' events, counted and not kept.
#[derive(Default)]
struct CountedEvents {
    opened: AtomicUsize,
    closed: AtomicUsize,
}

impl SessionEvents for CountedEvents {
    fn opened(&self, _: SessionId, _: IpAddr) {
        self.opened.fetch_add(1, Ordering::Relaxed);
    }

    fn closed(&self, _: SessionId, _: IpAddr) {
        self.closed.fetch_add(1, Ordering::Relaxed);
    }
}

/// Route handlers that answer every request with the same payload and keep no record of it.
struct FixedHandlers;

impl RouteHandlers for FixedHandlers {
    fn handle(
        &self,
        _: RouteId,
        _: ServerRequest,
    ) -> BoxFuture<'_, Result<Vec<u8>, ServerRefusal>> {
        Box::pin(async { Ok(vec![1]) })
    }
}

/// A peer side that knows no peer and keeps nothing.
struct ForgetfulPeers;

impl PeerSide for ForgetfulPeers {
    fn accept(&self, _: IpAddr, _: u16) {}
    fn is_peer(&self, _: IpAddr) -> bool {
        false
    }
    fn record_version(&self, _: IpAddr, _: &str) {}
    fn mark_stale(&self, _: IpAddr) {}
    fn record_violation(&self, _: IpAddr, _: Violation) {}
    fn peers(&self) -> Vec<Peer> {
        Vec::new()
    }
    fn remove_validators(&self, _: &[Address]) {}
    fn is_cold_start(&self) -> bool {
        false
    }
    fn complete_cold_start(&self) {}
    fn cleanse(&self, _: CleanseOptions) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// The sockets the server has reported closed (from the recorded events, or the count).
fn closed(bench: &Bench, counted: &Option<Arc<CountedEvents>>) -> usize {
    match counted {
        Some(counted) => counted.closed.load(Ordering::Relaxed),
        None => bench
            .fakes
            .events
            .events()
            .iter()
            .filter(|(_, _, open)| !open)
            .count(),
    }
}

/// The default handshake limits without a share per block: the cycles of this test come from eight
/// sources of one /24, which that share would hold to 62 handshakes in 10 s, and the test is about
/// what a connection leaves behind.
fn no_block_share() -> heartwood_p2p::server::handshake_limit::HandshakeLimits {
    heartwood_p2p::server::handshake_limit::HandshakeLimits {
        per_block: u32::MAX,
        ..heartwood_p2p::server::handshake_limit::HandshakeLimits::default()
    }
}

#[tokio::test]
async fn memory_curve_of_the_connect_cycles() {
    mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    let (server_id, client_id) = (identity(1), identity(2));
    let server_wire = NodeWire::without_hello(&server_id, None, Arc::default()).expect("a wire");
    let options = ServerOptions {
        host: IpAddr::V4(Ipv4Addr::new(127, 11, 2, 1)),
        ..options()
    };
    let unrecorded = std::env::var("CURVE_UNRECORDED").is_ok_and(|value| value == "1");
    let counted = unrecorded.then(|| Arc::new(CountedEvents::default()));
    let bench = match &counted {
        None => Bench::with_wire(options, server_wire.wire.with_limits(no_block_share())).await,
        Some(counted) => {
            let fakes = Fakes::new();
            let parts = ServerParts {
                options,
                node: fakes.node.clone(),
                peers: Arc::new(ForgetfulPeers),
                handlers: Arc::new(FixedHandlers),
                events: counted.clone(),
                scoring: Arc::default(),
            };
            let clock = fakes.clock.clone();
            let server = P2pServer::bind_wire_with_clock(parts, clock, server_wire.wire)
                .await
                .unwrap();
            Bench {
                server: Arc::new(server),
                fakes,
            }
        }
    };
    bench
        .fakes
        .handlers
        .answer(RouteId::GetStatus, StubAnswer::Payload(vec![1]));
    let (stop, signal) = watch::channel(false);
    let serving = Arc::clone(&bench.server);
    let task = tokio::spawn(async move { serving.serve(signal).await });
    let address = bench.server.local_addr();

    let dials: Vec<tls::DialExpecting> = (0..SOURCES)
        .map(|k| {
            let source = IpAddr::V4(Ipv4Addr::new(127, 11, 1, 10 + k));
            let wire =
                NodeWire::without_hello(&client_id, Some(source), Arc::default()).expect("a wire");
            wire.dial_expecting
        })
        .collect();
    let expected = server_id.node_id();
    let cycle = |count: usize| {
        let dial_expecting = Arc::clone(&dials[count % dials.len()]);
        let bench = &bench;
        let counted = counted.clone();
        async move {
            let dial: Dial = Arc::new(move |to| dial_expecting(to, expected));
            let session = session_over(address, dial).await.expect("a session opens");
            let reply = session
                .request(
                    RouteId::GetStatus,
                    status_request(VERSION),
                    Duration::from_secs(5),
                    0,
                )
                .await;
            assert_eq!(reply, Ok(vec![1]), "cycle {count}");
            drop(session);
            let mut waited = 0;
            while closed(bench, &counted) < count + 1 {
                sleep(Duration::from_millis(5)).await;
                waited += 5;
                assert!(waited < 5_000, "cycle {count}: the server never closed it");
            }
            bench.fakes.clock.advance(100);
        }
    };

    let settle = std::env::var("CURVE_SETTLE").is_ok_and(|value| value == "1");
    let total = number("CURVE_CYCLES", 100);
    let step = number("CURVE_STEP", 50);
    let quiet = Duration::from_millis(number("CURVE_QUIET_MS", 300) as u64);
    let metrics = tokio::runtime::Handle::current().metrics();
    sleep(Duration::from_millis(100)).await;
    let tasks = metrics.num_alive_tasks();
    let sockets_before = descriptors();
    println!(
        "curve: cycles resident anonymous heap threads sockets tasks events calls (bytes; baseline tasks {tasks}, sockets {sockets_before})"
    );
    let mut done = 0;
    let print = |done: usize, bench: &Bench| {
        let (events, calls) = (
            bench.fakes.events.events().len(),
            bench.fakes.peers.calls().len(),
        );
        let now = reading();
        println!(
            "curve: {done} {} {} {} {} {} {} {events} {calls}",
            now.resident,
            now.anonymous,
            now.heap,
            now.threads,
            descriptors(),
            metrics.num_alive_tasks(),
        );
    };
    print(done, &bench);
    while done < total {
        for _ in 0..step.min(total - done) {
            cycle(done).await;
            done += 1;
        }
        sleep(quiet).await;
        if settle {
            let mut waited = Duration::ZERO;
            while metrics.num_alive_tasks() != tasks && waited < Duration::from_secs(40) {
                sleep(Duration::from_millis(250)).await;
                waited += Duration::from_millis(250);
            }
        }
        print(done, &bench);
    }

    let mut waited = Duration::ZERO;
    while metrics.num_alive_tasks() != tasks && waited < Duration::from_secs(35) {
        sleep(Duration::from_millis(250)).await;
        waited += Duration::from_millis(250);
    }
    print(done, &bench);
    assert_eq!(descriptors(), sockets_before, "sockets after {done} cycles");
    assert_eq!(
        metrics.num_alive_tasks(),
        tasks,
        "tasks after {done} cycles"
    );

    stop.send(true).expect("the server is listening");
    task.await.expect("the server stops");
}
