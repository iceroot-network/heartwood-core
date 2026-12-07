//! A leak gate over the node's own hello path. Two well-formed nodes of one chain, each built the
//! way a node is built (a key, a listener that judges the hello of every connection, a dial that
//! states the node's hello from its chain), run `CYCLES` connections through the production
//! handshake: a dialer connects over real TLS on loopback, states its hello, asks one question
//! (the route handler is spawned for it) and closes. The cycles come from thirty-two source
//! addresses with a key of their own each, so the listener's own limits are not what ends a run.
//!
//! What it reads is what the freed heap of the process cannot hide: the live bytes and the live
//! allocations at the process's allocator (a counting wrapper over the system allocator that
//! exists in this test binary alone), read at each checkpoint and at the end, after the listener's
//! tasks have ended (each cycle waits for the server to close its session; the settle step waits
//! for the live tasks).
//! A task that has not ended is waited for by its count, with no guess at a time: the live tasks
//! of the runtime must return to their number before the first cycle. After a warm-up the
//! reference is taken; at the end the live bytes may stand no more than [`BYTES_ALLOWANCE`] above
//! the reference and the live allocations no more than [`ALLOCATIONS_ALLOWANCE`] above theirs.
//! Resident memory is printed and never asserted: the freed heap that is already resident takes a
//! small leak in without the process growing, which is why the process-level readings of
//! `wire_cycles` and `wire_curve` cannot see one. The sockets and tasks at the end must be those
//! at the start.
//!
//! `CYCLES` (default 60; the long run is 4000) sets the number of measured cycles after the
//! warm-up, `LEAK_STEP` the cycles between two readings (default an eighth of `CYCLES`). Alone in
//! its file: the allocator and the counts are the process's, and the test needs a process of its
//! own. `CYCLES=4000 cargo test -p heartwood-p2p --all-features --test wire_leak -- --nocapture`.
//! Every peer is a node of this crate with a key of its own; nothing is crafted.

#![cfg(all(feature = "node", feature = "difftest", target_os = "linux"))]

mod leak_support;
mod server_support;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use heartwood_p2p::NodeServices;
use heartwood_p2p::errors::SessionError;
use heartwood_p2p::handshake::{HelloIdentity, HelloSource, dialer_hellos};
use heartwood_p2p::nes::{ConnectOptions, Session};
use heartwood_p2p::server::wire::NodeWire;
use heartwood_p2p::server::{P2pServer, ServerOptions, ServerParts};
use heartwood_p2p::tls::{NodeIdentity, PeerPins};
use heartwood_p2p::transport::Dial;
use heartwood_p2p_wire::RouteId;
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use leak_support::*;
use server_support::*;
use tokio::sync::watch;
use tokio::time::sleep;
use zeroize::Zeroizing;

/// The addresses the cycles come from: a source may open 20 connections in 10 s.
const SOURCES: u8 = 32;
/// The warm-up, in cycles: the node's caches, pools and set-up have reached their size.
const WARM_UP: usize = 100;
/// The most the live bytes may stand above the reference at the end.
const BYTES_ALLOWANCE: u64 = 4 * 1024;
/// The most the live allocations may stand above the reference at the end.
const ALLOCATIONS_ALLOWANCE: u64 = 16;
/// The longest the tasks of closed sessions are waited for.
const SETTLE_LIMIT: Duration = Duration::from_secs(45);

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

/// One dialer: its dial, its hello source and the address it dials from.
struct Dialer {
    dial: Dial,
    hellos: HelloSource,
}

/// Waits until the live tasks of the runtime are back at `tasks`: the condition, not a time.
async fn settle(metrics: &tokio::runtime::RuntimeMetrics, tasks: usize) {
    let mut waited = Duration::ZERO;
    while metrics.num_alive_tasks() != tasks {
        assert!(
            waited < SETTLE_LIMIT,
            "{} live tasks after {waited:?}, {tasks} before the first cycle",
            metrics.num_alive_tasks()
        );
        sleep(Duration::from_millis(5)).await;
        waited += Duration::from_millis(5);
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
async fn cycles_over_the_hello_path_leave_no_live_byte_and_no_live_allocation_behind() {
    mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    let fakes = Fakes::new();
    let chain = fakes.node.chain();
    let server_id = identity(1);
    let hello = Arc::new(HelloIdentity::new(server_id.node_id(), 4002, "0.4.2"));
    let NodeWire { wire, .. } =
        NodeWire::with_pins(&server_id, None, Arc::new(PeerPins::default()), hello)
            .expect("a wire");
    let counted = Arc::new(CountedEvents::default());
    let parts = ServerParts {
        options: ServerOptions {
            host: IpAddr::V4(Ipv4Addr::new(127, 11, 2, 1)),
            ..options()
        },
        node: fakes.node.clone(),
        peers: Arc::new(ForgetfulPeers),
        handlers: Arc::new(FixedHandlers),
        events: counted.clone(),
        scoring: Arc::default(),
    };
    let wire = wire.with_limits(no_block_share());
    let server = P2pServer::bind_wire_with_clock(parts, fakes.clock.clone(), wire)
        .await
        .expect("a server");
    let server = Arc::new(server);
    let (stop, signal) = watch::channel(false);
    let serving = Arc::clone(&server);
    let task = tokio::spawn(async move { serving.serve(signal).await });
    let address = server.local_addr();

    // The dialers: a key and a source address each, made the way a node makes its transport; each
    // knows the listener by the id of its key.
    let expected = server_id.node_id();
    let dialers: Vec<Dialer> = (0..SOURCES)
        .map(|k| {
            let key = identity(10 + k);
            let source = IpAddr::V4(Ipv4Addr::new(127, 11, 1, 10 + k));
            let identity = Arc::new(HelloIdentity::new(key.node_id(), 4002, "0.4.2"));
            let NodeWire {
                dial_expecting,
                keys,
                ..
            } = NodeWire::with_pins(&key, Some(source), Arc::new(PeerPins::default()), identity)
                .expect("a wire");
            let hello = HelloIdentity::new(key.node_id(), 4002, "0.4.2");
            Dialer {
                dial: Arc::new(move |to| dial_expecting(to, expected)),
                hellos: dialer_hellos(hello, chain.clone(), keys),
            }
        })
        .collect();
    let cycle = |count: usize| {
        let dialer = &dialers[count % dialers.len()];
        let (dial, exchange) = (Arc::clone(&dialer.dial), (dialer.hellos)(address));
        let (counted, clock) = (counted.clone(), fakes.clock.clone());
        async move {
            let options = ConnectOptions {
                retries: 0,
                ..ConnectOptions::default()
            };
            let hook = Arc::new(|_: SessionError| {});
            let (session, connected) =
                Session::connect_hello(address, options, exchange, hook, dial);
            connected
                .await
                .unwrap_or_else(|error| panic!("cycle {count}: {error:?}"));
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
            // The listener ends the session it was asked about: wait until it has said so.
            let mut waited = 0;
            while counted.closed.load(Ordering::Relaxed) < count + 1 {
                sleep(Duration::from_millis(5)).await;
                waited += 5;
                assert!(waited < 5_000, "cycle {count}: the server never closed it");
            }
            clock.advance(100);
        }
    };

    let total = number("CYCLES", 60);
    let step = number("LEAK_STEP", total.div_ceil(8));
    let warm_up = WARM_UP;
    let metrics = tokio::runtime::Handle::current().metrics();
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    let tasks = metrics.num_alive_tasks();
    let sockets = descriptors();
    println!(
        "leak: cycles live_bytes live_allocations resident descriptors tasks (baseline tasks {tasks}, sockets {sockets}; warm-up {warm_up}, measured {total})"
    );
    let print = |done: usize| {
        let now = held();
        println!(
            "leak: {done} {} {} {} {} {}",
            now.bytes,
            now.allocations,
            resident(),
            descriptors(),
            metrics.num_alive_tasks()
        );
        now
    };
    for count in 0..warm_up {
        cycle(count).await;
    }
    settle(&metrics, tasks).await;
    let reference = print(warm_up);
    let mut done = warm_up;
    while done < warm_up + total {
        for count in done..(done + step).min(warm_up + total) {
            cycle(count).await;
        }
        done = (done + step).min(warm_up + total);
        settle(&metrics, tasks).await;
        print(done);
    }
    settle(&metrics, tasks).await;
    let end = held();
    assert_eq!(descriptors(), sockets, "sockets after {done} cycles");
    assert_eq!(
        metrics.num_alive_tasks(),
        tasks,
        "tasks after {done} cycles"
    );
    assert_eq!(counted.closed.load(Ordering::Relaxed), done);
    println!(
        "leak: {total} cycles after a warm-up of {warm_up}: live bytes {} then {} (allowance {BYTES_ALLOWANCE}), live allocations {} then {} (allowance {ALLOCATIONS_ALLOWANCE})",
        reference.bytes, end.bytes, reference.allocations, end.allocations
    );
    assert!(
        end.bytes <= reference.bytes + BYTES_ALLOWANCE,
        "live bytes grew from {} after {warm_up} cycles to {} after {done} (allowance {BYTES_ALLOWANCE})",
        reference.bytes,
        end.bytes
    );
    assert!(
        end.allocations <= reference.allocations + ALLOCATIONS_ALLOWANCE,
        "live allocations grew from {} after {warm_up} cycles to {} after {done} (allowance {ALLOCATIONS_ALLOWANCE})",
        reference.allocations,
        end.allocations
    );

    stop.send(true).expect("the server is listening");
    task.await.expect("the server stops");
}
