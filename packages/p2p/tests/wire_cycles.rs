//! INFORMATIONAL, not a gate. The memory gate for connect cycles is `wire_leak` (live bytes and live
//! allocations read at the allocator; `make id-wire-sessions`, long run `CYCLES=4000`). This test
//! reads resident pages with a 5 % allowance, which a leak of a few hundred bytes a request does
//! not move below about 4,000 cycles, so its result does not count as a pass or a failure of the
//! tree. `make id-wire-sessions` runs it apart and prints its result only.
//!
//! Connect cycles over real TLS on loopback: a client dials a relay, asks one question, and closes,
//! over and over. After the cycles the process holds no more sockets (file descriptors), no more
//! tasks and no more than 5 % more memory than after a warm-up. The handshake limits, the caps and
//! the scores are the server's own: the server's clock moves 100 ms a cycle and the cycles rotate
//! over eight source addresses (a source is answered eight getStatus a second), so neither the
//! handshake limit nor the rate limit is what ends the run. The server's writer of a closed
//! session may still be finishing when the session is dropped, and then a timer task lives for
//! the drain time; the test waits that out before it counts tasks.
//!
//! The number of cycles is `WIRE_CYCLES` (default 60; `make id-wire-sessions CYCLES=n` sets it, and
//! a long run is `make id-wire-sessions CYCLES=4000`). Alone in its file: the counts are the
//! process's. Every peer is a node of this crate with a key of its own; nothing is crafted.

#![cfg(all(feature = "node", feature = "difftest", target_os = "linux"))]

mod server_support;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use heartwood_p2p::errors::SessionError;
use heartwood_p2p::nes::{ConnectOptions, Session};
use heartwood_p2p::server::ServerOptions;
use heartwood_p2p::server::listener::DRAIN_TIMEOUT;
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

const WARM_UP: usize = 10;
/// The addresses the cycles come from.
const SOURCES: u8 = 8;
/// The growth of resident memory the gate allows over the cycles.
const MEMORY_GROWTH_PERCENT: u64 = 5;

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
}

fn cycles() -> usize {
    std::env::var("WIRE_CYCLES")
        .ok()
        .and_then(|text| text.parse().ok())
        .filter(|count| *count > 0)
        .unwrap_or(60)
}

/// The open file descriptors of this process.
fn descriptors() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("the process's descriptors")
        .count()
}

/// The resident memory of this process in bytes.
fn resident() -> u64 {
    let statm = std::fs::read_to_string("/proc/self/statm").expect("the process's memory");
    let pages: u64 = statm
        .split_whitespace()
        .nth(1)
        .and_then(|field| field.parse().ok())
        .expect("a resident size");
    pages * 4096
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

/// The sessions the server has reported closed.
fn closed(bench: &Bench) -> usize {
    bench
        .fakes
        .events
        .events()
        .iter()
        .filter(|(_, _, open)| !open)
        .count()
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
async fn connect_cycles_over_tls_leave_no_socket_no_task_and_no_memory_behind() {
    mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    let (server_id, client_id) = (identity(1), identity(2));
    let server_wire = NodeWire::without_hello(&server_id, None, Arc::default()).expect("a wire");
    let options = ServerOptions {
        host: IpAddr::V4(Ipv4Addr::new(127, 11, 2, 1)),
        ..options()
    };
    let bench = Bench::with_wire(options, server_wire.wire.with_limits(no_block_share())).await;
    bench
        .fakes
        .handlers
        .answer(RouteId::GetStatus, StubAnswer::Payload(vec![1]));
    let (stop, signal) = watch::channel(false);
    let serving = Arc::clone(&bench.server);
    let task = tokio::spawn(async move { serving.serve(signal).await });
    let address = bench.server.local_addr();

    // The relay answers a source eight getStatus a second: the cycles rotate over eight sources, as
    // peers of one relay come from many addresses.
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
            // The server ends the session it was asked about; wait until it has said so.
            let mut waited = 0;
            while closed(bench) < count + 1 {
                sleep(Duration::from_millis(5)).await;
                waited += 5;
                assert!(waited < 5_000, "cycle {count}: the server never closed it");
            }
            bench.fakes.clock.advance(100);
        }
    };

    let metrics = tokio::runtime::Handle::current().metrics();
    sleep(Duration::from_millis(100)).await;
    let tasks = metrics.num_alive_tasks();
    for count in 0..WARM_UP {
        cycle(count).await;
    }
    sleep(Duration::from_millis(200)).await;
    let (sockets, memory) = (descriptors(), resident());

    let total = cycles();
    for count in WARM_UP..WARM_UP + total {
        cycle(count).await;
    }

    // A closed session's writer may still be finishing its shutdown when the session is dropped;
    // the server then keeps a timer task for the drain time and aborts it. Those end by
    // themselves: wait out the drain time, not longer.
    let mut waited = Duration::ZERO;
    while metrics.num_alive_tasks() != tasks && waited < DRAIN_TIMEOUT + Duration::from_secs(5) {
        sleep(Duration::from_millis(250)).await;
        waited += Duration::from_millis(250);
    }
    assert_eq!(descriptors(), sockets, "sockets after {total} cycles");
    assert_eq!(
        metrics.num_alive_tasks(),
        tasks,
        "tasks after {total} cycles"
    );
    let grown = resident().saturating_sub(memory);
    assert!(
        grown * 100 <= memory * MEMORY_GROWTH_PERCENT,
        "memory grew by {grown} bytes over {memory} after {total} cycles"
    );
    assert_eq!(closed(&bench), WARM_UP + total);
    println!(
        "{total} cycles: sockets {sockets}, tasks {tasks}, memory {memory} bytes and {grown} more"
    );

    stop.send(true).expect("the server is listening");
    task.await.expect("the server stops");
}
