//! The memory curve of connect cycles over the node's own hello path: a relay assembled the way
//! the node assembles it (its own listener, controllers, peer side and monitor over a real chain
//! store, no stand-in) and a dialer made the way a node's is (the production transport and hello
//! source, a stock session), over real TLS on loopback. Each cycle opens a session with the hello,
//! asks for the status and closes. The cycles come from sixteen source addresses, with a key of
//! their own each. One part is a stand-in: the write side of the node thread (incoming blocks and
//! posted transactions) is a fake that a hello and a status request do not reach.
//!
//! `CURVE_CYCLES` sets the number of cycles (default 40) and `CURVE_STEP` how many cycles lie
//! between two readings (default 20); with `CURVE_SETTLE=1` each reading waits (up to 40 s) until
//! the live tasks are back at their number before the first cycle. Each reading prints a line:
//! cycles done, resident memory, anonymous memory, threads, descriptors, live tasks of the test's
//! runtime and the bytes the process holds from its allocator (the heap in use). The test fails on
//! a task left behind (the live tasks must return to their number before the first cycle once the
//! timer tasks of closed sessions have ended).
//!
//! Resident and anonymous memory are printed and not asserted: the node's set-up leaves about
//! 2 MB of freed heap that is already resident, which a small leak fills before the process grows,
//! so those readings stay flat under a leak of 256 bytes a request for thousands of cycles. The
//! heap in use has no such blind range, and `CURVE_ASSERT=1` asserts it: the reading at the end
//! may not be higher than the reading at [`REFERENCE`] cycles by more than [`ALLOWANCE`] bytes.
//! It needs a process of its own (the allocator is the process's, and the other tests of the crate
//! allocate in it), settling, and at least [`REFERENCE`] plus [`BEYOND`] cycles. To read the curve
//! of one process alone:
//! `CURVE_ASSERT=1 CURVE_SETTLE=1 CURVE_CYCLES=1000 CURVE_STEP=250 cargo test -p heartwood-core
//! --lib the_real_hello_curve -- --nocapture`.

use super::*;
use heartwood_p2p::errors::SessionError;
use heartwood_p2p::nes::{ConnectOptions, Session};
use stats_alloc::{INSTRUMENTED_SYSTEM, StatsAlloc};

/// The test process's allocator counts what it holds (see [`in_use`]).
#[global_allocator]
static ALLOCATOR: &StatsAlloc<std::alloc::System> = &INSTRUMENTED_SYSTEM;

/// The cycles after which the heap in use is the reference of the assertion: the node's caches,
/// pools and set-up have reached their size.
const REFERENCE: usize = 250;
/// The most the heap in use may stand above the reference at the end, in bytes.
const ALLOWANCE: u64 = 16 * 1024;
/// The cycles after the reference that an assertion needs, so that a leak of 32 bytes a request
/// shows above the allowance.
const BEYOND: usize = 750;

/// The addresses the cycles come from: a source may open 20 connections in 10 s, and a cycle takes
/// about 50 ms in this profile, so sixteen sources keep the run under the limit.
const SOURCES: u8 = 16;

fn number(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|text| text.parse().ok())
        .filter(|count| *count > 0)
        .unwrap_or(default)
}

/// A `Key:   123 kB` field of a /proc file, in bytes.
fn field(text: &str, key: &str) -> u64 {
    text.lines()
        .find_map(|line| line.strip_prefix(key))
        .and_then(|rest| rest.trim_start_matches(':').split_whitespace().next())
        .and_then(|digits| digits.parse::<u64>().ok())
        .map_or(0, |kib| kib * 1024)
}

fn descriptors() -> usize {
    std::fs::read_dir("/proc/self/fd").map_or(0, |entries| entries.count())
}

/// The bytes the process holds from its allocator: allocated, less freed. A reallocation is
/// already in both counts (by its difference), so `bytes_reallocated` is not added.
fn in_use() -> u64 {
    let stats = ALLOCATOR.stats();
    u64::try_from(stats.bytes_allocated.wrapping_sub(stats.bytes_deallocated)).unwrap_or(0)
}

/// One line of the curve: cycles, resident, anonymous, threads, descriptors, live tasks, heap in
/// use.
fn print(done: usize, tasks: usize) {
    let rollup = std::fs::read_to_string("/proc/self/smaps_rollup").unwrap_or_default();
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let threads: u64 = status
        .lines()
        .find_map(|line| line.strip_prefix("Threads:"))
        .and_then(|rest| rest.trim().parse().ok())
        .unwrap_or(0);
    println!(
        "curve: {done} {} {} {threads} {} {tasks} {}",
        field(&rollup, "Rss"),
        field(&rollup, "Anonymous"),
        descriptors(),
        in_use(),
    );
}

#[tokio::test]
async fn the_real_hello_curve_of_connect_cycles_leaves_no_task_behind() {
    let (relay, address, _server_node) = serving("relay-curve", 1).await;
    let dialer_node = node("relay-curve-dialers");
    let server_id = identity(1).node_id();
    // Sixteen dialers, each with a key and a source address of its own, made as a node makes its
    // transport; every one knows the relay by the id its operator listed.
    let dialers: Vec<_> = (0..SOURCES)
        .map(|k| {
            let key = identity(10 + k);
            let known = Arc::new(KnownIds::new());
            known.list(address.ip(), server_id);
            let hello = HelloIdentity::new(key.node_id(), 0, VERSION);
            let transport = compose(TransportParts {
                hello: hello.clone(),
                identity: key,
                chain: dialer_node.view.clone(),
                pins: PeerPins::default(),
                known,
                local: Some(IpAddr::V4(Ipv4Addr::new(127, 11, 1, 10 + k))),
            })
            .unwrap();
            let hellos = heartwood_p2p::handshake::dialer_hellos(
                hello,
                dialer_node.view.clone(),
                Arc::clone(&transport.keys),
            );
            (transport, hellos)
        })
        .collect();
    let cycle = |count: usize| {
        let (transport, hellos) = &dialers[count % dialers.len()];
        let dial = transport.dial.clone();
        let exchange = hellos(address);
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
                .unwrap_or_else(|e| panic!("cycle {count}: {e:?}"));
            let reply = session
                .request(
                    RouteId::GetStatus,
                    status_request(),
                    Duration::from_secs(5),
                    20 << 20,
                )
                .await;
            assert!(reply.is_ok_and(|bytes| !bytes.is_empty()), "cycle {count}");
            drop(session);
            // The relay ends the session it was asked about: leave it the time to say so.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };

    let total = number("CURVE_CYCLES", 40);
    let step = number("CURVE_STEP", 20);
    let settle = std::env::var("CURVE_SETTLE").is_ok_and(|value| value == "1");
    let asserted = std::env::var("CURVE_ASSERT").is_ok_and(|value| value == "1");
    assert!(
        !asserted || settle,
        "CURVE_ASSERT=1 needs CURVE_SETTLE=1: the readings are taken when the tasks have ended"
    );
    let mut reference = None;
    let metrics = tokio::runtime::Handle::current().metrics();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let tasks = metrics.num_alive_tasks();
    println!(
        "curve: cycles resident anonymous threads sockets tasks in_use (bytes; baseline tasks {tasks})"
    );
    print(0, tasks);
    let mut done = 0;
    while done < total {
        for _ in 0..step.min(total - done) {
            cycle(done).await;
            done += 1;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        if settle {
            let mut waited = Duration::ZERO;
            while metrics.num_alive_tasks() != tasks && waited < Duration::from_secs(40) {
                tokio::time::sleep(Duration::from_millis(250)).await;
                waited += Duration::from_millis(250);
            }
        }
        print(done, metrics.num_alive_tasks());
        if reference.is_none() && done >= REFERENCE {
            reference = Some((done, in_use()));
        }
    }

    // The timer task of a closed session lives for the drain time: wait that out, not longer.
    let mut waited = Duration::ZERO;
    while metrics.num_alive_tasks() != tasks && waited < Duration::from_secs(35) {
        tokio::time::sleep(Duration::from_millis(250)).await;
        waited += Duration::from_millis(250);
    }
    print(done, metrics.num_alive_tasks());
    assert_eq!(
        metrics.num_alive_tasks(),
        tasks,
        "tasks after {done} cycles"
    );
    if let (true, Some((at, held))) = (asserted, reference) {
        let now = in_use();
        assert!(
            done >= at + BEYOND,
            "CURVE_ASSERT=1 needs {BEYOND} cycles after the reference at {at}; {done} were run"
        );
        assert!(
            now <= held + ALLOWANCE,
            "the heap in use grew from {held} bytes after {at} cycles to {now} bytes after {done}"
        );
    }
    relay.stop().await;
}
