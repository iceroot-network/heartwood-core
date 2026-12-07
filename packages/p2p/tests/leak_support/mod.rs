//! What the leak measurement of `wire_leak.rs` stands on: the allocator that counts what the
//! process holds, the readings of the process, and the test doubles around the server that keep a
//! count and no record. A double that records every call grows by a few entries a cycle, and a
//! reading at the allocator would count that growth as the server's.

#![allow(dead_code)]

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use futures_util::future::BoxFuture;
use heartwood_p2p::Peer;
use heartwood_p2p::monitor::CleanseOptions;
use heartwood_p2p::node_services::PeerSide;
use heartwood_p2p::scoring::Violation;
use heartwood_p2p::server::seams::{
    RouteHandlers, ServerRefusal, ServerRequest, SessionEvents, SessionId,
};
use heartwood_p2p_wire::RouteId;
use heartwood_primitives::Address;
use stats_alloc::{INSTRUMENTED_SYSTEM, StatsAlloc};

/// The process's allocator: the system's, with counters. Every allocation of every thread of the
/// test process goes through it.
#[global_allocator]
static ALLOCATOR: &StatsAlloc<std::alloc::System> = &INSTRUMENTED_SYSTEM;

/// What the process holds from its allocator at one moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    /// Bytes allocated and not yet freed.
    pub bytes: u64,
    /// Allocations made and not yet freed.
    pub allocations: u64,
}

/// The live bytes and live allocations of the process now. A reallocation is in the byte counts by
/// its difference and is no new allocation.
pub fn held() -> Held {
    let stats = ALLOCATOR.stats();
    Held {
        bytes: (stats.bytes_allocated as u64).wrapping_sub(stats.bytes_deallocated as u64),
        allocations: (stats.allocations as u64).wrapping_sub(stats.deallocations as u64),
    }
}

/// The open file descriptors of this process.
pub fn descriptors() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("the process's descriptors")
        .count()
}

/// The resident memory of this process in bytes (printed, never asserted: see `wire_leak.rs`).
pub fn resident() -> u64 {
    let statm = std::fs::read_to_string("/proc/self/statm").expect("the process's memory");
    let pages: u64 = statm
        .split_whitespace()
        .nth(1)
        .and_then(|field| field.parse().ok())
        .expect("a resident size");
    pages * 4096
}

/// The sockets' events, counted and not kept.
#[derive(Default)]
pub struct CountedEvents {
    pub opened: AtomicUsize,
    pub closed: AtomicUsize,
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
pub struct FixedHandlers;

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
pub struct ForgetfulPeers;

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
