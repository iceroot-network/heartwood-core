//! The flood arm's own source addresses.
//!
//! The node limits a client by its remote address (`docs/spec/api.md`, section 8; 300 requests in
//! 60 seconds by default). On one host every connection that chooses no source address to a
//! loopback address arrives as 127.0.0.1, so a flood and the run's own reads and transaction
//! generator would be one client and be limited together. The flood therefore binds the source of
//! each connection to an address of its own on the loopback network (all of 127.0.0.0/8 is local on
//! Linux, and the node sees each as a different client). The node still limits the flood, which the
//! arm needs, and it no longer limits the run.
//!
//! The addresses are `127.P.240` to `127.P.243` for the devnet prefix `P`: the nodes are at
//! `127.P.(10+k)` and the failover forgers at `127.P.(110+k)` for at most 100 nodes
//! (`heartwood_cli::devnet::MAX_NODES`), so the addresses of the flood are never a node's.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};

use super::api::Http;
use super::flood::{Answer, Sender};
use super::run::Res;

/// The last byte of the first flood source address.
pub const FIRST_SOURCE: u8 = 240;
/// The flood source addresses.
pub const SOURCES: u8 = 4;

/// The flood's source addresses for the devnet at `prefix`.
pub fn sources(prefix: [u8; 3]) -> Vec<IpAddr> {
    (0..SOURCES)
        .map(|i| {
            IpAddr::V4(Ipv4Addr::new(
                prefix[0],
                prefix[1],
                prefix[2],
                FIRST_SOURCE + i,
            ))
        })
        .collect()
}

/// The flood's sender: the run's sockets, with each request's source address one of the flood's
/// own, in turn, node by node (a node sees every source, evenly).
pub struct SourceBound {
    http: Http,
    sources: Vec<IpAddr>,
    turn: BTreeMap<u32, AtomicU64>,
}

impl SourceBound {
    /// A sender over `http` that sends from `sources`. Each source is tried once as a local
    /// address, and a source that is the address of a node of `http` is refused, so a flood that
    /// cannot be told apart from the run, or from a node, does not start.
    pub fn new(http: Http, sources: Vec<IpAddr>) -> Res<SourceBound> {
        if sources.is_empty() {
            return Err("a flood needs at least one source address".to_owned());
        }
        for source in &sources {
            if http.nodes.values().any(|n| n.ip() == *source) {
                return Err(format!(
                    "the flood source {source} is the address of a node of the devnet"
                ));
            }
            // Binding is the check: an address the host does not hold is refused here, not once
            // per request.
            std::net::TcpListener::bind((*source, 0))
                .map_err(|e| format!("the flood source {source} cannot be bound: {e}"))?;
        }
        let turn = http.nodes.keys().map(|k| (*k, AtomicU64::new(0))).collect();
        Ok(SourceBound {
            http,
            sources,
            turn,
        })
    }

    /// The source addresses.
    pub fn sources(&self) -> &[IpAddr] {
        &self.sources
    }
}

impl Sender for SourceBound {
    fn send(&self, node: u32, route: &str, body: &str) -> Answer {
        let n = self
            .turn
            .get(&node)
            .map_or(0, |t| t.fetch_add(1, Ordering::Relaxed));
        let source = self.sources[usize::try_from(n % self.sources.len() as u64).unwrap_or(0)];
        match self.http.post_once(node, route, body, Some(source)) {
            Ok(reply) => Answer::Status(reply.status),
            Err(_) => Answer::Failed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_id::api::Api;
    use std::net::{SocketAddr, TcpListener};
    use std::time::Duration;

    #[test]
    fn the_sources_are_the_four_addresses_above_every_node_and_forger_address() {
        let s = sources([127, 7, 3]);
        assert_eq!(
            s.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["127.7.3.240", "127.7.3.241", "127.7.3.242", "127.7.3.243"]
        );
        // Node k at 10+k and forger k at 110+k, for at most 100 nodes: 210 at most.
        const { assert!(FIRST_SOURCE > 110 + 100) };
    }

    #[test]
    fn a_source_that_is_a_nodes_address_or_cannot_be_bound_is_refused() {
        let nodes = BTreeMap::from([(1, SocketAddr::from(([127, 0, 0, 11], 1)))]);
        let http = Http {
            nodes,
            timeout: Duration::from_secs(1),
        };
        let own = SourceBound::new(http.clone(), vec![IpAddr::from([127, 0, 0, 11])]);
        assert!(own.err().unwrap().contains("address of a node"));
        let nowhere = SourceBound::new(http.clone(), vec![IpAddr::from([192, 0, 2, 1])]);
        assert!(nowhere.err().unwrap().contains("cannot be bound"));
        assert!(SourceBound::new(http, vec![]).is_err());
    }

    #[test]
    fn requests_leave_from_each_source_in_turn_and_a_plain_post_leaves_from_none_of_them() {
        // A listener at a node-like address; it records the address each request came from.
        let listener = TcpListener::bind((IpAddr::from([127, 0, 0, 250]), 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_by_server = std::sync::Arc::clone(&seen);
        let server = std::thread::spawn(move || {
            for _ in 0..5 {
                let Ok((mut stream, peer)) = listener.accept() else {
                    return;
                };
                use std::io::{Read, Write};
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                seen_by_server.lock().unwrap().push(peer.ip().to_string());
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
            }
        });
        let http = Http {
            nodes: BTreeMap::from([(1, addr)]),
            timeout: Duration::from_secs(2),
        };
        let sender = SourceBound::new(http.clone(), sources([127, 0, 0])).unwrap();
        for _ in 0..4 {
            assert_eq!(sender.send(1, "/network/status", "{}"), Answer::Status(200));
        }
        // The run's own client chooses no source: it is the first loopback address.
        assert_eq!(http.post(1, "/network/status", "{}").unwrap().status, 200);
        server.join().unwrap();
        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            seen,
            [
                "127.0.0.240",
                "127.0.0.241",
                "127.0.0.242",
                "127.0.0.243",
                "127.0.0.1"
            ]
        );
    }
}
