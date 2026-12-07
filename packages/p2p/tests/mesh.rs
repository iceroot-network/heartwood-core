//! Five relays on loopback, each with its own node key, its own listener and its own address, dial
//! every other relay over real TLS, pinned to the node id they know it by: twenty sessions, each
//! authenticated in both directions, each side naming the other by the hash of its key.
//!
//! Every peer here is a node of this crate with its own generated key. Tests that need crafted
//! input are not here; they are run separately by a person.

#![cfg(all(feature = "node", feature = "difftest"))]

mod server_support;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use heartwood_p2p::errors::SessionError;
use heartwood_p2p::nes::{ConnectOptions, Session};
use heartwood_p2p::server::ServerOptions;
use heartwood_p2p::server::wire::NodeWire;
use heartwood_p2p::testing::server::StubAnswer;
use heartwood_p2p::tls::{DialExpecting, NodeId, NodeIdentity, PeerKeys, Standing};
use heartwood_p2p::transport::Dial;
use heartwood_p2p_wire::RouteId;
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use server_support::*;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

const RELAYS: u8 = 5;

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
}

/// The address relay `n` dials from.
fn source(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 11, 1, n))
}

/// The address relay `n` listens on.
fn host(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 11, 2, n))
}

/// One relay: a node key, the dial and the record of the wire it makes of it, and a listening
/// server over the fakes.
struct Relay {
    id: NodeIdentity,
    dial: DialExpecting,
    keys: Arc<PeerKeys>,
    bench: Bench,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Relay {
    async fn start(n: u8) -> Relay {
        let id = identity(n);
        let NodeWire {
            wire,
            dial_expecting,
            keys,
            ..
        } = NodeWire::without_hello(&id, Some(source(n)), Arc::default()).expect("a wire");
        let options = ServerOptions {
            host: host(n),
            ..options()
        };
        let bench = Bench::with_wire(options, wire).await;
        bench
            .fakes
            .handlers
            .answer(RouteId::GetStatus, StubAnswer::Payload(vec![n]));
        let (stop, signal) = watch::channel(false);
        let server = Arc::clone(&bench.server);
        let task = tokio::spawn(async move { server.serve(signal).await });
        Relay {
            id,
            dial: dial_expecting,
            keys,
            bench,
            stop,
            task,
        }
    }

    fn address(&self) -> SocketAddr {
        self.bench.server.local_addr()
    }

    async fn finish(self) {
        self.stop.send(true).expect("the server is listening");
        self.task.await.expect("the server stops");
    }
}

/// A session over `dial` to `address`, not retried.
async fn session_over(address: SocketAddr, dial: Dial) -> Result<Session, SessionError> {
    let options = ConnectOptions {
        retries: 0,
        ..ConnectOptions::default()
    };
    let hook = Arc::new(|_: SessionError| {});
    let (session, connected) = Session::connect(address, options, hook, dial);
    connected.await.map(|()| session)
}

#[tokio::test]
async fn five_relays_dial_each_other_pinned_by_node_id_and_name_each_other_by_key() {
    mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    let mut relays = Vec::new();
    for n in 1..=RELAYS {
        relays.push(Relay::start(n).await);
    }
    let known: Vec<(SocketAddr, NodeId)> = relays
        .iter()
        .map(|r| (r.address(), r.id.node_id()))
        .collect();
    let mut sessions = Vec::new();
    for (i, from) in relays.iter().enumerate() {
        for (j, (address, expected)) in known.iter().enumerate() {
            if i == j {
                continue;
            }
            let dial = Arc::clone(&from.dial);
            let expected = *expected;
            let address = *address;
            let dial: Dial = Arc::new(move |to| dial(to, expected));
            let session = session_over(address, dial).await.expect("a session opens");
            let reply = session
                .request(
                    RouteId::GetStatus,
                    status_request(VERSION),
                    Duration::from_secs(5),
                    0,
                )
                .await;
            assert_eq!(reply, Ok(vec![u8::try_from(j + 1).unwrap()]), "{i} to {j}");
            sessions.push(session);
        }
    }
    assert_eq!(
        sessions.len(),
        usize::from(RELAYS) * usize::from(RELAYS - 1)
    );

    for (j, to) in relays.iter().enumerate() {
        // Each listener saw four peers, each by the hash of the key it proved.
        let seen: Vec<_> = to
            .bench
            .fakes
            .handlers
            .requests()
            .into_iter()
            .map(|(_, request)| (request.ip, request.node_id))
            .collect();
        let mut wanted: Vec<_> = relays
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != j)
            .map(|(i, r)| (source(u8::try_from(i + 1).unwrap()), Some(r.id.node_id().0)))
            .collect();
        let mut seen = seen;
        seen.sort();
        wanted.sort();
        assert_eq!(seen, wanted, "relay {j}");
        // The dialler's record says it named the node it reached; the listener's says only that
        // the key was proved, since no pin tells it whose it is.
        for (i, from) in relays.iter().enumerate() {
            if i == j {
                continue;
            }
            let dialled = from.keys.get(host(u8::try_from(j + 1).unwrap()));
            let dialled = dialled.expect("the dialler recorded the key");
            assert_eq!(
                (dialled.node_id, dialled.standing, dialled.inbound),
                (to.id.node_id(), Standing::Pinned, false)
            );
            let heard = to.keys.get(source(u8::try_from(i + 1).unwrap()));
            let heard = heard.expect("the listener recorded the key");
            assert_eq!(
                (heard.node_id, heard.standing, heard.inbound),
                (from.id.node_id(), Standing::KeyVerified, true)
            );
        }
        // Eight handshakes per relay: four dialled out, four accepted, one signature each.
        assert_eq!(
            to.id.signatures_made(),
            2 * u64::from(RELAYS - 1),
            "relay {j}"
        );
    }
    drop(sessions);
    for relay in relays {
        relay.finish().await;
    }
}
