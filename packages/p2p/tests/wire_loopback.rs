//! Five relays on loopback over real TLS in a sentry layout: relay 1 is a validator's relay that
//! runs privately; relays 2 and 3 are its sentries; relays 4 and 5 are ordinary public relays. Every
//! relay has its own key, listener and address, and every dial is pinned to the node id the dialler
//! knows the relay by.
//!
//! What must hold: the sentries reach the private relay and are named by their keys; the public
//! relays are turned away from it before any TLS work, so it signs nothing for them; the private
//! relay reaches its sentries; and the two sentries and the two public relays all reach each other,
//! which makes sixteen sessions in all.
//!
//! Every peer is a node of this crate with a key of its own; nothing is crafted. A relay that is
//! turned away at accept time is the ordinary refusal of an address nobody listed.

#![cfg(all(feature = "node", feature = "difftest"))]

mod server_support;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use heartwood_p2p::errors::SessionError;
use heartwood_p2p::hidden::HiddenEntry;
use heartwood_p2p::nes::{ConnectOptions, Session};
use heartwood_p2p::sentry::Role;
use heartwood_p2p::server::ServerOptions;
use heartwood_p2p::server::wire::NodeWire;
use heartwood_p2p::testing::server::StubAnswer;
use heartwood_p2p::tls::{DialExpecting, NodeId, NodeIdentity};
use heartwood_p2p::transport::Dial;
use heartwood_p2p_wire::RouteId;
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use server_support::*;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

/// The relays: the private one, its two sentries, two public relays.
const PRIVATE: u8 = 1;
const SENTRIES: [u8; 2] = [2, 3];
const PUBLIC: [u8; 2] = [4, 5];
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

fn hex_of(id: &NodeIdentity) -> String {
    id.node_id()
        .0
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

struct Relay {
    id: NodeIdentity,
    dial: DialExpecting,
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
            ..
        } = NodeWire::without_hello(&id, Some(source(n)), Arc::default()).expect("a wire");
        let (role, sentries) = if n == PRIVATE {
            // The private relay admits its sentries, by address.
            let entries = SENTRIES
                .iter()
                .map(|s| source(*s).to_string())
                .collect::<Vec<_>>();
            (Role::Private, entries)
        } else if SENTRIES.contains(&n) {
            // A sentry hides the private relay: its hidden list names the relay's key.
            (Role::Sentry, vec![hex_of(&identity(PRIVATE))])
        } else {
            (Role::Public, Vec::new())
        };
        let options = ServerOptions {
            host: host(n),
            role,
            sentries: sentries
                .iter()
                .map(|text| HiddenEntry::parse(text).expect("an entry"))
                .collect(),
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

async fn session_over(address: SocketAddr, dial: Dial) -> Result<Session, SessionError> {
    let options = ConnectOptions {
        retries: 0,
        ..ConnectOptions::default()
    };
    let hook = Arc::new(|_: SessionError| {});
    let (session, connected) = Session::connect(address, options, hook, dial);
    connected.await.map(|()| session)
}

/// A session from `from` to `to`, pinned to the id `from` knows `to` by.
async fn dial(from: &Relay, to: &Relay) -> Result<Session, SessionError> {
    let (dial, expected) = (Arc::clone(&from.dial), to.id.node_id());
    let dial: Dial = Arc::new(move |address| dial(address, expected));
    session_over(to.address(), dial).await
}

async fn status(session: &Session) -> Result<Vec<u8>, SessionError> {
    session
        .request(
            RouteId::GetStatus,
            status_request(VERSION),
            Duration::from_secs(5),
            0,
        )
        .await
}

#[tokio::test]
async fn five_relays_and_two_sentries_reach_each_other_as_the_layout_allows() {
    mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    let mut relays = Vec::new();
    for n in 1..=RELAYS {
        relays.push(Relay::start(n).await);
    }
    let relay = |n: u8| &relays[usize::from(n - 1)];

    // The private relay is turned away from nobody it admits and reaches its sentries.
    let mut sessions = Vec::new();
    for from in SENTRIES {
        let session = dial(relay(from), relay(PRIVATE))
            .await
            .expect("a sentry reaches it");
        assert_eq!(status(&session).await, Ok(vec![PRIVATE]), "sentry {from}");
        sessions.push(session);
    }
    for to in SENTRIES {
        let session = dial(relay(PRIVATE), relay(to))
            .await
            .expect("it reaches a sentry");
        assert_eq!(status(&session).await, Ok(vec![to]), "to sentry {to}");
        sessions.push(session);
    }
    let signed = relay(PRIVATE).id.signatures_made();
    assert_eq!(
        signed, 4,
        "two handshakes taken, two made, one signature each"
    );

    // The public relays are turned away at accept time: no TLS work, so no signature.
    for from in PUBLIC {
        for _ in 0..3 {
            let refused = dial(relay(from), relay(PRIVATE)).await;
            assert!(
                refused.is_err(),
                "public relay {from} reached the private relay"
            );
        }
    }
    assert_eq!(
        relay(PRIVATE).id.signatures_made(),
        signed,
        "it signed for no stranger"
    );

    // Everyone else reaches everyone else: the sentries and the public relays, in both directions.
    let open: Vec<u8> = SENTRIES.iter().chain(PUBLIC.iter()).copied().collect();
    for from in &open {
        for to in &open {
            if from == to {
                continue;
            }
            let session = dial(relay(*from), relay(*to))
                .await
                .expect("a session opens");
            assert_eq!(status(&session).await, Ok(vec![*to]), "{from} to {to}");
            sessions.push(session);
        }
    }
    // 2 (sentries to the private relay) + 2 (back) + 12 (four open relays, each to three others).
    assert_eq!(sessions.len(), 16);

    // The private relay heard exactly its two sentries, each by the key it proved.
    let mut heard: Vec<_> = relay(PRIVATE)
        .bench
        .fakes
        .handlers
        .requests()
        .into_iter()
        .map(|(_, request)| (request.ip, request.node_id))
        .collect();
    heard.sort();
    let mut wanted: Vec<(IpAddr, Option<[u8; 32]>)> = SENTRIES
        .iter()
        .map(|s| (source(*s), Some(identity(*s).node_id().0)))
        .collect();
    wanted.sort();
    assert_eq!(heard, wanted);

    // A public relay hears the sentries and the other public relay, and never the private one:
    // the private relay dials sentries only.
    for n in PUBLIC {
        let mut heard: Vec<NodeId> = relay(n)
            .bench
            .fakes
            .handlers
            .requests()
            .into_iter()
            .map(|(_, request)| NodeId(request.node_id.expect("a proved key")))
            .collect();
        heard.sort_by_key(|id| id.0);
        let mut wanted: Vec<NodeId> = open
            .iter()
            .filter(|m| **m != n)
            .map(|m| identity(*m).node_id())
            .collect();
        wanted.sort_by_key(|id| id.0);
        assert_eq!(heard, wanted, "relay {n}");
    }

    drop(sessions);
    for relay in relays {
        relay.finish().await;
    }
}
