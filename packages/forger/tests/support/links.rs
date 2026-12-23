//! Test support for the forger's links: relays that speak the TLS profile of wire v2 on loopback
//! (a real listener, a real handshake with the relay's key and the forger's consensus key) and
//! answer the nes requests from a scripted peer behind them, keys of the tests, and a wait.
//!
//! A relay here is only a stand-in for what the forger sees of one: it states a hello of the
//! tests' chain and its own node id, but does not check the forger's hello, and it keeps no
//! chain. It lists the ids of the client keys whose handshakes it completed, so a test
//! reads which of the forger's keys linked, and how often.

#![allow(dead_code, reason = "each test file uses its own part of the support")]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use heartwood_forger::client::{ClientOptions, LinkFacts, LinkKey};
use heartwood_forger::options::RelayHost;
use heartwood_p2p::handshake::HelloRefusal;
use heartwood_p2p::testing::{Answer, MockPeer, Reply};
use heartwood_p2p::tls::{
    AllowList, AnyNode, HANDSHAKE_LIMIT, NodeId, NodeIdentity, PeerKeyPolicy, TlsProfile, accept,
};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::hello::Hello;
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, ChainIdentity, Hrp};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::AbortHandle;
use zeroize::Zeroizing;

/// The software version the tests' forger states.
pub const VERSION: &str = "0.4.2";
/// The chain of the tests.
pub const FACTS: LinkFacts = LinkFacts {
    chain: ChainIdentity {
        chain_id: 27_668,
        genesis_hash: [0xbf; 32],
        hrp: Hrp::Tice,
    },
    protocol_version: 1,
    next: None,
};

/// Run the ML-DSA-65 self-test, which every TLS configuration of the profile needs.
pub fn ready() {
    heartwood_primitives::mldsa::selftest::run().expect("the self-test passes");
}

/// The identity of the key made from the seed `[n; 32]`.
pub fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
}

/// A link key for the validator `n`, whose consensus key is the seed `[n; 32]`.
pub fn link_key(n: u8) -> LinkKey {
    LinkKey {
        validator: Address::from_bytes([n; 32]),
        identity: identity(n),
    }
}

/// The options of a client of `relays`.
pub fn options(relays: Vec<RelayHost>) -> ClientOptions {
    ClientOptions {
        relays,
        local_address: None,
        version: VERSION.to_owned(),
        facts: FACTS,
        activations: Vec::new(),
    }
}

/// What a relay holds back until [`Relay::release`].
enum Hold {
    Nothing,
    /// The answer to the hello.
    Hello(watch::Receiver<bool>),
    /// The answer to the hello of the links of these client keys only.
    HelloOf(watch::Receiver<bool>, Vec<NodeId>),
    /// Everything after the handshake: the WebSocket does not open.
    Open(watch::Receiver<bool>),
    /// Nothing, but every request on the links of these client keys is refused (403).
    RefuseOf(Vec<NodeId>),
    /// Nothing: every hello is refused with this code.
    RefuseHello(HelloRefusal),
}

/// One link counted in [`Relay::live`] until its connection ends.
struct Live(Arc<AtomicUsize>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A relay on loopback: TLS in front, a scripted peer behind.
pub struct Relay {
    /// The relay's node key, as the forger's options must name it.
    pub identity: NodeIdentity,
    /// Where the relay listens.
    pub address: SocketAddr,
    peer: MockPeer,
    held_peer: Option<MockPeer>,
    clients: Arc<Mutex<Vec<NodeId>>>,
    tasks: Arc<Mutex<Vec<AbortHandle>>>,
    live: Arc<AtomicUsize>,
    gate: Option<watch::Sender<bool>>,
}

impl Relay {
    /// A relay with the node key `[seed; 32]` that admits the client keys `allowed` (every key
    /// when `None`) and answers each request with `answer`.
    pub async fn start(seed: u8, allowed: Option<Vec<NodeId>>, answer: Answer) -> Relay {
        Relay::start_of_chain(seed, allowed, answer, FACTS.chain.chain_id).await
    }

    /// [`Relay::start`], a relay whose hello states the chain id `chain_id`: a relay of another
    /// chain when it is not the tests'.
    pub async fn start_of_chain(
        seed: u8,
        allowed: Option<Vec<NodeId>>,
        answer: Answer,
        chain_id: u64,
    ) -> Relay {
        Relay::launch(seed, allowed, answer, chain_id, Hold::Nothing).await
    }

    /// [`Relay::start`], a relay that completes the handshake and opens the WebSocket but does not
    /// answer a hello until [`Relay::release`]: a relay whose link is open and whose hello is not
    /// yet judged.
    pub async fn start_held(seed: u8, allowed: Option<Vec<NodeId>>, answer: Answer) -> Relay {
        let (gate, held) = watch::channel(false);
        let mut relay = Relay::launch(
            seed,
            allowed,
            answer,
            FACTS.chain.chain_id,
            Hold::Hello(held),
        )
        .await;
        relay.gate = Some(gate);
        relay
    }

    /// [`Relay::start_held`] for the links of the client keys `held` only: the hellos of the other
    /// keys' links are answered at once.
    pub async fn start_held_for(seed: u8, answer: Answer, held: Vec<NodeId>) -> Relay {
        let (gate, receiver) = watch::channel(false);
        let hold = Hold::HelloOf(receiver, held);
        let mut relay = Relay::launch(seed, None, answer, FACTS.chain.chain_id, hold).await;
        relay.gate = Some(gate);
        relay
    }

    /// [`Relay::start`], a relay that accepts the hello of every key but refuses every request on
    /// the links of the client keys `refused` (403), as a relay that does not serve their
    /// validators. Their requests are [`Relay::held_requests`].
    pub async fn start_refusing_for(seed: u8, answer: Answer, refused: Vec<NodeId>) -> Relay {
        let hold = Hold::RefuseOf(refused);
        Relay::launch(seed, None, answer, FACTS.chain.chain_id, hold).await
    }

    /// [`Relay::start`], a relay that completes the handshake and refuses every hello with
    /// `refusal`.
    pub async fn start_refusing_hello(seed: u8, refusal: HelloRefusal) -> Relay {
        let (answer, hold) = (answers(|_, _| None), Hold::RefuseHello(refusal));
        Relay::launch(seed, None, answer, FACTS.chain.chain_id, hold).await
    }

    /// [`Relay::start`], a relay that completes the handshake but does not let the WebSocket open
    /// until [`Relay::release`]: a relay whose open takes longer than the forger waits. The bytes
    /// the client sends meanwhile are kept, and a client that closes is seen at once.
    pub async fn start_stalled(seed: u8, allowed: Option<Vec<NodeId>>, answer: Answer) -> Relay {
        let (gate, held) = watch::channel(false);
        let mut relay = Relay::launch(
            seed,
            allowed,
            answer,
            FACTS.chain.chain_id,
            Hold::Open(held),
        )
        .await;
        relay.gate = Some(gate);
        relay
    }

    /// How many links the relay holds open now: handshakes completed whose connection has not
    /// ended.
    pub fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    /// Answer the hellos a held relay has been given, and every later one.
    pub fn release(&self) {
        if let Some(gate) = &self.gate {
            gate.send_replace(true);
        }
    }

    async fn launch(
        seed: u8,
        allowed: Option<Vec<NodeId>>,
        answer: Answer,
        chain_id: u64,
        hold: Hold,
    ) -> Relay {
        let (held, stall, held_keys, refused) = match hold {
            Hold::Nothing => (None, None, None, None),
            Hold::Hello(gate) => (Some(gate), None, None, None),
            Hold::Open(gate) => (None, Some(gate), None, None),
            Hold::HelloOf(gate, keys) => (Some(gate), None, Some(keys), None),
            Hold::RefuseOf(keys) => (None, None, Some(keys), None),
            Hold::RefuseHello(refusal) => (None, None, None, Some(refusal)),
        };
        ready();
        let identity = identity(seed);
        let policy: Arc<dyn PeerKeyPolicy> = match allowed {
            Some(ids) => Arc::new(AllowList::new(ids)),
            None => Arc::new(AnyNode),
        };
        let config = Arc::new(TlsProfile::server(&identity, policy).expect("a server profile"));
        let hello = Hello {
            chain_id,
            genesis_hash: FACTS.chain.genesis_hash,
            protocol_version: FACTS.protocol_version,
            next: FACTS.next,
            node_id: identity.node_id().0,
            validator: None,
            p2p_port: 0,
            api_port: 0,
            indexer_port: 0,
            version: VERSION.to_owned(),
        };
        let hello = heartwood_p2p_wire::hello::encode(&hello).expect("a hello");
        let behind = (Ipv4Addr::LOCALHOST, 0).into();
        // With keys named, a second peer answers the other keys' hellos at once.
        let (peer, held_peer) = match (held, &held_keys) {
            (Some(gate), Some(_)) => {
                let held = MockPeer::answering_with_held_hello(
                    behind,
                    answer.clone(),
                    hello.clone(),
                    gate,
                );
                let open = MockPeer::answering_with_hello(behind, answer, hello);
                (open.await, Some(held.await.expect("a mock peer")))
            }
            (None, Some(_)) => {
                let refuse: Answer = Arc::new(|_, _| Reply::Error {
                    status: 403,
                    payload: br#"{"statusCode":403,"error":"Forbidden","message":"Unknown key"}"#
                        .to_vec(),
                });
                let refusing = MockPeer::answering_with_hello(behind, refuse, hello.clone());
                let open = MockPeer::answering_with_hello(behind, answer, hello);
                (open.await, Some(refusing.await.expect("a mock peer")))
            }
            (Some(gate), None) => (
                MockPeer::answering_with_held_hello(behind, answer, hello, gate).await,
                None,
            ),
            (None, None) => match refused {
                Some(refusal) => (MockPeer::refusing_hello(behind, refusal).await, None),
                None => (
                    MockPeer::answering_with_hello(behind, answer, hello).await,
                    None,
                ),
            },
        };
        let peer = peer.expect("a mock peer");
        let (open, held_at) = (peer.address(), held_peer.as_ref().map(MockPeer::address));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("a listener");
        let address = listener.local_addr().expect("an address");
        let clients: Arc<Mutex<Vec<NodeId>>> = Arc::default();
        let tasks: Arc<Mutex<Vec<AbortHandle>>> = Arc::default();
        let live: Arc<AtomicUsize> = Arc::default();
        let (seen, held, counted) = (clients.clone(), tasks.clone(), live.clone());
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (config, seen) = (config.clone(), seen.clone());
                let (stall, counted) = (stall.clone(), counted.clone());
                let held_keys = held_keys.clone();
                let serving = tokio::spawn(async move {
                    let Ok((mut tls, client)) = accept(config, stream, HANDSHAKE_LIMIT).await
                    else {
                        return;
                    };
                    lock(&seen).push(client);
                    let behind = match (&held_keys, held_at) {
                        (Some(keys), Some(held)) if keys.contains(&client) => held,
                        _ => open,
                    };
                    counted.fetch_add(1, Ordering::SeqCst);
                    let _live = Live(counted);
                    let mut kept = Vec::new();
                    if let Some(mut gate) = stall {
                        let mut chunk = [0_u8; 4096];
                        loop {
                            tokio::select! {
                                opened = gate.wait_for(|open| *open) => {
                                    if opened.is_err() {
                                        return;
                                    }
                                    break;
                                }
                                read = tls.read(&mut chunk) => match read {
                                    Ok(0) | Err(_) => return,
                                    Ok(n) => kept.extend_from_slice(&chunk[..n]),
                                },
                            }
                        }
                    }
                    let Ok(mut behind) = TcpStream::connect(behind).await else {
                        return;
                    };
                    if behind.write_all(&kept).await.is_err() {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut tls, &mut behind).await;
                });
                lock(&held).push(serving.abort_handle());
            }
        });
        lock(&tasks).push(task.abort_handle());
        Relay {
            identity,
            address,
            peer,
            held_peer,
            clients,
            tasks,
            live,
            gate: None,
        }
    }

    /// The forger's option entry for this relay, pinned to the relay's own id.
    pub fn host(&self) -> RelayHost {
        self.host_pinned_to(self.identity.node_id())
    }

    /// The forger's option entry for this relay, pinned to `id` (another node's, for a test of a
    /// relay that is not the one named).
    pub fn host_pinned_to(&self, id: NodeId) -> RelayHost {
        let hostname = self.address.ip().to_string();
        RelayHost::new(&hostname, self.address.port(), id).expect("an IP address")
    }

    /// The ids of the client keys whose handshakes completed, in order, one entry per link.
    pub fn clients(&self) -> Vec<NodeId> {
        lock(&self.clients).clone()
    }

    /// The requests the relay received, in order.
    pub fn requests(&self) -> Vec<(RouteId, Vec<u8>)> {
        let held = self.held_peer.iter().flat_map(MockPeer::requests);
        self.peer.requests().into_iter().chain(held).collect()
    }

    /// The requests the links of the held keys received ([`Relay::start_held_for`]).
    pub fn held_requests(&self) -> Vec<(RouteId, Vec<u8>)> {
        self.held_peer.iter().flat_map(MockPeer::requests).collect()
    }

    /// How many requests on `route` the relay received.
    pub fn count(&self, route: RouteId) -> usize {
        self.requests().iter().filter(|(r, _)| *r == route).count()
    }

    /// Close the listener and every link, as a relay that goes down does.
    pub fn stop(self) {
        lock(&self.tasks).iter().for_each(AbortHandle::abort);
        drop(self.peer);
        drop(self.held_peer);
    }
}

/// An answer to every request with the payload `route_payload` gives, nothing for a route it has
/// none for.
pub fn answers(route_payload: fn(RouteId, &[u8]) -> Option<Vec<u8>>) -> Answer {
    Arc::new(move |route, payload| match route_payload(route, payload) {
        Some(bytes) => Reply::Payload(bytes),
        None => Reply::Silence,
    })
}

/// A listener that takes connections and says nothing: a relay that does nothing past its limit.
/// Returns where it listens and the handle that keeps the connections open.
pub async fn silent() -> (SocketAddr, AbortHandle) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a listener");
    let address = listener.local_addr().expect("an address");
    let task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    (address, task.abort_handle())
}

/// Wait until `done` holds, for at most 30 s.
pub async fn until(what: &str, done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "waited for {what}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
