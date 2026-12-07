//! Who a `wss://` peer is: the node id each side derives from the key the handshake verified, the
//! operator's pins on the dial and on the listener, and a dial that is never made in the clear.
//!
//! Every peer here is a node of this crate with its own generated key, or a stand-in that only notes what it was sent first.
//! Tests that need crafted input (a tampered signature, a malformed handshake) are not here; they
//! are run separately by a person.

#![cfg(all(feature = "node", feature = "difftest"))]

mod server_support;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use heartwood_p2p::errors::SessionError;
use heartwood_p2p::nes::{ConnectOptions, Session};
use heartwood_p2p::seams::VerifiedKeys;
use heartwood_p2p::server::wire::{NodeWire, Wire};
use heartwood_p2p::testing::server::StubAnswer;
use heartwood_p2p::tls::{
    self, AnyNode, DialPlan, NodeId, NodeIdentity, PeerKey, PeerKeys, PeerPins, Standing,
    TlsProfile,
};
use heartwood_p2p::transport::{Dial, Stream};
use heartwood_p2p_wire::RouteId;
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use rustls::ServerConfig;
use server_support::*;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

fn start() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    });
}

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
}

fn server_config(identity: &NodeIdentity) -> Arc<ServerConfig> {
    Arc::new(TlsProfile::server(identity, Arc::new(AnyNode)).expect("a server configuration"))
}

fn pins(entries: &[(IpAddr, NodeId)]) -> Arc<PeerPins> {
    Arc::new(PeerPins::new(entries.iter().copied()).expect("pins"))
}

/// A server that takes `wire`, serving on loopback.
struct Serving {
    bench: Bench,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Serving {
    async fn new(bench: Bench) -> Serving {
        bench
            .fakes
            .handlers
            .answer(RouteId::GetStatus, StubAnswer::Payload(vec![7]));
        let (stop, signal) = watch::channel(false);
        let server = Arc::clone(&bench.server);
        let task = tokio::spawn(async move { server.serve(signal).await });
        Serving { bench, stop, task }
    }

    async fn wire(wire: Wire) -> Serving {
        Serving::new(Bench::with_wire(options(), wire).await).await
    }

    /// The address a client dials.
    fn address(&self) -> SocketAddr {
        self.bench.server.local_addr()
    }

    async fn finish(self) {
        self.stop.send(true).expect("the server is listening");
        self.task.await.expect("the server stops");
    }
}

/// A session to `address` over `dial`, not retried.
async fn session_to(address: SocketAddr, dial: Dial) -> Result<Session, SessionError> {
    let options = ConnectOptions {
        retries: 0,
        ..ConnectOptions::default()
    };
    let hook = Arc::new(|_: SessionError| {});
    let (session, connected) = Session::connect(address, options, hook, dial);
    connected.await.map(|()| session)
}

async fn status(session: &Session) -> Result<Vec<u8>, SessionError> {
    let request = status_request(VERSION);
    session
        .request(RouteId::GetStatus, request, Duration::from_secs(5), 0)
        .await
}

/// A `wss` dial of the node `client`, binding `from`, under `pins`, noting keys in `keys`.
fn dial_of(client: &NodeIdentity, pins: Arc<PeerPins>, keys: &Arc<PeerKeys>, from: IpAddr) -> Dial {
    let plan = Arc::new(DialPlan::new(client, pins).expect("a plan"));
    tls::wss_planned(plan, Some(Arc::clone(keys)), Some(from))
}

#[tokio::test]
async fn the_node_id_each_side_derives_is_the_one_computed_from_the_peers_key() {
    start();
    let (server_id, client_id) = (identity(1), identity(2));
    let server_keys = Arc::new(PeerKeys::new());
    let wire = Wire::without_hello(server_config(&server_id))
        .with_peers(Arc::default(), Arc::clone(&server_keys));
    let serving = Serving::wire(wire).await;
    let client_keys = Arc::new(PeerKeys::new());
    let dial = dial_of(&client_id, Arc::default(), &client_keys, peer(7));
    let session = session_to(serving.address(), dial).await.expect("connects");
    assert_eq!(status(&session).await, Ok(vec![7]));
    // The client's record of the server: the id the key hashes to, verified, nobody's pin.
    let server_seen = PeerKey {
        node_id: NodeId::of(server_id.public_key()),
        standing: Standing::KeyVerified,
        inbound: false,
    };
    assert_eq!(client_keys.get(serving.address().ip()), Some(server_seen));
    assert_eq!(server_seen.node_id, server_id.node_id());
    // The server's record of the client, under the address the client bound.
    let client_seen = PeerKey {
        node_id: NodeId::of(client_id.public_key()),
        standing: Standing::KeyVerified,
        inbound: true,
    };
    assert_eq!(server_keys.get(peer(7)), Some(client_seen));
    assert_eq!(client_seen.node_id, client_id.node_id());
    // What the monitor lists is the same id in the form the API prints, and not a pin.
    let listed = server_keys.verified_key(peer(7)).expect("a listed key");
    assert_eq!(listed.node_id, client_id.node_id().to_hex());
    assert!(!listed.pinned);
    assert_eq!(server_keys.verified_key(peer(8)), None);
    drop(session);
    serving.finish().await;
}

#[tokio::test]
async fn a_dial_pinned_to_the_node_it_reaches_connects_and_records_it_as_pinned() {
    start();
    let (server_id, client_id) = (identity(1), identity(2));
    let serving = Serving::wire(Wire::without_hello(server_config(&server_id))).await;
    let server_ip = serving.address().ip();
    let pins = pins(&[(server_ip, server_id.node_id())]);
    let keys = Arc::new(PeerKeys::new());
    let dial = dial_of(&client_id, pins, &keys, peer(7));
    let session = session_to(serving.address(), dial).await.expect("connects");
    assert_eq!(status(&session).await, Ok(vec![7]));
    let seen = keys.get(server_ip).expect("a record");
    assert_eq!(seen.standing, Standing::Pinned);
    assert_eq!(seen.node_id, server_id.node_id());
    drop(session);
    serving.finish().await;
}

#[tokio::test]
async fn a_valid_key_that_is_not_the_pinned_one_is_refused_before_anything_is_sent() {
    start();
    let (server_id, client_id, other) = (identity(1), identity(2), identity(3));
    let serving = Serving::wire(Wire::without_hello(server_config(&server_id))).await;
    // The address is pinned to another node's id: the server's key is well formed and valid, and
    // it is not the one expected there.
    let pins = pins(&[(serving.address().ip(), other.node_id())]);
    let keys = Arc::new(PeerKeys::new());
    // A key an earlier connection verified at the address.
    let earlier = PeerKey {
        node_id: other.node_id(),
        standing: Standing::Pinned,
        inbound: false,
    };
    keys.record(serving.address().ip(), earlier);
    let dial = dial_of(&client_id, pins, &keys, peer(7));
    let refused = session_to(serving.address(), dial).await;
    assert!(refused.is_err());
    // The client signed nothing, opened no session and no longer holds any key for the address;
    // the server saw no request and no session (it had signed its own flight, which cannot be
    // avoided in TLS 1.3).
    assert_eq!(client_id.signatures_made(), 0);
    assert!(keys.is_empty());
    assert!(serving.bench.fakes.events.events().is_empty());
    assert!(serving.bench.fakes.handlers.requests().is_empty());
    serving.finish().await;
}

#[tokio::test]
async fn a_pin_on_one_address_does_not_change_how_another_is_dialled() {
    start();
    let (server_id, client_id) = (identity(1), identity(2));
    let serving = Serving::wire(Wire::without_hello(server_config(&server_id))).await;
    // Another address is pinned (to somebody else); the server's address has no pin.
    let elsewhere = pins(&[(peer(99), identity(5).node_id())]);
    let keys = Arc::new(PeerKeys::new());
    let dial = dial_of(&client_id, elsewhere, &keys, peer(7));
    let session = session_to(serving.address(), dial).await.expect("connects");
    assert_eq!(status(&session).await, Ok(vec![7]));
    let seen = keys.get(serving.address().ip()).expect("a record");
    assert_eq!(seen.standing, Standing::KeyVerified);
    drop(session);
    serving.finish().await;
}

#[tokio::test]
async fn each_pinned_address_is_dialled_with_the_key_pinned_to_it() {
    start();
    let client_id = identity(2);
    let (first_id, second_id) = (identity(1), identity(3));
    let on = |host| heartwood_p2p::server::ServerOptions { host, ..options() };
    let first = Serving::new(
        Bench::with_wire(on(peer(21)), Wire::without_hello(server_config(&first_id))).await,
    )
    .await;
    let second = Serving::new(
        Bench::with_wire(on(peer(22)), Wire::without_hello(server_config(&second_id))).await,
    )
    .await;
    // Two addresses, two ids: each connection must be checked against its own address's id.
    let pinned = pins(&[
        (first.address().ip(), first_id.node_id()),
        (second.address().ip(), second_id.node_id()),
    ]);
    let keys = Arc::new(PeerKeys::new());
    let dial = dial_of(&client_id, pinned, &keys, peer(7));
    let one = session_to(first.address(), Arc::clone(&dial))
        .await
        .expect("the first");
    let two = session_to(second.address(), dial)
        .await
        .expect("the second");
    for (serving, id) in [(&first, &first_id), (&second, &second_id)] {
        let seen = keys.get(serving.address().ip()).expect("a record");
        assert_eq!(
            (seen.node_id, seen.standing),
            (id.node_id(), Standing::Pinned)
        );
    }
    drop((one, two));
    first.finish().await;
    second.finish().await;
}

#[tokio::test]
async fn the_listener_takes_the_pinned_key_from_a_pinned_address_and_refuses_another() {
    start();
    let (server_id, expected, stranger) = (identity(1), identity(2), identity(3));
    let server_keys = Arc::new(PeerKeys::new());
    // Address 7 is pinned to `expected`.
    let wire = Wire::without_hello(server_config(&server_id)).with_peers(
        pins(&[(peer(7), expected.node_id())]),
        Arc::clone(&server_keys),
    );
    let serving = Serving::wire(wire).await;
    let unpinned = || Arc::new(PeerKeys::new());
    // The pinned key from the pinned address: taken, and pinned.
    let dial = dial_of(&expected, Arc::default(), &unpinned(), peer(7));
    let session = session_to(serving.address(), dial).await.expect("connects");
    assert_eq!(status(&session).await, Ok(vec![7]));
    let seen = server_keys.get(peer(7)).expect("a record");
    assert_eq!(
        (seen.node_id, seen.standing),
        (expected.node_id(), Standing::Pinned)
    );
    drop(session);
    // Another node's key from the same address: refused before the upgrade, and the earlier key
    // no longer stands for the address.
    let dial = dial_of(&stranger, Arc::default(), &unpinned(), peer(7));
    let opened = || {
        serving
            .bench
            .fakes
            .events
            .events()
            .iter()
            .filter(|e| e.2)
            .count()
    };
    let before = opened();
    assert!(session_to(serving.address(), dial).await.is_err());
    assert_eq!(opened(), before);
    assert_eq!(server_keys.get(peer(7)), None);
    // The pinned node from an address nobody pinned is still that node.
    let dial = dial_of(&expected, Arc::default(), &unpinned(), peer(8));
    let moved = session_to(serving.address(), dial).await.expect("connects");
    assert_eq!(
        server_keys.get(peer(8)).map(|key| key.standing),
        Some(Standing::Pinned)
    );
    // Any other key from an address nobody pinned is taken, and only verified.
    let dial = dial_of(&stranger, Arc::default(), &unpinned(), peer(9));
    let other = session_to(serving.address(), dial).await.expect("connects");
    let seen = server_keys.get(peer(9)).expect("a record");
    assert_eq!(
        (seen.node_id, seen.standing),
        (stranger.node_id(), Standing::KeyVerified)
    );
    drop((moved, other));
    serving.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_pin_mismatch_after_the_sync_grace_leaves_its_address_unbanned() {
    use heartwood_p2p::server::ban_hammer::SYNC_GRACE_MS;
    start();
    let (server_id, expected, stranger) = (identity(1), identity(2), identity(3));
    let wire = Wire::without_hello(server_config(&server_id)).with_peers(
        pins(&[(peer(7), expected.node_id())]),
        Arc::new(PeerKeys::new()),
    );
    let serving = Serving::wire(wire).await;
    // The node has been synced for longer than the grace after which a socket that ends before
    // its upgrade bans its address.
    let fakes = &serving.bench.fakes;
    fakes.node.set_first_synced(Some(START_MS - SYNC_GRACE_MS));
    let unpinned = || Arc::new(PeerKeys::new());
    let dial = dial_of(&stranger, Arc::default(), &unpinned(), peer(7));
    assert!(session_to(serving.address(), dial).await.is_err());
    // The refusal is logged as one and bans nothing: the pinned node from the address connects.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(serving.bench.server.ban_reason(peer(7)), None);
    let dial = dial_of(&expected, Arc::default(), &unpinned(), peer(7));
    let session = session_to(serving.address(), dial).await.expect("connects");
    assert_eq!(status(&session).await, Ok(vec![7]));
    drop(session);
    serving.finish().await;
}

/// A listener that reads the first byte of each connection it takes, keeps it, and drops the
/// connection: a stand-in for a server whose answer does not matter, only what it was sent first.
struct FirstBytes {
    address: SocketAddr,
    seen: Arc<std::sync::Mutex<Vec<u8>>>,
    task: JoinHandle<()>,
}

impl FirstBytes {
    async fn new() -> FirstBytes {
        FirstBytes::at(peer(1)).await
    }

    async fn at(host: IpAddr) -> FirstBytes {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind((host, 0))
            .await
            .expect("bind");
        let address = listener.local_addr().expect("its address");
        let seen: Arc<std::sync::Mutex<Vec<u8>>> = Arc::default();
        let record = Arc::clone(&seen);
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                // A connection that opens and sends nothing is noted as 0.
                let mut byte = [0u8; 1];
                let first = match stream.read(&mut byte).await {
                    Ok(1) => byte[0],
                    _ => 0,
                };
                record.lock().unwrap().push(first);
            }
        });
        FirstBytes {
            address,
            seen,
            task,
        }
    }

    fn seen(&self) -> Vec<u8> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for FirstBytes {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The first byte of a TLS handshake record.
const TLS: u8 = 0x16;

#[tokio::test]
async fn a_dial_to_an_address_that_takes_no_tls_fails_every_time_and_is_never_made_in_the_clear() {
    start();
    let client_id = identity(2);
    let keys = Arc::new(PeerKeys::new());
    // Pinned or not, the address does not take TLS: the dial fails every time and never falls back
    // to a connection that proves nothing.
    let server = FirstBytes::new().await;
    let pinned = pins(&[(server.address.ip(), identity(1).node_id())]);
    for pins in [pinned, Arc::default()] {
        let dial = dial_of(&client_id, pins, &keys, peer(7));
        for _ in 0..3 {
            assert!(dial(server.address).await.is_err());
        }
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(server.seen(), [TLS; 6]);
    assert!(keys.is_empty());
    assert_eq!(client_id.signatures_made(), 0);
}

#[tokio::test]
async fn a_dial_that_cannot_connect_still_offers_tls_to_the_next_server_on_the_port() {
    start();
    let client_id = identity(2);
    let keys = Arc::new(PeerKeys::new());
    // A port nobody listens on.
    let free = std::net::TcpListener::bind((peer(1), 0)).expect("a free port");
    let address = free.local_addr().expect("its address");
    drop(free);
    let dial = dial_of(&client_id, Arc::default(), &keys, peer(7));
    let first: io::Result<Box<dyn Stream>> = dial(address).await;
    assert!(first.is_err());
    // A server comes up on that port later: the next dial still offers TLS first.
    let server_id = identity(1);
    let bench = Bench::with_wire(
        heartwood_p2p::server::ServerOptions {
            port: address.port(),
            ..options()
        },
        Wire::without_hello(server_config(&server_id)),
    )
    .await;
    let serving = Serving::new(bench).await;
    let session = session_to(serving.address(), dial)
        .await
        .expect("connects over TLS");
    assert_eq!(status(&session).await, Ok(vec![7]));
    assert!(keys.get(serving.address().ip()).is_some());
    drop(session);
    serving.finish().await;
}

#[tokio::test]
async fn the_wire_of_a_node_applies_its_pins_to_its_listener_and_to_its_dial() {
    start();
    let (server_id, client_id, other) = (identity(1), identity(2), identity(3));
    // The server node pins the address the client binds to the client's id; the client node pins
    // the server's address to the server's id.
    let server = NodeWire::without_hello(&server_id, None, pins(&[(peer(7), client_id.node_id())]))
        .expect("a wire");
    let server_keys = Arc::clone(&server.keys);
    let serving = Serving::wire(server.wire).await;
    let client = |pinned_to: NodeId, own: &NodeIdentity, from: IpAddr| {
        let pins = pins(&[(serving.address().ip(), pinned_to)]);
        NodeWire::without_hello(own, Some(from), pins).expect("a wire")
    };
    // The right node on each side connects; both sides record the other as pinned.
    let right = client(server_id.node_id(), &client_id, peer(7));
    let session = session_to(serving.address(), right.dial.clone())
        .await
        .expect("connects");
    assert_eq!(status(&session).await, Ok(vec![7]));
    assert_eq!(
        right.keys.get(serving.address().ip()).map(|k| k.standing),
        Some(Standing::Pinned)
    );
    assert_eq!(
        server_keys.get(peer(7)).map(|k| k.standing),
        Some(Standing::Pinned)
    );
    drop(session);
    // A client pinned to another id for the server's address is refused by its own dial.
    let wrong_pin = client(other.node_id(), &client_id, peer(7));
    let dial = wrong_pin.dial.clone();
    assert!(session_to(serving.address(), dial).await.is_err());
    assert!(wrong_pin.keys.is_empty());
    // Another key from the pinned address is refused by the server's listener.
    let stranger = client(server_id.node_id(), &other, peer(7));
    serving.bench.fakes.clock.advance(11_000);
    let dial = stranger.dial.clone();
    assert!(session_to(serving.address(), dial).await.is_err());
    // The earlier key no longer stands for the address.
    assert_eq!(server_keys.get(peer(7)), None);
    serving.finish().await;
}

#[test]
fn a_hidden_node_id_stays_hidden_when_many_other_peers_fill_the_record() {
    use heartwood_p2p::hidden::{HiddenEntry, HiddenPeers};
    use heartwood_p2p::tls::PEER_KEYS_CAPACITY;
    let hidden_id = NodeId([0x5a; 32]);
    let keys = Arc::new(PeerKeys::new());
    let entry = HiddenEntry::parse(&hidden_id.to_hex()).expect("a node id");
    let hidden = HiddenPeers::new([entry]).with_keys(Arc::clone(&keys) as Arc<dyn VerifiedKeys>);
    let key = |id: NodeId| PeerKey {
        node_id: id,
        standing: Standing::KeyVerified,
        inbound: true,
    };
    let at = |n: usize| IpAddr::from(u32::try_from(n).unwrap().to_be_bytes());
    // The hidden node connects first, from an address nobody listed.
    keys.record(at(0), key(hidden_id));
    assert!(hidden.hides(at(0)));
    // A flood of other keys from other addresses fills the record twice over: the hidden node's
    // entry is the oldest, and only that makes it go.
    for n in 1..=2 * PEER_KEYS_CAPACITY {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&u64::try_from(n).unwrap().to_be_bytes());
        keys.record(at(n), key(NodeId(id)));
    }
    assert_eq!(keys.len(), PEER_KEYS_CAPACITY);
    assert!(
        hidden.hides(at(0)),
        "a listed id is not forgotten because other peers connected"
    );
    // The other peers are still bounded and are not hidden.
    assert!(!hidden.hides(at(2 * PEER_KEYS_CAPACITY)));
}

#[test]
fn the_debug_form_of_the_hidden_list_names_no_address_and_no_id() {
    use heartwood_p2p::hidden::{HiddenEntry, HiddenPeers};
    let id = NodeId([0x5a; 32]).to_hex();
    let entries = [id.as_str(), "203.0.113.77", "2001:db8:77::/48"];
    let hidden = HiddenPeers::new(entries.map(|e| HiddenEntry::parse(e).expect("an entry")));
    let shown = format!("{hidden:?}");
    for secret in ["5a5a", "203.0.113", "2001", "db8"] {
        assert!(!shown.contains(secret), "{shown}");
    }
}

#[test]
fn a_flood_of_other_keys_does_not_push_a_pinned_peer_out_of_the_record() {
    use heartwood_p2p::tls::PEER_KEYS_CAPACITY;
    start();
    let (own, pinned_node) = (identity(1), identity(2));
    let wire = NodeWire::without_hello(&own, None, pins(&[(peer(7), pinned_node.node_id())]))
        .expect("a wire");
    let key = |id: NodeId, standing| PeerKey {
        node_id: id,
        standing,
        inbound: true,
    };
    let at = |n: usize| IpAddr::from(u32::try_from(n + 1000).unwrap().to_be_bytes());
    // The pinned peer connects first, so that it is the oldest entry; then other keys from other
    // addresses fill the record twice over.
    wire.keys
        .record(peer(7), key(pinned_node.node_id(), Standing::Pinned));
    for n in 0..2 * PEER_KEYS_CAPACITY {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&u64::try_from(n).unwrap().to_be_bytes());
        wire.keys
            .record(at(n), key(NodeId(id), Standing::KeyVerified));
    }
    assert_eq!(wire.keys.len(), PEER_KEYS_CAPACITY);
    assert_eq!(
        wire.keys.get(peer(7)).map(|k| k.standing),
        Some(Standing::Pinned),
        "the key a pinned peer proved is not forgotten because strangers connected"
    );
}

#[tokio::test]
async fn a_dial_never_falls_back_from_a_pinned_address_with_another_key() {
    start();
    let (server_id, client_id, expected) = (identity(1), identity(2), identity(3));
    let serving = Serving::wire(Wire::without_hello(server_config(&server_id))).await;
    let ip = serving.address().ip();
    let keys = Arc::new(PeerKeys::new());
    let dial = dial_of(
        &client_id,
        pins(&[(ip, expected.node_id())]),
        &keys,
        peer(7),
    );
    // The server speaks TLS and holds a valid key, which is not the pinned one: every dial is
    // refused over TLS, none is made without it, and the client signs nothing.
    for _ in 0..3 {
        assert!(
            session_to(serving.address(), Arc::clone(&dial))
                .await
                .is_err()
        );
    }
    assert_eq!(client_id.signatures_made(), 0);
    assert!(keys.is_empty());
    assert!(serving.bench.fakes.events.events().is_empty());
    assert_eq!(serving.bench.server.ban_reason(peer(7)), None);
    serving.finish().await;
}

#[tokio::test]
async fn a_server_refuses_another_key_from_a_pinned_address_too() {
    start();
    let (server_id, expected, stranger) = (identity(1), identity(2), identity(3));
    let server_keys = Arc::new(PeerKeys::new());
    let wire = Wire::without_hello(server_config(&server_id)).with_peers(
        pins(&[(peer(7), expected.node_id())]),
        Arc::clone(&server_keys),
    );
    let serving = Serving::wire(wire).await;
    let keys = Arc::new(PeerKeys::new());
    let ok = session_to(
        serving.address(),
        dial_of(&expected, Arc::default(), &keys, peer(7)),
    )
    .await
    .expect("the pinned key connects");
    assert_eq!(status(&ok).await, Ok(vec![7]));
    drop(ok);
    let refused = session_to(
        serving.address(),
        dial_of(&stranger, Arc::default(), &keys, peer(7)),
    )
    .await;
    assert!(refused.is_err());
    assert_eq!(server_keys.get(peer(7)), None);
    serving.finish().await;
}

/// A dial by node id of `client`, binding `from`, noting keys in `keys`, as a `Dial` for a session
/// to a node named `expected`.
fn dial_naming(
    client: &NodeIdentity,
    expected: NodeId,
    keys: &Arc<PeerKeys>,
    from: IpAddr,
) -> Dial {
    let dial = tls::wss_expecting(client.clone(), Some(Arc::clone(keys)), Some(from));
    Arc::new(move |address| dial(address, expected))
}

#[tokio::test]
async fn a_dial_by_node_id_connects_to_the_node_it_names_and_records_it_as_pinned() {
    start();
    let (server_id, client_id) = (identity(1), identity(2));
    let serving = Serving::wire(Wire::without_hello(server_config(&server_id))).await;
    let keys = Arc::new(PeerKeys::new());
    let dial = dial_naming(&client_id, server_id.node_id(), &keys, peer(7));
    let session = session_to(serving.address(), dial).await.expect("connects");
    assert_eq!(status(&session).await, Ok(vec![7]));
    let key = keys.get(serving.address().ip()).expect("a record");
    assert_eq!(
        (key.node_id, key.standing, key.inbound),
        (server_id.node_id(), Standing::Pinned, false)
    );
    drop(session);
    serving.finish().await;
}

#[tokio::test]
async fn a_dial_by_node_id_refuses_another_valid_key_before_the_client_signs_or_sends() {
    start();
    let (server_id, client_id, named) = (identity(1), identity(2), identity(3));
    let serving = Serving::wire(Wire::without_hello(server_config(&server_id))).await;
    let keys = Arc::new(PeerKeys::new());
    // An older record of the address does not stand once its key is refused.
    keys.record(
        serving.address().ip(),
        PeerKey {
            node_id: server_id.node_id(),
            standing: Standing::KeyVerified,
            inbound: false,
        },
    );
    let dial = dial_naming(&client_id, named.node_id(), &keys, peer(7));
    for _ in 0..3 {
        assert!(
            session_to(serving.address(), Arc::clone(&dial))
                .await
                .is_err()
        );
    }
    assert_eq!(client_id.signatures_made(), 0);
    assert!(keys.is_empty());
    assert!(serving.bench.fakes.events.events().is_empty());
    assert_eq!(serving.bench.server.ban_reason(peer(7)), None);
    serving.finish().await;
}

#[tokio::test]
async fn a_dial_by_node_id_to_an_address_that_takes_no_tls_is_never_made_in_the_clear() {
    start();
    let client_id = identity(2);
    let server = FirstBytes::new().await;
    let keys = Arc::new(PeerKeys::new());
    let dial = dial_naming(&client_id, identity(1).node_id(), &keys, peer(7));
    for _ in 0..3 {
        assert!(dial(server.address).await.is_err());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(server.seen(), [TLS; 3]);
    assert!(keys.is_empty());
    assert_eq!(client_id.signatures_made(), 0);
}
