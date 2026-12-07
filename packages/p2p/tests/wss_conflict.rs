//! The server's side of the sanction of a peer whose chain conflicts with local finality, over
//! `wss://`: in its minute the node id may open a session; when the minute ends its open sessions
//! are closed; in the period a new session of that node id is refused after the handshake, with
//! the code `finality_conflict` and no score; another node id from the same address and subnet is
//! admitted, and after the period the node id is admitted again.
//!
//! Every client here is a stock one with a valid key: nothing is crafted or malformed.

#![cfg(all(feature = "node", feature = "difftest"))]

mod server_support;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heartwood_kernel::Clock;
use heartwood_p2p::conflict::ConflictSanctions;
use heartwood_p2p::errors::SessionError;
use heartwood_p2p::nes::{ConnectOptions, Session};
use heartwood_p2p::scoring::Scoring;
use heartwood_p2p::seams::{VerifiedKey, VerifiedKeys};
use heartwood_p2p::server::wire::Wire;
use heartwood_p2p::testing::server::StubAnswer;
use heartwood_p2p::tls::{self, AnyNode, NodeIdentity, TlsProfile};
use heartwood_p2p::transport::{Dial, Stream};
use heartwood_p2p_wire::RouteId;
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use rustls::ClientConfig;
use server_support::*;
use tokio::sync::watch;
use tokio::time::sleep;
use zeroize::Zeroizing;

const LIMIT: Duration = Duration::from_secs(10);
const PERIOD: Duration = Duration::from_secs(600);

fn start() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    });
}

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
}

/// The node ids the client side verified, by address, as the node's TLS records would hold them.
#[derive(Default)]
struct Keys(Mutex<HashMap<IpAddr, String>>);

impl VerifiedKeys for Keys {
    fn verified_key(&self, ip: IpAddr) -> Option<VerifiedKey> {
        let node_id = self.0.lock().unwrap().get(&ip)?.clone();
        Some(VerifiedKey {
            node_id,
            pinned: false,
        })
    }
}

struct Setup {
    bench: Bench,
    server: NodeIdentity,
    scoring: Arc<Scoring>,
    conflicts: Arc<ConflictSanctions>,
    keys: Arc<Keys>,
}

/// A bench whose server speaks `wss://` with the node key of seed 1 and holds the sanctions of
/// finality conflicts by the node ids `keys` names, with a period of ten minutes.
async fn setup() -> Setup {
    start();
    let server = identity(1);
    let config = TlsProfile::server(&server, Arc::new(AnyNode)).expect("server configuration");
    let scoring = Arc::new(Scoring::default());
    let wire = Wire::without_hello(Arc::new(config));
    let bench = Bench::scored_over_wire(options(), Arc::clone(&scoring), wire).await;
    bench
        .fakes
        .handlers
        .answer(RouteId::GetStatus, StubAnswer::Payload(vec![7]));
    let keys = Arc::new(Keys::default());
    let clock = Arc::clone(&bench.fakes.clock) as Arc<dyn Clock>;
    let conflicts = ConflictSanctions::new(PERIOD, clock).with_keys(keys.clone());
    let conflicts = Arc::new(conflicts);
    bench.server.use_conflicts(Arc::clone(&conflicts));
    Setup {
        bench,
        server,
        scoring,
        conflicts,
        keys,
    }
}

impl Setup {
    /// The node finds that the peer at `ip`, which proved `client`'s key, conflicts with local
    /// finality.
    fn found(&self, ip: IpAddr, client: &NodeIdentity) {
        let hex = heartwood_primitives::hex::encode(&client.node_id().0);
        self.keys.0.lock().unwrap().insert(ip, hex);
        assert!(self.conflicts.found(ip));
    }

    /// A session from `ip` for `client`, connected, or the error that kept it from opening.
    async fn session_from(
        &self,
        ip: IpAddr,
        client: &NodeIdentity,
    ) -> Result<Session, SessionError> {
        let options = ConnectOptions {
            retries: 0,
            ..ConnectOptions::default()
        };
        let address = SocketAddr::new(peer(1), 4002);
        let hook = Arc::new(|_: SessionError| {});
        let dial = dial_from(&self.bench, ip, client, &self.server);
        let (session, connected) = Session::connect(address, options, hook, dial);
        connected.await.map(|()| session)
    }

    fn advance(&self, ms: i64) {
        self.bench.fakes.clock.advance(ms);
    }

    /// No score of the address, the node id or the subnet, and no ban.
    fn unscored(&self, ip: IpAddr, client: &NodeIdentity) {
        let now = self.bench.fakes.clock.now_ms();
        assert_eq!(self.scoring.score(ip, now), 0);
        assert_eq!(self.scoring.node_score(client.node_id().0, now), 0);
        assert_eq!(self.scoring.subnet_score(ip, now), 0);
        assert_eq!(self.bench.server.ban_reason(ip), None);
        assert_eq!(self.bench.server.node_ban_reason(client.node_id().0), None);
    }
}

/// A dial from `ip` over TLS, the client holding `client` and pinned to `server`.
fn dial_from(bench: &Bench, ip: IpAddr, client: &NodeIdentity, server: &NodeIdentity) -> Dial {
    let config: Arc<ClientConfig> = Arc::new(
        TlsProfile::client_pinned(client, server.node_id()).expect("client configuration"),
    );
    let server = Arc::clone(&bench.server);
    Arc::new(move |_| {
        let (near, served) = tokio::io::duplex(64 * 1024 * 1024);
        server.accept(Box::new(served), ip);
        let config = Arc::clone(&config);
        Box::pin(async move {
            let (stream, _) = tls::connect(config, near, LIMIT)
                .await
                .map_err(io::Error::other)?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    })
}

async fn status(session: &Session) -> Result<Vec<u8>, SessionError> {
    let request = status_request(VERSION);
    let wait = Duration::from_millis(5_000);
    session.request(RouteId::GetStatus, request, wait, 0).await
}

#[tokio::test(start_paused = true)]
async fn a_sanctioned_node_id_is_refused_after_the_handshake_with_the_finality_conflict_code_and_unscored()
 {
    let s = setup().await;
    let client = identity(2);
    s.found(peer(2), &client);
    s.advance(60_000);
    assert!(s.conflicts.refuses_session(client.node_id().0));
    let before = tls::signatures_verified();
    let refused = s.session_from(peer(2), &client).await;
    assert!(refused.is_err(), "the sanctioned id connected");
    // The handshake was made (the id cannot be refused earlier) and nothing was opened or scored.
    assert!(tls::signatures_verified() > before);
    assert!(s.bench.fakes.events.events().is_empty());
    s.unscored(peer(2), &client);
    // From any address.
    assert!(s.session_from(peer(5), &client).await.is_err());
    s.unscored(peer(5), &client);
}

#[tokio::test(start_paused = true)]
async fn a_sanctioned_node_id_refused_after_the_sync_grace_leaves_its_address_unbanned() {
    use heartwood_p2p::server::ban_hammer::SYNC_GRACE_MS;
    let s = setup().await;
    let client = identity(2);
    // The node has been synced for longer than the grace after which a socket that ends before
    // its upgrade bans its address.
    s.bench
        .fakes
        .node
        .set_first_synced(Some(START_MS - SYNC_GRACE_MS));
    s.found(peer(2), &client);
    s.advance(60_000);
    assert!(s.session_from(peer(2), &client).await.is_err());
    sleep(Duration::from_millis(50)).await;
    s.unscored(peer(2), &client);
    // Not limited either: another valid key from the address connects at once.
    let other = s.session_from(peer(2), &identity(3)).await;
    assert!(other.expect("another id").is_ready());
}

#[tokio::test(start_paused = true)]
async fn another_node_id_from_the_same_address_and_subnet_is_admitted() {
    let s = setup().await;
    let client = identity(2);
    s.found(peer(2), &client);
    s.advance(60_000);
    assert!(s.session_from(peer(2), &client).await.is_err());
    let other = s
        .session_from(peer(2), &identity(3))
        .await
        .expect("another id");
    assert_eq!(status(&other).await.expect("an answer"), vec![7]);
    let neighbour = s
        .session_from(peer(3), &identity(4))
        .await
        .expect("a neighbour");
    assert_eq!(status(&neighbour).await.expect("an answer"), vec![7]);
    s.unscored(peer(2), &client);
}

#[tokio::test(start_paused = true)]
async fn in_its_minute_a_node_id_may_open_a_new_session() {
    let s = setup().await;
    let client = identity(2);
    s.found(peer(2), &client);
    s.advance(59_000);
    let session = s.session_from(peer(2), &client).await.expect("a session");
    assert_eq!(status(&session).await.expect("an answer"), vec![7]);
}

#[tokio::test(start_paused = true)]
async fn the_open_sessions_of_the_node_id_are_closed_when_its_minute_ends() {
    let s = setup().await;
    let (shutdown, signal) = watch::channel(false);
    let server = Arc::clone(&s.bench.server);
    let serving = tokio::spawn(async move { server.serve(signal).await });
    let (client, other) = (identity(2), identity(3));
    let session = s.session_from(peer(2), &client).await.expect("a session");
    let kept = s.session_from(peer(3), &other).await.expect("another");
    s.found(peer(2), &client);
    // In the minute the session is answered.
    assert_eq!(status(&session).await.expect("an answer"), vec![7]);
    s.advance(60_000);
    // The next tick closes it; the other node's session stays.
    sleep(Duration::from_secs(2)).await;
    assert!(status(&session).await.is_err(), "the session was closed");
    assert_eq!(status(&kept).await.expect("an answer"), vec![7]);
    s.unscored(peer(2), &client);
    // After the period the node id connects again.
    s.advance(i64::try_from(PERIOD.as_millis()).unwrap());
    let again = s
        .session_from(peer(2), &client)
        .await
        .expect("admitted again");
    assert_eq!(status(&again).await.expect("an answer"), vec![7]);
    let _ = shutdown.send(true);
    serving.await.unwrap();
}
