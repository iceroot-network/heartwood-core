//! The peer-to-peer server, as the reference's socket server and its nes plugin serve the peer
//! routes and the forger's internal routes.
//!
//! - [`listener`]: the TCP listener, the WebSocket upgrade on `/`, the socket timeout and the
//!   message limit; [`session`]: the nes server session of one socket.
//! - [`ban_hammer`]: the bans by address, node id and subnet, and one session per node id;
//!   [`caps`]: the inbound caps per subnet; [`handshake_limit`]: the handshake rate limits;
//!   [`wire`]: the TLS side of the listener (`wss://`, with the handshake time limit), the only
//!   transport a node's server has.
//! - [`plugins`]: the plugin chain in the reference's order, with [`rate_limit`] (the inbound
//!   limiter), [`await_block`] (the bounded wait for the queue's drain) and [`validation`] (the
//!   request checks).
//! - [`controllers`]: the route handlers; [`seams`]: the seam between the transport and the
//!   controllers.
//!
//! The server reaches the node only through [`crate::node_services`].

pub mod await_block;
pub mod ban_hammer;
pub mod caps;
pub mod controllers;
pub mod forger_link;
pub mod handshake_limit;
pub mod hello;
pub mod listener;
pub mod plugins;
pub mod rate_limit;
pub mod seams;
pub mod session;
pub mod validation;
pub mod wire;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use heartwood_kernel::{Clock, SystemClock};
use heartwood_p2p_wire::hello::Hello;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::AbortHandle;
use tokio::time::Instant;

use self::ban_hammer::BanHammer;
use self::caps::{CapRefusal, InboundCaps, SubnetLimits, TotalLimit};
use self::hello::HelloGate;
use self::listener::{ReplyBudget, Upgrade};
use self::plugins::{PluginParts, Plugins};
use self::seams::{RouteHandlers, SessionEvents, SessionId};
use self::session::{Control, ServerSession, SessionEnd, SessionParts};
use self::wire::{Refusal, Wire};
use crate::conflict::{ConflictSanctions, Key};
use crate::devnet::Addressing;
use crate::handshake::{HelloIdentity, LinkKind};
use crate::hidden::HiddenEntry;
use crate::node_id::NodeId;
use crate::node_services::{NodeServices, PeerSide};
use crate::options::P2pOptions;
use crate::scoring::{Offence, Sanction, Scoring, Source};
use crate::sentry::{Role, SentryPolicy};
use crate::transport::Stream;

/// How long AwaitBlock waits for the queue's drain at most, before it serves from the published
/// chain.
pub const AWAIT_BLOCK_BOUND: Duration = Duration::from_secs(8);
/// How long getStatus waits for the forger's signatures of a changed status before it serves the
/// header unsigned.
pub const ATTESTATION_WAIT: Duration = Duration::from_millis(500);
/// How long a stopping server waits for its sockets to close.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a new address waits for the socket that was told to end to make room for it.
pub const EVICTION_WAIT: Duration = Duration::from_millis(500);
/// How often the server closes the sessions of the peers whose minute of a finality conflict has
/// ended.
pub const CONFLICT_TICK: Duration = Duration::from_secs(1);

/// The server's options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerOptions {
    /// The address the listener binds (`server.hostname`).
    pub host: IpAddr,
    /// The port (`server.port`).
    pub port: u16,
    /// How long a ban lasts, in seconds (`server.banSeconds`).
    pub ban_seconds: u32,
    /// The forger's addresses (`remoteAccess`), exact and normalised; empty admits no forger.
    pub remote_access: Vec<IpAddr>,
    /// The version ranges a caller's version must satisfy when the milestone names none
    /// (`minimumVersions`).
    pub minimum_versions: Vec<String>,
    /// The requests per second from one address (`rateLimit`).
    pub rate_limit: u32,
    /// The postTransactions per second from one address (`rateLimitPostTransactions`).
    pub rate_limit_post_transactions: u32,
    /// The pool's `maxTransactionsPerRequest`; a postTransactions request carries at most
    /// [`ServerOptions::post_limit`].
    pub max_transactions_per_request: usize,
    /// The most addresses of one /24 or /48 with inbound sockets (`maxSameSubnetPeers`).
    pub max_same_subnet_peers: usize,
    /// The most inbound sockets of one /24 or /48 at once (`maxSubnetConnections`).
    pub max_subnet_connections: usize,
    /// The most inbound sockets of one /24 or /48 in their handshake at once
    /// (`maxSubnetHandshakes`).
    pub max_subnet_handshakes: usize,
    /// The most inbound sockets of one address at once (`maxAddressConnections`).
    pub max_address_connections: usize,
    /// The most inbound sockets of all addresses together (`maxInboundConnections`).
    pub max_inbound_connections: usize,
    /// The part of those that only known peers may use (`reservedInboundConnections`).
    pub reserved_inbound_connections: usize,
    /// How long a session may make no request after its hello before it is closed
    /// (`idleAfterHelloSeconds`).
    pub idle_after_hello: Duration,
    /// The longest AwaitBlock wait.
    pub await_block_bound: Duration,
    /// The longest wait for the forger's signatures of a changed status.
    pub attestation_wait: Duration,
    /// How a devnet node takes its address.
    pub addressing: Addressing,
    /// The node's place in a sentry layout (`relayRole`).
    pub role: Role,
    /// A private relay's sentries (`sentries`).
    pub sentries: Vec<HiddenEntry>,
    /// The deny file that partitions a devnet (`devnet.denyFile`, feature `devnet`).
    #[cfg(feature = "devnet")]
    pub deny_file: Option<std::path::PathBuf>,
}

impl ServerOptions {
    /// The most transactions a postTransactions request may carry: the pool's count, and never
    /// fewer than [`crate::options::POST_BATCH`], the batch every relay posts in.
    pub fn post_limit(&self) -> usize {
        self.max_transactions_per_request
            .max(crate::options::POST_BATCH)
    }

    /// The server's options of `options`. The exact `remoteAccess` entries are kept, normalised
    /// (an IPv4-mapped IPv6 address as its IPv4 address); an entry with a prefix length matches
    /// no source, as the reference's match of its text matches none, and is left out.
    pub fn from_p2p(options: &P2pOptions) -> ServerOptions {
        let exact = |entry: &String| entry.parse::<IpAddr>().ok();
        let remote_access = options.remote_access.iter().filter_map(exact);
        ServerOptions {
            host: options.host,
            port: options.port,
            ban_seconds: options.ban_seconds,
            remote_access: remote_access.map(|ip| ip.to_canonical()).collect(),
            minimum_versions: options.minimum_versions.clone(),
            rate_limit: options.rate_limit,
            rate_limit_post_transactions: options.rate_limit_post_transactions,
            max_transactions_per_request: options.max_transactions_per_request,
            max_same_subnet_peers: options.max_same_subnet_peers,
            max_subnet_connections: options.max_subnet_connections,
            max_subnet_handshakes: options.max_subnet_handshakes,
            max_address_connections: options.max_address_connections,
            max_inbound_connections: options.max_inbound_connections,
            reserved_inbound_connections: options.reserved_inbound_connections,
            idle_after_hello: options.idle_after_hello,
            await_block_bound: AWAIT_BLOCK_BOUND,
            attestation_wait: ATTESTATION_WAIT,
            addressing: options.addressing,
            role: options.relay_role,
            sentries: options.sentries.clone(),
            #[cfg(feature = "devnet")]
            deny_file: options.deny_file.clone(),
        }
    }
}

/// The server could not start.
#[derive(Debug, Error)]
pub enum ServerError {
    /// The listener could not bind its address.
    #[error("the P2P server cannot listen on {address}: {source}")]
    Bind {
        /// The address.
        address: SocketAddr,
        /// Why.
        source: std::io::Error,
    },
}

/// What the server is made of.
pub struct ServerParts {
    /// The options.
    pub options: ServerOptions,
    /// The node.
    pub node: Arc<dyn NodeServices>,
    /// The peer side.
    pub peers: Arc<dyn PeerSide>,
    /// The route handlers.
    pub handlers: Arc<dyn RouteHandlers>,
    /// Who hears of the sockets' opens and closes.
    pub events: Arc<dyn SessionEvents>,
    /// The scores of the sources. The controllers score the failures of posted transactions on
    /// the same board (the node gives both the same one), so that a source's offences of every
    /// kind add up.
    pub scoring: Arc<Scoring>,
}

/// The server: its listener, the sessions, the ban list, the limiter and the caps.
pub struct P2pServer {
    listener: Mutex<Option<TcpListener>>,
    address: SocketAddr,
    shared: Arc<Shared>,
}

/// What every connection's task shares.
struct Shared {
    plugins: Arc<Plugins>,
    ban_hammer: Arc<BanHammer>,
    sentry: SentryPolicy,
    caps: InboundCaps,
    node: Arc<dyn NodeServices>,
    peers: Arc<dyn PeerSide>,
    events: Arc<dyn SessionEvents>,
    clock: Arc<dyn Clock>,
    beats_from: Instant,
    /// How long a socket may make no request after its hello.
    idle_after_hello: Duration,
    serial: AtomicU64,
    /// The unwritten reply bytes of all the sockets that are no forger's.
    replies: Arc<ReplyBudget>,
    /// The sockets told to end to make room for a new address, until they have ended.
    evicted: Mutex<HashSet<SessionId>>,
    /// Told whenever a socket has ended and released its place.
    released: Notify,
    /// Each open socket's address and its session's orders.
    sessions: Mutex<HashMap<SessionId, (IpAddr, mpsc::UnboundedSender<Control>)>>,
    /// The writes still going on after their session ended, the last one of each node id (of each
    /// address, for a socket that proved no key).
    drains: Mutex<HashMap<DrainKey, AbortHandle>>,
    /// The TLS side of the listener; none only for the plain servers of the tests (feature
    /// `difftest`).
    wire: Option<Wire>,
    /// The sanction of peers whose chain conflicts with local finality, when the node has one.
    conflicts: OnceLock<Arc<ConflictSanctions>>,
}

/// Whose leftover writes a drain is: the session's node id when its handshake proved one, else
/// the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum DrainKey {
    Node([u8; 32]),
    Address(IpAddr),
}

impl P2pServer {
    /// Bind the listener of `parts` without TLS, for the tests' servers; a bind failure is the
    /// error. A node's server always takes its connections over TLS ([`P2pServer::bind_wire`]):
    /// there is no plaintext listener outside the tests.
    #[cfg(feature = "difftest")]
    pub async fn bind(parts: ServerParts) -> Result<P2pServer, ServerError> {
        P2pServer::bind_with_clock(parts, Arc::new(SystemClock)).await
    }

    /// [`P2pServer::bind`], with the bans timed by `clock`.
    #[cfg(feature = "difftest")]
    pub async fn bind_with_clock(
        parts: ServerParts,
        clock: Arc<dyn Clock>,
    ) -> Result<P2pServer, ServerError> {
        P2pServer::bind_inner(parts, clock, None).await
    }

    /// Bind the listener of `parts` with the connections taken over TLS as `wire` says (`wss://`);
    /// `P2pServer::bind` (feature `difftest`) is the same without TLS.
    pub async fn bind_wire(parts: ServerParts, wire: Wire) -> Result<P2pServer, ServerError> {
        P2pServer::bind_wire_with_clock(parts, Arc::new(SystemClock), wire).await
    }

    /// [`P2pServer::bind_wire`], with the bans and the rate limits timed by `clock`.
    pub async fn bind_wire_with_clock(
        parts: ServerParts,
        clock: Arc<dyn Clock>,
        wire: Wire,
    ) -> Result<P2pServer, ServerError> {
        P2pServer::bind_inner(parts, clock, Some(wire)).await
    }

    async fn bind_inner(
        parts: ServerParts,
        clock: Arc<dyn Clock>,
        wire: Option<Wire>,
    ) -> Result<P2pServer, ServerError> {
        let address = SocketAddr::new(parts.options.host, parts.options.port);
        let bind = |source| ServerError::Bind { address, source };
        let listener = TcpListener::bind(address).await.map_err(bind)?;
        let address = listener.local_addr().map_err(bind)?;
        let options = Arc::new(parts.options);
        let sentry = SentryPolicy::new(options.role, options.sentries.iter().cloned());
        let ban_hammer = Arc::new(BanHammer::with_scoring(
            options.ban_seconds,
            options.remote_access.clone(),
            parts.scoring,
        ));
        let limits = SubnetLimits {
            connections: options.max_subnet_connections,
            handshakes: options.max_subnet_handshakes,
            per_address: options.max_address_connections,
        };
        let total = TotalLimit {
            connections: options.max_inbound_connections,
            reserved: options.reserved_inbound_connections,
        };
        let caps =
            InboundCaps::with_limits(options.max_same_subnet_peers, limits).with_total(total);
        let idle_after_hello = options.idle_after_hello;
        let plugins = Arc::new(Plugins::new(PluginParts {
            options,
            node: Arc::clone(&parts.node),
            peers: Arc::clone(&parts.peers),
            handlers: parts.handlers,
            ban_hammer: Arc::clone(&ban_hammer),
            clock: Arc::clone(&clock),
        }));
        let shared = Arc::new(Shared {
            plugins,
            ban_hammer,
            sentry,
            caps,
            node: parts.node,
            peers: parts.peers,
            events: parts.events,
            clock,
            beats_from: Instant::now(),
            idle_after_hello,
            serial: AtomicU64::new(0),
            replies: Arc::default(),
            evicted: Mutex::default(),
            released: Notify::new(),
            sessions: Mutex::default(),
            drains: Mutex::default(),
            wire,
            conflicts: OnceLock::new(),
        });
        let listener = Mutex::new(Some(listener));
        Ok(P2pServer {
            listener,
            address,
            shared,
        })
    }

    /// The address the listener is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Refuse from now the node ids that `conflicts` disconnects for a finality conflict, and
    /// close their sessions when their minute ends (each second while [`P2pServer::serve`] runs).
    /// The first sanction given is the one kept.
    pub fn use_conflicts(&self, conflicts: Arc<ConflictSanctions>) {
        let _ = self.shared.conflicts.set(conflicts);
    }

    /// Close the sessions of the sanctions whose minute has ended: those whose handshake proved
    /// the node id, or, for a sanction by address, those from the address that proved none.
    fn close_conflicts(&self) {
        let Some(conflicts) = self.shared.conflicts.get() else {
            return;
        };
        for key in conflicts.due() {
            let hammer = &self.shared.ban_hammer;
            for (session, (ip, control)) in lock(&self.shared.sessions).iter() {
                let node = hammer.node_of(*session);
                let held = match key {
                    Key::Node(id) => node == Some(id),
                    Key::Address(at) => node.is_none() && ip.to_canonical() == at,
                };
                if held {
                    let _ = control.send(Control::Close);
                }
            }
        }
    }

    /// Accept and serve connections until `shutdown` turns true, then close every socket and
    /// wait for them, at most [`STOP_TIMEOUT`]. The listener closes when this returns.
    pub async fn serve(&self, mut shutdown: watch::Receiver<bool>) {
        let listener = lock(&self.listener).take();
        #[cfg(feature = "devnet")]
        let sweep = (self.shared.plugins.options().deny_file.clone())
            .map(|path| Sweep(tokio::spawn(Arc::clone(&self.shared).sweep_denied(path))));
        let mut tick = tokio::time::interval(CONFLICT_TICK);
        if let Some(listener) = listener {
            loop {
                tokio::select! {
                    // The borrow the wait returns is dropped at once, so the future stays Send.
                    () = async { drop(shutdown.wait_for(|stop| *stop).await) } => break,
                    _ = tick.tick() => self.close_conflicts(),
                    accepted = listener.accept() => match accepted {
                        Ok((stream, peer)) => {
                            let _ = stream.set_nodelay(true);
                            self.accept(Box::new(stream), peer.ip());
                        }
                        // Out of descriptors, say: try again shortly rather than at once.
                        Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                    },
                }
            }
        }
        #[cfg(feature = "devnet")]
        drop(sweep);
        self.close_where(|_| true);
        let _ = tokio::time::timeout(STOP_TIMEOUT, async {
            while !lock(&self.shared.sessions).is_empty() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
    }

    /// Serve one connection from `ip` on `stream`, as the listener serves each it accepts (tests
    /// hand it in-memory streams).
    pub fn accept(&self, stream: Box<dyn Stream>, ip: IpAddr) {
        tokio::spawn(Arc::clone(&self.shared).connection(stream, ip.to_canonical()));
    }

    /// Ban `ip` for `reason` from now, as the server bans an address that misbehaves: its new
    /// connections are refused at accept time until the ban ends. The forger's addresses are
    /// never banned.
    pub fn ban(&self, ip: IpAddr, reason: &str) {
        let ip = ip.to_canonical();
        self.shared
            .ban_hammer
            .ban(ip, reason, self.shared.clock.monotonic_ms());
    }

    /// A block that `source` posted was refused by the node for a fault no honest peer makes
    /// and that needs no local state (a decoding failure, a count or a size over the protocol's
    /// maximum; the node decides by the refusal code): the offence of a body the route refuses,
    /// as the controller scored it when it read the block whole and refused it with a 400
    /// (`Offence::Refused`, with the reason of that answer). It is scored against the source's
    /// address, its node id and its subnet, and bans at once where the rules do not enforce. The
    /// forger's addresses are never scored or banned. The caller need not be a peer the node
    /// holds.
    pub fn offend_refused_body(&self, source: &Source) -> Sanction {
        let now = self.shared.clock.monotonic_ms();
        let offence = Offence::Refused;
        let reason = controllers::VALIDATION_FAILED;
        self.shared.ban_hammer.offend(source, offence, reason, now)
    }

    /// A block that `source` posted on the socket of `session` was refused by the node for a
    /// fault that needs no local state, which no honest peer makes: the offence of
    /// [`P2pServer::offend_refused_body`], and the end of that socket, as the 400 for a body the
    /// route refuses ended it (the socket's close adds no ban of its own). A socket that has
    /// closed already is left alone, and so is the forger's.
    pub fn refuse_posted_block(&self, source: &Source, session: SessionId) -> Sanction {
        let sanction = self.offend_refused_body(source);
        if !self.shared.plugins.is_forger(source.ip)
            && let Some((_, orders)) = lock(&self.shared.sessions).get(&session)
        {
            self.shared.ban_hammer.refused(session);
            let _ = orders.send(Control::Destroy);
        }
        sanction
    }

    /// Ban the node `id` for `reason` from now: a connection whose handshake verifies its key is
    /// refused before the HTTP upgrade until the ban ends.
    pub fn ban_node(&self, id: [u8; 32], reason: &str) {
        let now = self.shared.clock.monotonic_ms();
        self.shared.ban_hammer.ban_node_id(id, reason, now);
    }

    /// Ban the subnet of `ip` (its /24, or its /64 of IPv6) for `reason` from now: its new
    /// connections are refused at accept time until the ban ends.
    pub fn ban_subnet(&self, ip: IpAddr, reason: &str) {
        let now = self.shared.clock.monotonic_ms();
        (self.shared.ban_hammer).ban_subnet(ip.to_canonical(), reason, now);
    }

    /// The reason `ip` was first banned with, while its ban is listed; the reason of its subnet's
    /// ban when its own is not.
    pub fn ban_reason(&self, ip: IpAddr) -> Option<String> {
        self.shared.ban_hammer.reason(ip.to_canonical())
    }

    /// The unwritten reply bytes of all the sockets that are no forger's, and the limit they share.
    pub fn reply_bytes(&self) -> (u64, u64) {
        (self.shared.replies.used(), self.shared.replies.limit())
    }

    /// Hold the sockets' unwritten reply bytes together to `limit` bytes from now on, instead of
    /// [`listener::NODE_BACKLOG`].
    pub fn limit_reply_bytes(&self, limit: u64) {
        self.shared.replies.set_limit(limit);
    }

    /// The sessions open now from the address `ip`, in the order they opened.
    pub fn sessions_of(&self, ip: IpAddr) -> Vec<SessionId> {
        let ip = ip.to_canonical();
        let mut ids: Vec<SessionId> = (lock(&self.shared.sessions).iter())
            .filter(|(_, (held, _))| held.to_canonical() == ip)
            .map(|(id, _)| *id)
            .collect();
        ids.sort();
        ids
    }

    /// The reason the node `id` was first banned with, while its ban is listed.
    pub fn node_ban_reason(&self, id: [u8; 32]) -> Option<String> {
        self.shared.ban_hammer.node_reason(id)
    }

    /// Close the forger's sessions (the sockets from `remoteAccess` addresses): the first step of
    /// a graceful shutdown.
    pub fn close_forger_sessions(&self) {
        let plugins = &self.shared.plugins;
        self.close_where(|ip| plugins.is_forger(ip));
    }

    fn close_where(&self, close: impl Fn(IpAddr) -> bool) {
        for (ip, control) in lock(&self.shared.sessions).values() {
            if close(*ip) {
                let _ = control.send(Control::Close);
            }
        }
    }
}

/// The task that reads a devnet's deny file, which ends when the server stops serving.
#[cfg(feature = "devnet")]
struct Sweep(tokio::task::JoinHandle<()>);

#[cfg(feature = "devnet")]
impl Drop for Sweep {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    #[cfg(feature = "devnet")]
    fn denied(&self, ip: IpAddr) -> bool {
        crate::devnet::is_denied(self.plugins.options().deny_file.as_deref(), ip)
    }

    /// Each second, read the deny file at `path` and close the open sessions of the addresses it
    /// lists, the forger's excepted; the close adds no ban.
    #[cfg(feature = "devnet")]
    async fn sweep_denied(self: Arc<Self>, path: std::path::PathBuf) {
        let mut watch = crate::devnet::DenyWatch::new(path);
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tick.tick().await;
            let denied = watch.refresh();
            for (id, (ip, control)) in lock(&self.sessions).iter() {
                if denied.contains(ip) && !self.plugins.is_forger(*ip) {
                    self.ban_hammer.refused(*id);
                    let _ = control.send(Control::Close);
                }
            }
        }
    }

    /// The TLS handshake when the server has a wire, then the HTTP upgrade on the stream it
    /// gives. A connection whose handshake verified a key is known by its node id from then on
    /// (`session`'s), and is refused here, before the upgrade, when that id is banned or, on a
    /// private relay, no sentry's.
    async fn upgrade(&self, stream: Box<dyn Stream>, ip: IpAddr, session: SessionId) -> Upgrade {
        let (stream, id) = match &self.wire {
            Some(wire) => {
                let standing = |id| {
                    let conflict = self.conflicts.get().is_some_and(|c| c.refuses_session(id));
                    match self.ban_hammer.node_banned(id, self.clock.monotonic_ms()) {
                        true => Some(Refusal::Banned),
                        false => conflict.then_some(Refusal::FinalityConflict),
                    }
                };
                match wire.negotiate(stream, ip, standing).await {
                    Ok((stream, id)) => (stream, Some(id)),
                    Err(refusal) => {
                        let code = refusal.code();
                        if let Some(code) = code {
                            heartwood_kernel::debug!("Closed a connection from {ip}: {code}");
                        }
                        // Every refusal of the wire is marked, scored or not: the close adds no
                        // address ban of its own, so one that is not scored (a pin mismatch, a
                        // banned id, a finality conflict) bans nobody else at the address.
                        self.ban_hammer.refused(session);
                        if refusal.scored() {
                            let source = Source { ip, node_id: None };
                            let reason = code.unwrap_or("handshake_too_slow");
                            let offence = Offence::HandshakeRefused;
                            let now = self.clock.monotonic_ms();
                            self.ban_hammer.offend(&source, offence, reason, now);
                        }
                        return Upgrade::Failed;
                    }
                }
            }
            None => (stream, None),
        };
        if !self.admitted_by_the_sentries(ip, id) {
            let source = Source { ip, node_id: id };
            let now = self.clock.monotonic_ms();
            let reason = "Not a sentry of this relay";
            // Scored, not banned at once: the close adds no ban of its own.
            self.ban_hammer.refused(session);
            self.ban_hammer
                .offend(&source, Offence::HandshakeRefused, reason, now);
            heartwood_kernel::debug!("Refused a connection from {ip}: {reason}");
            return Upgrade::Failed;
        }
        if let Some(id) = id {
            self.ban_hammer.identified(session, id);
        }
        // The forger's links are not held to the budget the strangers share.
        let budget = match self.plugins.is_forger(ip) {
            true => Arc::default(),
            false => Arc::clone(&self.replies),
        };
        listener::upgrade_with(stream, budget).await
    }

    /// Whether a private relay admits the connection from `ip` that proved `id`, if it did; every
    /// other role admits it, and the forger's addresses are admitted by any role.
    fn admitted_by_the_sentries(&self, ip: IpAddr, id: Option<[u8; 32]>) -> bool {
        if self.plugins.is_forger(ip) {
            return true;
        }
        match id {
            Some(id) => {
                let text = heartwood_primitives::hex::encode(&id);
                self.sentry.admits_node(ip, &text)
            }
            None => self.sentry.admits_unkeyed(ip),
        }
    }

    /// What `session` needs to judge its peer's hello: when the wire has a hello and the
    /// connection's handshake proved a node id.
    fn hello_gate(
        &self,
        session: SessionId,
        ip: IpAddr,
        accepted: Box<dyn Fn(&Hello) + Send + Sync>,
    ) -> Option<HelloGate> {
        let wire = self.wire.as_ref()?;
        // A sentry carries no validator identity: its hello names none whatever it is given.
        let mut identity = HelloIdentity::clone(wire.hello()?);
        identity.validator = self.sentry.hello_validator(identity.validator);
        let identity = Arc::new(identity);
        let peer = NodeId(self.ban_hammer.node_of(session)?);
        let kind = match self.plugins.is_forger(ip) {
            true => LinkKind::ForgerLink,
            false => LinkKind::Peer,
        };
        Some(HelloGate {
            identity,
            node: Arc::clone(&self.node),
            bans: Arc::clone(&self.ban_hammer),
            peers: Arc::clone(&self.peers),
            clock: Arc::clone(&self.clock),
            session,
            ip,
            peer,
            kind,
            within: wire.hello_limit(),
            accepted,
        })
    }

    /// Whether the wire has a hello to judge but the connection has no proven node id to judge
    /// it against: such a connection is never served.
    fn hello_unjudgeable(&self, session: SessionId) -> bool {
        let wired = (self.wire.as_ref()).is_some_and(|wire| wire.hello().is_some());
        wired && self.ban_hammer.node_of(session).is_none()
    }

    /// The socket of `session` finished its handshake, TLS and the WebSocket upgrade: it holds
    /// the node id its TLS handshake proved, if it did. The session that held the id before, if
    /// one, is destroyed with the writes it left behind (one session per node id; a connection
    /// that has not finished its handshake takes nothing).
    fn take_over(&self, session: SessionId, hello: Option<&Hello>) {
        hello.inspect(|hello| self.events.helloed(session, hello));
        let older = self.ban_hammer.took_over(session);
        if let Some((_, orders)) = older.and_then(|older| lock(&self.sessions).get(&older).cloned())
        {
            let _ = orders.send(Control::Destroy);
        }
        // The writes left by an earlier session of this id end too, open or closed.
        if let Some(id) = self.ban_hammer.node_of(session)
            && let Some(writes) = lock(&self.drains).remove(&DrainKey::Node(id))
        {
            writes.abort();
        }
    }

    /// The admission of a stranger by the caps. When the part of the node's sockets strangers
    /// may use is full, a new address whose /24 (or /48) holds at least two fewer strangers'
    /// sockets than the /24 holding the most takes the place of the newest socket of that /24:
    /// the pool cannot be held for good by the blocks that came first, and a block cannot make
    /// room for itself by taking from blocks that hold no more than it does. Only an address that
    /// every other cap would admit takes a place, and its attempts that wait for room count as its
    /// sockets: one address takes no more places than it may hold sockets, however many attempts
    /// it opens at once. An attempt that takes a place is counted against the handshake limits
    /// before the socket is told to end, so an address over them takes nobody's place; whether it
    /// was counted.
    async fn admit_stranger(&self, ip: IpAddr) -> Result<bool, CapRefusal> {
        let refused = match self.caps.admit_limited(ip) {
            Err(CapRefusal::Total) => CapRefusal::Total,
            admitted => return admitted.map(|()| false),
        };
        let waiting = self.caps.wait_for_room(ip)?;
        let mut released = std::pin::pin!(self.released.notified());
        released.as_mut().enable();
        let now = self.clock.now_ms();
        let handshake =
            || (self.wire.as_ref()).is_none_or(|wire| wire.limiter().admit(ip, now).is_ok());
        if !self.evict_for(ip, waiting.in_subnet(), handshake) {
            return Err(refused);
        }
        // Every socket that ends wakes every attempt that waits, and only one of them takes its
        // place: an attempt that finds no room waits for the next, until the wait is over.
        let mut over = std::pin::pin!(tokio::time::sleep(EVICTION_WAIT));
        while tokio::select! { () = released.as_mut() => true, () = over.as_mut() => false } {
            released.set(self.released.notified());
            released.as_mut().enable();
            match self.caps.admit_limited(ip) {
                Err(CapRefusal::Total) => {}
                admitted => return admitted.map(|()| true),
            }
        }
        drop(waiting);
        self.caps.admit_limited(ip).map(|()| true)
    }

    /// Tell the newest socket of the /24 (or /48) with the most strangers' sockets to end, when
    /// that block holds more than the block of `ip` would with its `waiting` attempts admitted
    /// (one more at least) and `counted` admits the attempt; whether one was told.
    fn evict_for(&self, ip: IpAddr, waiting: usize, counted: impl FnOnce() -> bool) -> bool {
        let block = |ip| crate::utils::subnet::prefix(ip, 3);
        let sessions = lock(&self.sessions);
        let mut evicted = lock(&self.evicted);
        let mut blocks: HashMap<IpAddr, Vec<SessionId>> = HashMap::new();
        for (id, (held, _)) in sessions.iter() {
            let stranger = !self.plugins.is_forger(*held) && !self.peers.is_trusted(*held);
            if stranger && !evicted.contains(id) {
                blocks.entry(block(*held)).or_default().push(*id);
            }
        }
        let own = blocks.get(&block(ip)).map_or(0, Vec::len);
        let biggest = blocks
            .iter()
            .max_by_key(|(block, ids)| (ids.len(), **block));
        let after = own.saturating_add(waiting.max(1));
        let Some((_, ids)) = biggest.filter(|(_, ids)| ids.len() > after) else {
            return false;
        };
        let Some(victim) = ids.iter().max().copied().filter(|_| counted()) else {
            return false;
        };
        evicted.insert(victim);
        sessions
            .get(&victim)
            .is_some_and(|(_, orders)| orders.send(Control::Destroy).is_ok())
    }

    /// One connection: the bans, the caps, the upgrade, one session per node id once the
    /// handshake has proved the id, the session, and the bans when it closes. A connection that
    /// has not finished its handshake evicts nothing.
    async fn connection(self: Arc<Self>, stream: Box<dyn Stream>, ip: IpAddr) {
        if self.ban_hammer.is_banned(ip, self.clock.monotonic_ms()) {
            return;
        }
        // A devnet's deny file turns an address away before any work: no score, ban or cap.
        #[cfg(feature = "devnet")]
        if !self.plugins.is_forger(ip) && self.denied(ip) {
            heartwood_kernel::debug!("Refused a connection from {ip}: denied by the deny file");
            return;
        }
        // A private relay turns away an address no sentry entry names before any TLS work.
        if !self.plugins.is_forger(ip) && !self.sentry.admits_address(ip) {
            heartwood_kernel::debug!("Refused a connection from {ip}: not a sentry of this relay");
            return;
        }
        // The caps come first: they cost one counter, and a connection one of them refuses must
        // not use up the handshake budget that protects the TLS work of everyone else. The
        // forger's addresses are counted and no cap refuses them.
        let forger = self.plugins.is_forger(ip);
        let trusted = !forger && self.peers.is_trusted(ip);
        // A stranger that took a place was counted against the handshake limits as it did.
        let mut counted = false;
        if forger {
            self.caps.admit_forger(ip);
        } else if let Err(cap) = match trusted {
            true => self.caps.admit_known(ip),
            false => (self.admit_stranger(ip).await).map(|took| counted = took),
        } {
            heartwood_kernel::debug!("Refused a connection from {ip}: {}", cap.as_str());
            return;
        }
        if let Some(wire) = self.wire.as_ref().filter(|_| !counted) {
            // Before any TLS work: a source or a total over its limit costs the server nothing.
            // The forger's addresses have a ceiling of their own, ten times a source's.
            let now = self.clock.now_ms();
            let limiter = match (forger, trusted) {
                (true, _) => wire.forger_limiter(),
                (false, true) => wire.trusted_limiter(),
                (false, false) => wire.limiter(),
            };
            if limiter.admit(ip, now).is_err() {
                heartwood_kernel::debug!(
                    "Refused a connection from {ip}: over the handshake limit"
                );
                if !forger {
                    self.caps.handshaken(ip);
                }
                self.caps.release(ip);
                return;
            }
        }
        let id = SessionId(
            self.serial
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1),
        );
        let (orders, mut control) = mpsc::unbounded_channel();
        lock(&self.sessions).insert(id, (ip, orders));
        self.ban_hammer.opened(ip, id);
        let upgraded = tokio::select! {
            upgraded = self.upgrade(stream, ip, id) => upgraded,
            _ = control.recv() => Upgrade::Failed,
        };
        if !forger {
            self.caps.handshaken(ip);
        }
        let end = match upgraded {
            Upgrade::Open(_, writer) if self.hello_unjudgeable(id) => {
                writer.terminate();
                SessionEnd::Handshake
            }
            Upgrade::Open(reader, writer) => {
                // A session that judges a hello takes its node id over when the hello is
                // accepted; one that judges none (a plaintext server of the tests) takes it now.
                let me = Arc::clone(&self);
                let accepted = Box::new(move |hello: &Hello| me.take_over(id, Some(hello)));
                let hello = self.hello_gate(id, ip, accepted);
                if hello.is_none() {
                    self.take_over(id, None);
                }
                self.events.opened(id, ip);
                let plugins = Arc::clone(&self.plugins);
                let parts = SessionParts {
                    id,
                    ip,
                    plugins,
                    beats_from: self.beats_from,
                    control,
                    hello,
                    idle_after_hello: (!forger).then_some(self.idle_after_hello),
                };
                let writes = writer.writes();
                let end = ServerSession::new(parts).run(reader, writer).await;
                let drain = match self.ban_hammer.node_of(id) {
                    Some(node) => DrainKey::Node(node),
                    None => DrainKey::Address(ip),
                };
                self.events.closed(id, ip);
                self.peers.mark_stale(ip);
                let writes = writes.filter(|task| !task.is_finished());
                if let Some(writes) = writes {
                    if self.ban_hammer.replaced(id) {
                        // A newer session holds the id: the writes of this one end with it.
                        writes.abort();
                    } else {
                        let mut drains = lock(&self.drains);
                        drains.retain(|_, task| !task.is_finished());
                        if let Some(older) = drains.insert(drain, writes) {
                            older.abort();
                        }
                    }
                }
                end
            }
            Upgrade::NotWebSocket => {
                let reason = "Not a websocket connection";
                self.ban_hammer
                    .ban_session(ip, id, reason, self.clock.monotonic_ms());
                SessionEnd::Handshake
            }
            Upgrade::Failed => SessionEnd::Handshake,
        };
        lock(&self.sessions).remove(&id);
        lock(&self.evicted).remove(&id);
        self.caps.release(ip);
        self.released.notify_waiters();
        let (now, synced) = (self.clock.monotonic_ms(), self.node.first_synced_ms());
        self.ban_hammer.closed(ip, id, &end, now, synced);
    }
}
