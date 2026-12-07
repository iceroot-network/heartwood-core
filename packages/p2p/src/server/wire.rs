//! The listener's `wss://` side: what happens to an accepted connection between the ban list and
//! the HTTP upgrade.
//!
//! A server built with a [`Wire`] runs the TLS profile of [`crate::tls`] on every connection it
//! accepts, within [`HANDSHAKE_LIMIT`] of the connection opening (a handshake that has not
//! finished by then is dropped), and then serves the same HTTP upgrade, the same WebSocket frames
//! and the same routes over the TLS stream as it serves over TCP without one. Before any of that
//! the server has already refused a banned address, and the [`HandshakeLimiter`] refuses a source
//! or a total over its limit: neither costs a key exchange or a signature.
//!
//! The wire serves TLS only: a connection that does not begin with a TLS handshake fails the
//! handshake like any other and is dropped. There is no plaintext port and no fallback to one.

use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;
use std::net::IpAddr;
use tokio::time::Instant;

use super::handshake_limit::{HandshakeLimiter, HandshakeLimits};
use crate::handshake::HelloIdentity;
use crate::scoring::NodeKey;
use crate::tls::{
    self, AnyNode, DialPlan, HANDSHAKE_LIMIT, NodeIdentity, PeerKey, PeerKeys, PeerPins, TlsError,
    TlsProfile,
};
use crate::transport::{Dial, Stream};

/// Why the wire ended a connection before the HTTP upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The handshake failed or was not the profile (`tls_profile_violation`): a classical-only
    /// client, a key that is not a canonical ML-DSA-65 key, a handshake that went through a
    /// retry.
    Profile,
    /// The handshake did not finish within its limit.
    TooSlow,
    /// The address is pinned to another node id than the key the peer proved.
    PinMismatch,
    /// The node id of the peer's key is banned.
    Banned,
    /// The node id of the peer's key is disconnected for the period of a finality conflict
    /// (`finality_conflict`, no fault).
    FinalityConflict,
}

impl Refusal {
    /// The refusal code of the specification, where it gives one.
    pub fn code(self) -> Option<&'static str> {
        match self {
            Refusal::Profile => Some(tls::TLS_PROFILE_VIOLATION),
            Refusal::FinalityConflict => Some(FINALITY_CONFLICT),
            Refusal::TooSlow | Refusal::PinMismatch | Refusal::Banned => None,
        }
    }

    /// Whether the refusal is scored as a refused handshake: a handshake that was not the
    /// profile, or did not finish in time. A pin mismatch or a banned id is not scored again, and
    /// a finality conflict is no fault.
    pub fn scored(self) -> bool {
        matches!(self, Refusal::Profile | Refusal::TooSlow)
    }
}

/// The refusal code of a node id disconnected for a finality conflict (`wire.md`).
pub const FINALITY_CONFLICT: &str = "finality_conflict";

/// The factor of the per-address handshake limit that applies to a forger's address.
const FORGER_FACTOR: u32 = 10;

/// The limits of the forger's addresses: the per-address limit times [`FORGER_FACTOR`], counted
/// in windows of their own.
fn forger_limits(limits: HandshakeLimits) -> HandshakeLimits {
    HandshakeLimits {
        per_address: limits.per_address.saturating_mul(FORGER_FACTOR),
        per_block: u32::MAX,
        total: limits.per_address.saturating_mul(FORGER_FACTOR),
        ..limits
    }
}

/// The limits of the trusted addresses (seeds and the peers the node dialled): the stranger's
/// per-address limit and total, counted in windows of their own, and no share per block, since
/// the node chose these addresses itself.
fn trusted_limits(limits: HandshakeLimits) -> HandshakeLimits {
    HandshakeLimits {
        per_block: u32::MAX,
        ..limits
    }
}

/// How a server takes its connections over TLS.
pub struct Wire {
    tls: Arc<ServerConfig>,
    handshake_limit: Duration,
    limiter: HandshakeLimiter,
    forger_limiter: HandshakeLimiter,
    trusted_limiter: HandshakeLimiter,
    pins: Arc<PeerPins>,
    keys: Arc<PeerKeys>,
    hello: Option<Arc<HelloIdentity>>,
}

impl std::fmt::Debug for Wire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wire")
            .field("handshake_limit", &self.handshake_limit)
            .finish_non_exhaustive()
    }
}

impl Wire {
    /// A server that takes TLS connections only, with the default limits. Its sessions read the
    /// first frame of a connection as the hello of the specification, judge it against the node's
    /// chain and answer with this node's own hello (see [`super::hello`]).
    pub fn wss(tls: Arc<ServerConfig>, identity: Arc<HelloIdentity>) -> Wire {
        Wire::build(tls, Some(identity))
    }

    /// A wire that reads no hello: the first frame of a connection is the earlier subscription
    /// list. A test form; a node never has one.
    #[cfg(any(test, feature = "difftest"))]
    pub fn without_hello(tls: Arc<ServerConfig>) -> Wire {
        Wire::build(tls, None)
    }

    fn build(tls: Arc<ServerConfig>, hello: Option<Arc<HelloIdentity>>) -> Wire {
        Wire {
            tls,
            handshake_limit: HANDSHAKE_LIMIT,
            limiter: HandshakeLimiter::new(HandshakeLimits::default()),
            forger_limiter: HandshakeLimiter::new(forger_limits(HandshakeLimits::default())),
            trusted_limiter: HandshakeLimiter::new(trusted_limits(HandshakeLimits::default())),
            pins: Arc::default(),
            keys: Arc::default(),
            hello,
        }
    }

    /// What this node says of itself in its hello, if the wire has a hello at all.
    pub(super) fn hello(&self) -> Option<&Arc<HelloIdentity>> {
        self.hello.as_ref()
    }

    /// How long a connection has to say its hello once its upgrade is done: the handshake limit.
    pub(super) fn hello_limit(&self) -> Duration {
        self.handshake_limit
    }

    /// The same wire that holds the operator's `pins` against the address of every connection and
    /// notes the verified key of each in `keys`. An address with a pin must present the key of
    /// the node pinned to it: a connection from it with another key ends before the HTTP upgrade.
    pub fn with_peers(mut self, pins: Arc<PeerPins>, keys: Arc<PeerKeys>) -> Wire {
        self.pins = pins;
        self.keys = keys;
        self
    }

    /// The same wire with another time limit for the handshake (10 s by default).
    pub fn with_handshake_limit(mut self, limit: Duration) -> Wire {
        self.handshake_limit = limit;
        self
    }

    /// The same wire with other handshake rate limits.
    pub fn with_limits(mut self, limits: HandshakeLimits) -> Wire {
        self.limiter = HandshakeLimiter::new(limits);
        self.forger_limiter = HandshakeLimiter::new(forger_limits(limits));
        self.trusted_limiter = HandshakeLimiter::new(trusted_limits(limits));
        self
    }

    /// The handshake rate limiter.
    pub(super) fn limiter(&self) -> &HandshakeLimiter {
        &self.limiter
    }

    /// The handshake rate limiter of the forger's addresses (`remoteAccess`): a ceiling of its own,
    /// counted apart from the others, so that a process on such an address cannot make the node
    /// spend a key exchange and a signature without limit, and a forger's reconnects do not use
    /// up the total of the others.
    pub(super) fn forger_limiter(&self) -> &HandshakeLimiter {
        &self.forger_limiter
    }

    /// The handshake rate limiter of the trusted addresses (seeds and the peers the node dialled):
    /// counted apart from the strangers', so that strangers who use up their total cannot keep the
    /// node's own peers from connecting.
    pub(super) fn trusted_limiter(&self) -> &HandshakeLimiter {
        &self.trusted_limiter
    }

    /// Run the handshake on `stream` and give the stream the HTTP upgrade reads from: the TLS
    /// stream, with the id of the key the peer proved to hold. The [`Refusal`] when the handshake
    /// failed, was refused by the profile, by a pin of the address `ip` or by what `held` says
    /// of the id of its key (banned, or disconnected for a finality conflict), or did not finish in
    /// time. A refused connection leaves no verified key behind for its address, unless the
    /// handshake itself failed.
    pub(super) async fn negotiate(
        &self,
        stream: Box<dyn Stream>,
        ip: IpAddr,
        held: impl Fn(NodeKey) -> Option<Refusal>,
    ) -> Result<(Box<dyn Stream>, NodeKey), Refusal> {
        let started = Instant::now();
        let left = self.handshake_limit.saturating_sub(started.elapsed());
        let (stream, peer) = tls::accept(Arc::clone(&self.tls), stream, left)
            .await
            .map_err(|error| match error {
                TlsError::Timeout => Refusal::TooSlow,
                _ => Refusal::Profile,
            })?;
        let standing = match self.pins.judge(ip, peer) {
            Ok(standing) => standing,
            Err(mismatch) => {
                // Whatever an earlier connection from the address verified, this one is not it.
                self.keys.forget(ip);
                heartwood_kernel::warning!(
                    "Refused a TLS connection from {ip}: its key is node id {peer}, the address is pinned to {}",
                    mismatch.expected
                );
                return Err(Refusal::PinMismatch);
            }
        };
        if let Some(refusal) = held(peer.0) {
            self.keys.forget(ip);
            let why = match refusal {
                Refusal::FinalityConflict => {
                    "is disconnected for a finality conflict (finality_conflict)"
                }
                _ => "is banned",
            };
            heartwood_kernel::debug!("Refused a connection from {ip}: its node id {peer} {why}");
            return Err(refusal);
        }
        let key = PeerKey {
            node_id: peer,
            standing,
            inbound: true,
        };
        self.keys.record(ip, key);
        heartwood_kernel::debug!(
            "Accepted a TLS connection from {ip}: node id {peer} ({})",
            standing.as_str()
        );
        Ok((Box::new(stream), peer.0))
    }
}

/// What a node's key makes of its transport: the listener's wire and the dial of its outbound
/// connections.
pub struct NodeWire {
    /// The listener's TLS side.
    pub wire: Wire,
    /// The dial of the node's outbound connections, `wss://` with the operator's pins applied by
    /// address (see [`tls::wss_planned`]).
    pub dial: Dial,
    /// The dial of a node known by id, pinned to that id (see [`tls::wss_expecting`]).
    pub dial_expecting: tls::DialExpecting,
    /// The verified keys of the peers this wire's connections, inbound and outbound, ended with.
    pub keys: Arc<PeerKeys>,
    /// The pins the listener and the dial apply.
    pub pins: Arc<PeerPins>,
}

impl NodeWire {
    /// The wire and the dials of a node with `identity`, whose listener judges the hello of
    /// every connection as `hello` says. Its outbound connections bind `local` first when given
    /// (a devnet node's own address). The dial refuses, before it signs or sends anything, an
    /// address whose server presents another key than the one `pins` name for it, and the
    /// listener ends a connection from a pinned address that does not present it. An address
    /// without a pin is taken on any key; the node records the id of the key it verified and
    /// whether the operator pinned it, and claims nothing more of it.
    pub fn with_pins(
        identity: &NodeIdentity,
        local: Option<IpAddr>,
        pins: Arc<PeerPins>,
        hello: Arc<HelloIdentity>,
    ) -> Result<NodeWire, TlsError> {
        NodeWire::build(identity, local, pins, Some(hello))
    }

    /// [`NodeWire::with_pins`] for a listener that reads no hello. A test form; a node never
    /// has one.
    #[cfg(any(test, feature = "difftest"))]
    pub fn without_hello(
        identity: &NodeIdentity,
        local: Option<IpAddr>,
        pins: Arc<PeerPins>,
    ) -> Result<NodeWire, TlsError> {
        NodeWire::build(identity, local, pins, None)
    }

    fn build(
        identity: &NodeIdentity,
        local: Option<IpAddr>,
        pins: Arc<PeerPins>,
        hello: Option<Arc<HelloIdentity>>,
    ) -> Result<NodeWire, TlsError> {
        let keys = Arc::new(PeerKeys::new());
        // The record forgets the oldest entry of a full record first; strangers that fill it must not
        // make it forget the nodes the operator pinned.
        keys.keep(pins.entries().map(|(_, id)| id));
        let server = Arc::new(TlsProfile::server(identity, Arc::new(AnyNode))?);
        let wire = Wire::build(server, hello).with_peers(Arc::clone(&pins), Arc::clone(&keys));
        let plan = Arc::new(DialPlan::new(identity, Arc::clone(&pins))?);
        let dial = tls::wss_planned(plan, Some(Arc::clone(&keys)), local);
        let dial_expecting = tls::wss_expecting(identity.clone(), Some(Arc::clone(&keys)), local);
        Ok(NodeWire {
            wire,
            dial,
            dial_expecting,
            keys,
            pins,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_primitives::mldsa::{self, MlDsaSeed};
    use zeroize::Zeroizing;

    fn identity(n: u8) -> NodeIdentity {
        mldsa::selftest::run().unwrap();
        NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
    }

    fn wire_of(identity: &NodeIdentity) -> Wire {
        let server = TlsProfile::server(identity, Arc::new(AnyNode)).unwrap();
        Wire::without_hello(Arc::new(server))
    }

    /// The wire's verdict on a client of this crate with a key of its own that connects from `ip`.
    async fn verdict(
        wire: &Wire,
        client: &NodeIdentity,
        ip: IpAddr,
        standing: Option<Refusal>,
    ) -> Result<NodeKey, Refusal> {
        let (near, far) = tokio::io::duplex(64 * 1024);
        let config = Arc::new(TlsProfile::client_unpinned(client).unwrap());
        let dialling = tls::connect(config, near, HANDSHAKE_LIMIT);
        let serving = wire.negotiate(Box::new(far), ip, move |_| standing);
        let (_, served) = tokio::join!(dialling, serving);
        served.map(|(_, id)| id)
    }

    #[test]
    fn a_node_key_makes_the_wire_and_both_dials() {
        let wire = NodeWire::without_hello(&identity(5), None, Arc::default()).unwrap();
        assert_eq!(wire.wire.handshake_limit, HANDSHAKE_LIMIT);
        assert!(wire.pins.is_empty() && wire.keys.is_empty());
    }

    #[tokio::test]
    async fn a_client_of_the_profile_is_taken_and_named_by_its_key() {
        let (server, client) = (identity(1), identity(2));
        let wire = wire_of(&server);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert_eq!(
            verdict(&wire, &client, ip, None).await,
            Ok(client.node_id().0)
        );
    }

    #[tokio::test]
    async fn a_banned_key_is_refused_after_the_handshake_with_no_code() {
        let wire = wire_of(&identity(1));
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let refused = verdict(&wire, &identity(2), ip, Some(Refusal::Banned)).await;
        assert_eq!(refused, Err(Refusal::Banned));
        assert_eq!(Refusal::Banned.code(), None);
    }

    #[tokio::test]
    async fn a_key_disconnected_for_a_finality_conflict_is_refused_with_its_code_and_unscored() {
        let wire = wire_of(&identity(1));
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let refused = verdict(&wire, &identity(2), ip, Some(Refusal::FinalityConflict)).await;
        assert_eq!(refused, Err(Refusal::FinalityConflict));
        assert_eq!(Refusal::FinalityConflict.code(), Some("finality_conflict"));
        assert!(!Refusal::FinalityConflict.scored());
        assert!(wire.keys.is_empty());
    }

    #[tokio::test]
    async fn another_key_from_a_pinned_address_is_a_pin_mismatch_with_no_code() {
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let pins = PeerPins::new([(ip, identity(3).node_id())]).unwrap();
        let wire = wire_of(&identity(1)).with_peers(Arc::new(pins), Arc::default());
        let refused = verdict(&wire, &identity(2), ip, None).await;
        assert_eq!(refused, Err(Refusal::PinMismatch));
        assert_eq!(Refusal::PinMismatch.code(), None);
    }

    #[tokio::test]
    async fn a_peer_that_goes_away_mid_handshake_is_a_profile_violation() {
        let wire = wire_of(&identity(1));
        let (near, far) = tokio::io::duplex(1024);
        drop(near);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let refused = wire.negotiate(Box::new(far), ip, |_| None).await;
        let refused = refused.err();
        assert_eq!(refused, Some(Refusal::Profile));
        assert_eq!(
            refused.and_then(Refusal::code),
            Some("tls_profile_violation")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_does_nothing_is_too_slow_with_no_code() {
        let wire = wire_of(&identity(1));
        let (_near, far) = tokio::io::duplex(1024);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let started = Instant::now();
        let refused = wire.negotiate(Box::new(far), ip, |_| None).await;
        assert_eq!(refused.err(), Some(Refusal::TooSlow));
        assert_eq!(started.elapsed(), HANDSHAKE_LIMIT);
        assert_eq!(Refusal::TooSlow.code(), None);
    }
}
