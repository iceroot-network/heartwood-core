//! The relay's wire: the listener's TLS side, the dial of its outbound connections and the client's
//! connector, composed over one node key and one hello.
//!
//! A node has no transport without a hello. [`compose`] takes the node's identity, what the node
//! says of itself ([`HelloIdentity`]) and its chain, and makes every part from them:
//!
//! - the listener's [`Wire`] and the dials, from [`NodeWire::with_pins`] (the operator's
//!   `pinnedPeers` applied by address);
//! - the dial the client uses ([`dial`]): a node known by id (a seed entry, a peers-list entry, a
//!   peer another peer listed with its id) is dialled pinned to that id, the operator's pin by
//!   address first, and any other address on any well-formed key, the key it proved recorded;
//! - the client's [`Connector`], built with [`Connector::over`] on that dial and the hello source
//!   [`dialer_hellos`], which judges the accepting side against the key the dial verified.
//!
//! There is no plaintext mode and no connector without a hello in this module or in the types it
//! calls; the node of the earlier composition that could run on `ws://` is gone.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use heartwood_crypto::Params;
use heartwood_p2p::Connector;
use heartwood_p2p::handshake::{HelloIdentity, dialer_hellos};
use heartwood_p2p::seams::PeerRules;
use heartwood_p2p::server::wire::{NodeWire, Wire};
use heartwood_p2p::tls::{DialExpecting, NodeId, NodeIdentity, PeerKeys, PeerPins, TlsError};
use heartwood_p2p::transport::Dial;
use heartwood_p2p::view::ChainView;
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::blocks::ListedBlock;
use heartwood_p2p_wire::errors::ReplyRefused;
use heartwood_p2p_wire::messages::blocks::PostBlockResponse;
use heartwood_p2p_wire::messages::peer::{GetCommonBlocksResponse, Peer as ListedPeer};
use heartwood_p2p_wire::replies::{CommonBlock, PeerAddress, UnconfirmedReply};
use heartwood_p2p_wire::requests::{ClientRequest, Headers};
use std::cmp::Ordering;
use std::time::Duration;
use thiserror::Error;
use tokio::time::Instant;

/// The most node ids learned from other peers' lists that are kept; past it the oldest goes.
pub const LEARNED_CAPACITY: usize = 4096;

/// The most (address, node id) pairs remembered as refused, because a dial pinned to the id failed;
/// past it the oldest is forgotten.
pub const REFUSED_CAPACITY: usize = 1024;

/// Where a node id the node knows for an address came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A seed entry or a peers-list entry: the node's own list. A fetched hint is only learned.
    Listed,
    /// A getPeers reply of another peer. Weaker: it is dropped when a dial pinned to it fails.
    Learned,
}

/// The node ids the node knows for addresses, apart from the operator's `pinnedPeers`.
///
/// The node's own lists come first and are never changed by what a peer says: the first id kept
/// for an address stays. What other peers list is kept only for an address nothing else names,
/// the first id wins, the oldest entries go when [`LEARNED_CAPACITY`] is reached, and an entry
/// goes as soon as a dial pinned to it fails, and that id is remembered as refused for the address
/// ([`REFUSED_CAPACITY`] of them, the oldest forgotten first), so that one peer's wrong id for an
/// address costs a victim's address one dial and not more, however often the peer says it again.
#[derive(Debug, Default)]
pub struct KnownIds {
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    listed: HashMap<IpAddr, NodeId>,
    learned: HashMap<IpAddr, (NodeId, u64)>,
    serial: u64,
    refused: VecDeque<(IpAddr, NodeId)>,
}

impl KnownIds {
    /// No node known.
    pub fn new() -> KnownIds {
        KnownIds::default()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keep `id` for `ip` from the node's own lists. The first id kept for an address stays; a
    /// learned id for the address is dropped. Whether `id` is now the id of `ip`.
    pub fn list(&self, ip: IpAddr, id: NodeId) -> bool {
        let ip = ip.to_canonical();
        let mut inner = self.lock();
        inner.learned.remove(&ip);
        *inner.listed.entry(ip).or_insert(id) == id
    }

    /// Keep `id` for `ip` from another peer's list, when nothing else names the address.
    pub fn learn(&self, ip: IpAddr, id: NodeId) {
        let ip = ip.to_canonical();
        let mut inner = self.lock();
        if inner.listed.contains_key(&ip)
            || inner.learned.contains_key(&ip)
            || inner.refused.contains(&(ip, id))
        {
            return;
        }
        if inner.learned.len() >= LEARNED_CAPACITY {
            let oldest = (inner.learned.iter())
                .min_by_key(|(_, (_, serial))| *serial)
                .map(|(ip, _)| *ip);
            if let Some(oldest) = oldest {
                inner.learned.remove(&oldest);
            }
        }
        inner.serial = inner.serial.wrapping_add(1);
        let serial = inner.serial;
        inner.learned.insert(ip, (id, serial));
    }

    /// The id known for `ip` and where it came from.
    pub fn get(&self, ip: IpAddr) -> Option<(NodeId, Source)> {
        let ip = ip.to_canonical();
        let inner = self.lock();
        match inner.listed.get(&ip) {
            Some(id) => Some((*id, Source::Listed)),
            None => (inner.learned.get(&ip)).map(|(id, _)| (*id, Source::Learned)),
        }
    }

    /// Drop what a peer said of `ip`, and refuse that id for the address from now on (a dial
    /// pinned to it failed); the node's own lists are not touched.
    pub fn forget_learned(&self, ip: IpAddr) {
        let ip = ip.to_canonical();
        let mut inner = self.lock();
        let Some((id, _)) = inner.learned.remove(&ip) else {
            return;
        };
        if inner.refused.contains(&(ip, id)) {
            return;
        }
        if inner.refused.len() >= REFUSED_CAPACITY {
            inner.refused.pop_front();
        }
        inner.refused.push_back((ip, id));
    }

    /// How many (address, node id) pairs are remembered as refused.
    #[cfg(test)]
    fn refused_len(&self) -> usize {
        self.lock().refused.len()
    }

    /// How many addresses have an id, learned or listed.
    pub fn len(&self) -> usize {
        let inner = self.lock();
        inner.listed.len().saturating_add(inner.learned.len())
    }

    /// Whether no address has an id.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The client's dial: the operator's pin by address first (the plain dial applies it), then the id
/// the node knows for the address ([`KnownIds`]; `expecting` pins the connection to it), then the
/// plain dial on any well-formed key. A dial pinned to an id a peer taught the node that fails is
/// forgotten, so that the next attempt is not held to a wrong id.
pub fn dial(
    plain: Dial,
    expecting: DialExpecting,
    pins: Arc<PeerPins>,
    known: Arc<KnownIds>,
) -> Dial {
    Arc::new(move |address| {
        let ip = address.ip();
        if pins.expected(ip).is_some() {
            return plain(address);
        }
        let Some((id, source)) = known.get(ip) else {
            return plain(address);
        };
        let connecting = expecting(address, id);
        let known = Arc::clone(&known);
        Box::pin(async move {
            let opened = connecting.await;
            if opened.is_err() && source == Source::Learned {
                known.forget_learned(ip);
            }
            opened
        })
    })
}

/// The peer rules with the receiver half of getPeers' node ids: the ids a reply lists beside its
/// addresses are kept in [`KnownIds`] as learned, and everything else is `inner`'s.
pub struct LearningRules<R> {
    inner: R,
    known: Arc<KnownIds>,
}

impl<R> LearningRules<R> {
    /// `inner`, learning into `known`.
    pub fn new(inner: R, known: Arc<KnownIds>) -> LearningRules<R> {
        LearningRules { inner, known }
    }
}

impl<R: PeerRules> PeerRules for LearningRules<R> {
    fn encode_request(&self, request: &ClientRequest, headers: &Headers) -> Vec<u8> {
        self.inner.encode_request(request, headers)
    }

    fn check_peers(&self, peers: &[ListedPeer]) -> Result<Vec<PeerAddress>, ReplyRefused> {
        let addresses = self.inner.check_peers(peers)?;
        // Only the entries the inner check returned are learned, by address and port.
        let returned: Vec<(IpAddr, u16)> = (addresses.iter())
            .filter_map(|address| Some((address.ip.parse::<IpAddr>().ok()?, address.port)))
            .map(|(ip, port)| (ip.to_canonical(), port))
            .collect();
        for peer in peers {
            let ip = peer.ip.as_deref().and_then(|ip| ip.parse::<IpAddr>().ok());
            let port = peer.port.and_then(|port| u16::try_from(port).ok());
            let id = (peer.node_id.as_deref()).and_then(|id| <[u8; 32]>::try_from(id).ok());
            if let (Some(ip), Some(port), Some(id)) = (ip, port, id)
                && returned.contains(&(ip.to_canonical(), port))
            {
                self.known.learn(ip, NodeId(id));
            }
        }
        Ok(addresses)
    }

    fn check_common_blocks(
        &self,
        reply: &GetCommonBlocksResponse,
    ) -> Result<Option<CommonBlock>, ReplyRefused> {
        self.inner.check_common_blocks(reply)
    }

    fn check_blocks(&self, blocks: &mut [ListedBlock]) -> Result<(), ReplyRefused> {
        self.inner.check_blocks(blocks)
    }

    fn check_post_block(&self, reply: &PostBlockResponse) -> Result<Option<u32>, ReplyRefused> {
        self.inner.check_post_block(reply)
    }

    fn check_unconfirmed(
        &self,
        reply: &UnconfirmedReply,
        max_transactions: usize,
    ) -> Result<(), ReplyRefused> {
        self.inner.check_unconfirmed(reply, max_transactions)
    }

    fn check_post_transactions(&self, accept: &[String]) -> Result<(), ReplyRefused> {
        self.inner.check_post_transactions(accept)
    }

    fn throttle(&self, ip: IpAddr, route: RouteId, now: Instant) -> Option<Duration> {
        self.inner.throttle(ip, route, now)
    }

    fn would_throttle(&self, ip: IpAddr, route: RouteId, now: Instant) -> bool {
        self.inner.would_throttle(ip, route, now)
    }

    fn is_valid_peer(&self, ip: &mut String, allow_private: bool, interfaces: &[IpAddr]) -> bool {
        self.inner.is_valid_peer(ip, allow_private, interfaces)
    }

    fn is_valid_version(
        &self,
        version: Option<&str>,
        milestone: &Params,
        configured: &[String],
        network_name: &str,
    ) -> bool {
        self.inner
            .is_valid_version(version, milestone, configured, network_name)
    }

    fn same_subnet(&self, a: IpAddr, b: IpAddr) -> bool {
        self.inner.same_subnet(a, b)
    }

    fn compare_versions(&self, a: &str, b: &str) -> Option<Ordering> {
        self.inner.compare_versions(a, b)
    }
}

/// The transport could not be composed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TransportError {
    /// The TLS profile could not be built for the node key.
    #[error("the TLS configuration of the node key could not be built: {0}")]
    Tls(String),
}

impl From<TlsError> for TransportError {
    fn from(error: TlsError) -> TransportError {
        TransportError::Tls(error.to_string())
    }
}

/// What the transport is made from.
pub struct TransportParts {
    /// The node key as the TLS identity, and the node's id.
    pub identity: NodeIdentity,
    /// What the node says of itself in its hello.
    pub hello: HelloIdentity,
    /// The chain the hello is stated over and the validator check reads.
    pub chain: Arc<dyn ChainView>,
    /// The operator's `pinnedPeers`.
    pub pins: PeerPins,
    /// The ids the node's lists and its peers give.
    pub known: Arc<KnownIds>,
    /// The address outbound sockets bind first (a devnet node's own address).
    pub local: Option<IpAddr>,
}

/// The transport of a node: every part is made with the hello.
pub struct NodeTransport {
    /// The listener's TLS side; its sessions read the first frame as a hello and answer with ours.
    pub wire: Wire,
    /// The client's connector: dials by [`dial`], opens each session with the hello.
    pub connector: Connector,
    /// The dial the connector uses.
    pub dial: Dial,
    /// The verified keys of the connections, inbound and outbound.
    pub keys: Arc<PeerKeys>,
    /// The operator's pins.
    pub pins: Arc<PeerPins>,
    /// The node's own id.
    pub node_id: NodeId,
}

impl std::fmt::Debug for NodeTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeTransport")
            .field("node_id", &self.node_id)
            .finish_non_exhaustive()
    }
}

/// Compose the transport of `parts`: the wire with the hello, the dial with the node's known ids
/// and the connector with the hello source. A node that cannot state a hello yet (its chain has no
/// genesis hash) dials nothing until it can, and answers no hello with one.
pub fn compose(parts: TransportParts) -> Result<NodeTransport, TransportError> {
    let TransportParts {
        identity,
        hello,
        chain,
        pins,
        known,
        local,
    } = parts;
    let node_id = identity.node_id();
    let pins = Arc::new(pins);
    let served = Arc::new(hello.clone());
    let node = NodeWire::with_pins(&identity, local, Arc::clone(&pins), served)?;
    let dial = dial(
        Arc::clone(&node.dial),
        Arc::clone(&node.dial_expecting),
        Arc::clone(&pins),
        known,
    );
    let hellos = dialer_hellos(hello, chain, Arc::clone(&node.keys));
    let connector = Connector::over(Arc::clone(&dial), hellos);
    Ok(NodeTransport {
        wire: node.wire,
        connector,
        dial,
        keys: node.keys,
        pins,
        node_id,
    })
}

/// The `pinnedPeers` option as pins: a pin is an address and a node id.
pub fn operator_pins(pinned: &[heartwood_p2p::options::PinnedPeer]) -> Result<PeerPins, String> {
    let mut entries = Vec::with_capacity(pinned.len());
    for pin in pinned {
        let id = NodeId::from_hex(&pin.node_id)
            .ok_or_else(|| format!("pinnedPeers: {} is not a node id", pin.node_id))?;
        entries.push((pin.ip, id));
    }
    PeerPins::new(entries).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_p2p::tls::{AnyNode, HANDSHAKE_LIMIT, TlsProfile};
    use heartwood_p2p::utils::rules::Rules;
    use heartwood_primitives::mldsa::MlDsaSeed;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering as Count};
    use tokio::net::TcpListener;
    use zeroize::Zeroizing;

    fn identity(byte: u8) -> NodeIdentity {
        heartwood_primitives::mldsa::selftest::run().unwrap();
        NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([byte; 32]))))
    }

    fn ip(n: u8) -> IpAddr {
        format!("203.0.113.{n}").parse().unwrap()
    }

    fn id(byte: u8) -> NodeId {
        NodeId([byte; 32])
    }

    #[test]
    fn the_nodes_lists_come_first_and_a_peers_word_only_fills_a_gap() {
        let known = KnownIds::new();
        assert!(known.is_empty());
        known.learn(ip(1), id(9));
        assert_eq!(known.get(ip(1)), Some((id(9), Source::Learned)));
        // The node's own list replaces what a peer said, and then nobody changes it.
        assert!(known.list(ip(1), id(1)));
        assert_eq!(known.get(ip(1)), Some((id(1), Source::Listed)));
        known.learn(ip(1), id(8));
        assert!(!known.list(ip(1), id(2)));
        assert_eq!(known.get(ip(1)), Some((id(1), Source::Listed)));
        // The first thing a peer says stays; a second word for the address is ignored.
        known.learn(ip(2), id(3));
        known.learn(ip(2), id(4));
        assert_eq!(known.get(ip(2)), Some((id(3), Source::Learned)));
        // A mapped address is the address.
        let mapped: IpAddr = "::ffff:203.0.113.2".parse().unwrap();
        assert_eq!(known.get(mapped), known.get(ip(2)));
        // Forgetting touches what peers said and not the list.
        known.forget_learned(ip(1));
        known.forget_learned(ip(2));
        assert_eq!(known.get(ip(1)), Some((id(1), Source::Listed)));
        assert_eq!(known.get(ip(2)), None);
        assert_eq!(known.len(), 1);
    }

    #[test]
    fn what_peers_taught_is_capped_and_the_oldest_goes_first() {
        let known = KnownIds::new();
        known.list(ip(1), id(1));
        for n in 0..LEARNED_CAPACITY + 10 {
            let high = u8::try_from(n / 250).unwrap();
            let ip: IpAddr = format!("198.51.{high}.{}", n % 250 + 1).parse().unwrap();
            known.learn(ip, id(7));
        }
        assert_eq!(known.len(), LEARNED_CAPACITY + 1);
        assert_eq!(known.get("198.51.0.1".parse().unwrap()), None);
        assert!(known.get(ip(1)).is_some());
    }

    /// The dials of a test: which was called, with what.
    #[derive(Default)]
    struct Calls {
        plain: AtomicUsize,
        expecting: Mutex<Vec<(SocketAddr, NodeId)>>,
    }

    fn fakes(calls: &Arc<Calls>, expecting_fails: bool) -> (Dial, DialExpecting) {
        let seen = Arc::clone(calls);
        let plain: Dial = Arc::new(move |_| {
            seen.plain.fetch_add(1, Count::SeqCst);
            Box::pin(async { Err(std::io::Error::other("plain")) })
        });
        let seen = Arc::clone(calls);
        let expecting: DialExpecting = Arc::new(move |address, id| {
            seen.expecting.lock().unwrap().push((address, id));
            Box::pin(async move {
                match expecting_fails {
                    true => Err(std::io::Error::other("not the pinned key")),
                    false => Err(std::io::Error::other("opened in the test")),
                }
            })
        });
        (plain, expecting)
    }

    #[tokio::test]
    async fn a_node_known_by_id_is_dialled_pinned_and_any_other_address_plain() {
        let calls = Arc::new(Calls::default());
        let (plain, expecting) = fakes(&calls, false);
        let known = Arc::new(KnownIds::new());
        known.list(ip(1), id(1));
        let dial = dial(plain, expecting, Arc::new(PeerPins::default()), known);
        let at = |n: u8| SocketAddr::new(ip(n), 7668);
        let _ = dial(at(1)).await;
        let _ = dial(at(2)).await;
        assert_eq!(*calls.expecting.lock().unwrap(), vec![(at(1), id(1))]);
        assert_eq!(calls.plain.load(Count::SeqCst), 1);
    }

    #[tokio::test]
    async fn the_operators_pin_by_address_is_the_plain_dial_whatever_a_list_says() {
        let calls = Arc::new(Calls::default());
        let (plain, expecting) = fakes(&calls, false);
        let known = Arc::new(KnownIds::new());
        known.list(ip(1), id(1));
        let pins = Arc::new(PeerPins::new([(ip(1), id(5))]).unwrap());
        let dial = dial(plain, expecting, pins, known);
        let _ = dial(SocketAddr::new(ip(1), 7668)).await;
        assert!(calls.expecting.lock().unwrap().is_empty());
        assert_eq!(calls.plain.load(Count::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_failed_dial_forgets_an_id_a_peer_taught_and_keeps_one_the_node_listed() {
        let calls = Arc::new(Calls::default());
        let (plain, expecting) = fakes(&calls, true);
        let known = Arc::new(KnownIds::new());
        known.learn(ip(1), id(1));
        known.list(ip(2), id(2));
        let dial = dial(
            plain,
            expecting,
            Arc::new(PeerPins::default()),
            Arc::clone(&known),
        );
        let _ = dial(SocketAddr::new(ip(1), 7668)).await;
        let _ = dial(SocketAddr::new(ip(2), 7668)).await;
        assert_eq!(known.get(ip(1)), None);
        assert_eq!(known.get(ip(2)), Some((id(2), Source::Listed)));
    }

    fn listed(ip: &str, node_id: Option<Vec<u8>>) -> ListedPeer {
        ListedPeer {
            ip: Some(ip.to_owned()),
            port: Some(7668),
            node_id,
            ..ListedPeer::default()
        }
    }

    #[test]
    fn a_getpeers_reply_teaches_the_ids_it_lists_beside_its_addresses() {
        let known = Arc::new(KnownIds::new());
        let rules = LearningRules::new(Rules::new(100, 25), Arc::clone(&known));
        let reply = [
            listed("203.0.113.5", Some(vec![5; 32])),
            listed("203.0.113.6", None),
            listed("203.0.113.7", Some(vec![7; 32])),
        ];
        let addresses = rules.check_peers(&reply).unwrap();
        assert_eq!(addresses.len(), 3);
        assert_eq!(known.get(ip(5)), Some((id(5), Source::Learned)));
        assert_eq!(known.get(ip(6)), None);
        assert_eq!(known.get(ip(7)), Some((id(7), Source::Learned)));
        // A node's own entry for an address is not changed by what a reply says of it.
        known.list(ip(8), id(8));
        rules
            .check_peers(&[listed("203.0.113.8", Some(vec![9; 32]))])
            .unwrap();
        assert_eq!(known.get(ip(8)), Some((id(8), Source::Listed)));
    }

    /// Peer rules whose getPeers check keeps only the entries at the addresses in `keep`, as an
    /// inner rule that judges entries one by one would; the rest is [`Rules`].
    struct Keeping {
        inner: Rules,
        keep: Vec<String>,
    }

    impl PeerRules for Keeping {
        fn encode_request(&self, request: &ClientRequest, headers: &Headers) -> Vec<u8> {
            self.inner.encode_request(request, headers)
        }
        fn check_peers(&self, peers: &[ListedPeer]) -> Result<Vec<PeerAddress>, ReplyRefused> {
            let mut addresses = self.inner.check_peers(peers)?;
            addresses.retain(|address| self.keep.contains(&address.ip));
            Ok(addresses)
        }
        fn check_common_blocks(
            &self,
            reply: &GetCommonBlocksResponse,
        ) -> Result<Option<CommonBlock>, ReplyRefused> {
            self.inner.check_common_blocks(reply)
        }
        fn check_blocks(&self, blocks: &mut [ListedBlock]) -> Result<(), ReplyRefused> {
            self.inner.check_blocks(blocks)
        }
        fn check_post_block(&self, reply: &PostBlockResponse) -> Result<Option<u32>, ReplyRefused> {
            self.inner.check_post_block(reply)
        }
        fn check_unconfirmed(
            &self,
            reply: &UnconfirmedReply,
            max_transactions: usize,
        ) -> Result<(), ReplyRefused> {
            self.inner.check_unconfirmed(reply, max_transactions)
        }
        fn check_post_transactions(&self, accept: &[String]) -> Result<(), ReplyRefused> {
            self.inner.check_post_transactions(accept)
        }
        fn throttle(&self, ip: IpAddr, route: RouteId, now: Instant) -> Option<Duration> {
            self.inner.throttle(ip, route, now)
        }
        fn would_throttle(&self, ip: IpAddr, route: RouteId, now: Instant) -> bool {
            self.inner.would_throttle(ip, route, now)
        }
        fn is_valid_peer(&self, ip: &mut String, allow_private: bool, nics: &[IpAddr]) -> bool {
            self.inner.is_valid_peer(ip, allow_private, nics)
        }
        fn is_valid_version(
            &self,
            version: Option<&str>,
            milestone: &Params,
            configured: &[String],
            network_name: &str,
        ) -> bool {
            self.inner
                .is_valid_version(version, milestone, configured, network_name)
        }
        fn same_subnet(&self, a: IpAddr, b: IpAddr) -> bool {
            self.inner.same_subnet(a, b)
        }
        fn compare_versions(&self, a: &str, b: &str) -> Option<Ordering> {
            self.inner.compare_versions(a, b)
        }
    }

    #[test]
    fn only_the_entries_the_inner_check_returned_are_learned() {
        let known = Arc::new(KnownIds::new());
        let inner = Rules::new(100, 25);
        let keep = vec!["203.0.113.5".to_owned()];
        let rules = LearningRules::new(Keeping { inner, keep }, Arc::clone(&known));
        let reply = [
            listed("203.0.113.5", Some(vec![5; 32])),
            listed("203.0.113.6", Some(vec![6; 32])),
        ];
        assert_eq!(rules.check_peers(&reply).unwrap().len(), 1);
        assert_eq!(known.get(ip(5)), Some((id(5), Source::Learned)));
        assert_eq!(
            known.get(ip(6)),
            None,
            "an entry the check left out is not learned"
        );
    }

    #[tokio::test]
    async fn a_peer_cannot_plant_an_id_again_after_a_pinned_dial_to_it_failed() {
        let calls = Arc::new(Calls::default());
        let (plain, expecting) = fakes(&calls, true);
        let known = Arc::new(KnownIds::new());
        let rules = LearningRules::new(Rules::new(100, 25), Arc::clone(&known));
        let dial = dial(
            plain,
            expecting,
            Arc::new(PeerPins::default()),
            Arc::clone(&known),
        );
        let wrong = [listed("203.0.113.5", Some(vec![5; 32]))];
        let at = SocketAddr::new(ip(5), 7668);
        rules.check_peers(&wrong).unwrap();
        let _ = dial(at).await;
        assert_eq!(
            known.get(ip(5)),
            None,
            "the failed pinned dial forgets the id"
        );
        // The same peer's next reply says the same thing: the address is dialled plain now.
        rules.check_peers(&wrong).unwrap();
        assert_eq!(
            known.get(ip(5)),
            None,
            "the refused id is not planted again"
        );
        let _ = dial(at).await;
        assert_eq!(
            calls.expecting.lock().unwrap().len(),
            1,
            "one pinned dial and no more"
        );
        assert_eq!(calls.plain.load(Count::SeqCst), 1);
        // Another id for the address is another word and is taken.
        rules
            .check_peers(&[listed("203.0.113.5", Some(vec![6; 32]))])
            .unwrap();
        assert_eq!(known.get(ip(5)), Some((id(6), Source::Learned)));
    }

    #[test]
    fn the_memory_of_refused_ids_is_bounded() {
        let known = KnownIds::new();
        for n in 0..REFUSED_CAPACITY + 10 {
            let high = u8::try_from(n / 250).unwrap();
            let ip: IpAddr = format!("198.51.{high}.{}", n % 250 + 1).parse().unwrap();
            known.learn(ip, id(7));
            known.forget_learned(ip);
        }
        assert!(known.refused_len() <= REFUSED_CAPACITY);
        // The oldest refusals are forgotten first: the first address can be taught again.
        let first: IpAddr = "198.51.0.1".parse().unwrap();
        known.learn(first, id(7));
        assert_eq!(known.get(first), Some((id(7), Source::Learned)));
    }

    #[test]
    fn the_pinned_peers_option_becomes_pins_and_a_bad_id_is_named() {
        use heartwood_p2p::options::PinnedPeer;
        let hex = |byte: u8| format!("{byte:02x}").repeat(32);
        let pins = operator_pins(&[PinnedPeer {
            ip: ip(1),
            node_id: hex(1),
        }])
        .unwrap();
        assert_eq!(pins.expected(ip(1)), Some(id(1)));
        let bad = operator_pins(&[PinnedPeer {
            ip: ip(1),
            node_id: "xyz".into(),
        }]);
        assert!(bad.unwrap_err().contains("not a node id"));
    }

    /// A server of the TLS profile on loopback that takes one connection and holds it.
    async fn tls_server(identity: &NodeIdentity) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let config = Arc::new(TlsProfile::server(identity, Arc::new(AnyNode)).unwrap());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let config = Arc::clone(&config);
                tokio::spawn(async move {
                    let session =
                        heartwood_p2p::tls::accept(config, Box::new(stream), HANDSHAKE_LIMIT);
                    let _held = session.await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                });
            }
        });
        address
    }

    #[tokio::test]
    async fn the_composed_dial_pins_a_known_node_to_its_id_and_records_the_key_it_proved() {
        use crate::app::testing::FakeChain;
        let (server, client) = (identity(1), identity(2));
        let address = tls_server(&server).await;
        let known = Arc::new(KnownIds::new());
        let parts = |known: Arc<KnownIds>| TransportParts {
            identity: client.clone(),
            hello: HelloIdentity::new(client.node_id(), 7668, "test"),
            chain: Arc::new(FakeChain::new()),
            pins: PeerPins::default(),
            known,
            local: None,
        };
        // The right id: the dial opens, and the key it verified is the one recorded for the address.
        known.list(address.ip(), server.node_id());
        let transport = compose(parts(Arc::clone(&known))).unwrap();
        assert!((transport.dial)(address).await.is_ok());
        assert_eq!(transport.keys.dialed(address.ip()), Some(server.node_id()));
        // Another id for the same address: the dial is refused before the node sends anything.
        let wrong = Arc::new(KnownIds::new());
        wrong.list(address.ip(), id(9));
        let transport = compose(parts(wrong)).unwrap();
        assert!((transport.dial)(address).await.is_err());
        assert_eq!(transport.keys.dialed(address.ip()), None);
    }
}
