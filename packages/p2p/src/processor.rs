//! The acceptance of candidate peers (`validateAndAcceptPeer`).
//!
//! 1. `disableDiscovery` refuses every candidate (a warning).
//! 2. The address rules: processed as ipaddr.js processes it; refused unless its range is
//!    unicast (or private, link-local or unique-local when private ranges are allowed), when its
//!    text starts with `0`, or when it is one of the host's own addresses.
//! 3. Refused while the IP is pending, when the whitelist does not match or the blacklist does
//!    (the kernel's globs), and when `maxSameSubnetPeers` peers already share its /24, unless it
//!    is a seed; also refused while the peer has a protocol violation in its window, and while
//!    the node id its address last verified is sanctioned for a finality conflict. Beyond the
//!    reference, the candidates being pinged count toward that cap, an IPv6 address is capped by
//!    its /48, the node holds at most [`MAX_PEERS`] peers besides its seeds, a full table gives
//!    a place to a peer the node dialled (or, from a smaller block, to one that only named itself)
//!    by dropping the newest peer that only named itself in the fullest block, and the caps are
//!    checked again before a new peer is stored.
//! 4. A known peer is pinged again; nothing else changes.
//! 5. A new peer is marked pending, pinged with `verifyTimeout` as a race against a timer (a ping
//!    that loses runs on), stored, logged `Accepted new peer <ip>:<port>
//!    (v<version>)` unless less verbose, and `peer.added` is reported. Any failure disconnects
//!    it; the pending mark is always removed.

use std::net::IpAddr;
use std::sync::Arc;

use heartwood_kernel::{Clock, Event, ip};
use heartwood_p2p_wire::replies::PeerAddress;

use crate::conflict::ConflictSanctions;
use crate::options::P2pOptions;
use crate::peer::{Peer, SharedPeer};
use crate::repository::PeerRepository;
use crate::seams::{PeerAcceptor, PeerClient, PeerRules};
use crate::sentry::SentryPolicy;
use crate::view::PeerEvents;

/// The most peers the node holds. The reference has no bound: a relay took every peer a peer
/// list named, each with a session and a socket.
pub const MAX_PEERS: usize = 1_000;

/// How a candidate is accepted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AcceptOptions {
    /// A seed from `peers.json` or its sources: exempt from the same-subnet cap.
    pub seed: bool,
    /// No "Accepted new peer" line.
    pub less_verbose: bool,
    /// The node chose to dial the candidate (a seed, a source's peer or one found by its own
    /// discovery), as opposed to one that only named itself in a request: the peer is trusted
    /// to hold the room the server keeps for known peers.
    pub dialled: bool,
    /// The optional id from the sampled entry that supplied this address and port.
    pub discovery_id: Option<[u8; 32]>,
}

/// Stores hints from discovery only once a new address has won a pending slot.
pub trait DiscoveryIds: Send + Sync {
    /// Offer a sampled id for this validated address.
    fn learn(&self, ip: IpAddr, id: [u8; 32]);
}

/// What an acceptance is made of.
pub struct ProcessorParts<C, R> {
    /// The requests to peers.
    pub client: Arc<C>,
    /// The peer rules.
    pub rules: Arc<R>,
    /// The peers and the pending peers.
    pub repository: Arc<PeerRepository>,
    /// Where peer events go.
    pub events: Arc<dyn PeerEvents>,
    /// The p2p options.
    pub options: Arc<P2pOptions>,
    /// The host's own addresses, which are never peers.
    pub interfaces: Vec<IpAddr>,
    /// The wall clock.
    pub clock: Arc<dyn Clock>,
}

/// The acceptance of candidate peers.
pub struct PeerProcessor<C, R> {
    parts: ProcessorParts<C, R>,
    discovery_ids: Option<Arc<dyn DiscoveryIds>>,
    /// Whom the node may dial in a sentry layout.
    sentry: SentryPolicy,
    /// The sanction of a peer whose chain conflicts with local finality, when the node has one.
    conflicts: Option<Arc<ConflictSanctions>>,
}

impl<C, R> PeerProcessor<C, R>
where
    C: PeerClient + 'static,
    R: PeerRules + 'static,
{
    /// An acceptance of `parts`.
    pub fn new(parts: ProcessorParts<C, R>) -> PeerProcessor<C, R> {
        let options = &parts.options;
        let sentry = SentryPolicy::new(options.relay_role, options.sentries.iter().cloned());
        PeerProcessor {
            parts,
            discovery_ids: None,
            sentry,
            conflicts: None,
        }
    }

    /// Record ids from discovery in the node's outbound dial cache.
    #[must_use]
    pub fn with_discovery_ids(mut self, ids: Arc<dyn DiscoveryIds>) -> Self {
        self.discovery_ids = Some(ids);
        self
    }

    /// This acceptance, refusing an address whose node id `conflicts` holds sanctioned: it is not
    /// dialled in the minute nor the period.
    #[must_use]
    pub fn with_conflicts(mut self, conflicts: Arc<ConflictSanctions>) -> PeerProcessor<C, R> {
        self.conflicts = Some(conflicts);
        self
    }

    /// The ping of acceptance: a full ping with `verifyTimeout`, as a race against a timer of the
    /// same length; whether it succeeded in time. A ping that loses the race runs on in the
    /// background, as the reference's does, and may still change the peer and the attestations.
    async fn ping(&self, peer: &SharedPeer, options: AcceptOptions) -> bool {
        let (client, mut peer) = (Arc::clone(&self.parts.client), peer.clone());
        // The callback belongs to this ping alone, even when the repository holds the peer.
        peer.callback = !options.dialled;
        let timeout = self.parts.options.verify_timeout;
        let ping =
            tokio::spawn(async move { client.ping(&peer, timeout, true, false, false).await });
        matches!(tokio::time::timeout(timeout, ping).await, Ok(Ok(Ok(_))))
    }

    /// `acceptNewPeer`: a known peer is pinged again; a
    /// new one is pending while it is pinged, then stored and reported.
    async fn accept(&self, ip: IpAddr, port: u16, options: AcceptOptions) {
        let parts = &self.parts;
        if let Some(known) = parts.repository.get(ip) {
            if options.dialled {
                known.with(|known| known.dialled = true);
            }
            self.ping(&known, options).await;
            return;
        }
        let peer = SharedPeer::new(Peer {
            dialled: options.dialled,
            ..Peer::new(ip, port)
        });
        // The pending check of the address rules, the check for a known peer and the mark are one
        // step, as the reference's are (it has no await between them): a second acceptance of the
        // same new IP started meanwhile stops here, and one that finds the IP stored meanwhile by
        // an acceptance that ran to its end is a known peer's.
        if !parts.repository.try_set_pending(peer.clone()) {
            if let Some(known) = parts.repository.get(ip) {
                self.ping(&known, options).await;
            }
            return;
        }
        // A private network may accept non-public addresses. Never learn ids for them.
        if let (Some(ids), Some(id)) = (&self.discovery_ids, options.discovery_id)
            && crate::utils::is_valid_peer::is_valid_peer(&mut ip.to_string(), false, &[])
        {
            ids.learn(ip, id);
        }
        let pinged = self.ping(&peer, options).await;
        // The caps again, with the peers accepted meanwhile.
        let accepted = pinged
            && match self.room(ip, &parts.repository.peers(), options) {
                Room::Free => true,
                Room::Replace(older) => {
                    parts.repository.forget(older);
                    parts.client.disconnect(older);
                    true
                }
                Room::None => false,
            };
        if accepted {
            parts.repository.set(peer.clone());
            if !options.less_verbose {
                let version = peer.with(|peer| peer.version.clone()).unwrap_or_default();
                heartwood_kernel::debug!(
                    "Accepted new peer {ip}:{port} (v{version}) :hugging_face:"
                );
            }
            parts.events.emit(Event::PeerAdded);
        } else {
            parts.client.disconnect(ip);
            parts.repository.keep_violations(&peer);
        }
        parts.repository.forget_pending(ip);
    }

    /// Whether `known` (the peers, and the candidates being pinged) leave room for `address`, and
    /// if only by taking the place of a stored peer, which: a seed always; another candidate while
    /// fewer than [`MAX_PEERS`] are known and fewer than `maxSameSubnetPeers` and
    /// `maxPeersPerSubnet` (the lower) share its subnet. The reference counts only the peers it
    /// holds, and caps IPv4 addresses by /24 only; IPv6 ones are capped by /48 here, as the
    /// samples group them.
    ///
    /// A full table is not closed to everyone new. A peer the node chose to dial (a seed, a
    /// source's peer, one its own discovery found) takes the place of a peer that only named itself
    /// in a request, from the block that holds the most of them; a peer that only names itself
    /// does the same when its own block holds at least two fewer of them than that block, and
    /// never takes the place of a peer the node dialled.
    fn room(&self, address: IpAddr, known: &[SharedPeer], options: AcceptOptions) -> Room {
        let together = |other: &&SharedPeer| match (other.ip(), address) {
            (IpAddr::V6(a), IpAddr::V6(b)) => a.segments().get(..3) == b.segments().get(..3),
            (a, b) => self.parts.rules.same_subnet(a, b),
        };
        let same_subnet = known.iter().filter(together).count();
        let config = &self.parts.options;
        let most = config
            .max_same_subnet_peers
            .min(config.max_peers_per_subnet);
        if options.seed {
            return Room::Free;
        }
        if same_subnet >= most {
            return Room::None;
        }
        if known.len() < MAX_PEERS {
            return Room::Free;
        }
        // Whose place to take: among the stored peers that only named themselves, the newest of
        // the block that holds the most (the last of the highest block address when they tie).
        let block = |ip| crate::utils::subnet::prefix(ip, 3);
        let mut blocks: std::collections::HashMap<IpAddr, Vec<IpAddr>> = Default::default();
        for peer in self.parts.repository.peers() {
            if !peer.with(|peer| peer.dialled) {
                blocks.entry(block(peer.ip())).or_default().push(peer.ip());
            }
        }
        let own = blocks.get(&block(address)).map_or(0, Vec::len);
        let biggest = blocks
            .iter()
            .max_by_key(|(block, ips)| (ips.len(), **block));
        let fair = |count: usize| options.dialled || count > own.saturating_add(1);
        match biggest.filter(|(_, ips)| fair(ips.len())) {
            Some((_, ips)) => ips.last().copied().map_or(Room::None, Room::Replace),
            None => Room::None,
        }
    }
}

/// What a table has for a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Room {
    /// A free place.
    Free,
    /// The place of this stored peer.
    Replace(IpAddr),
    /// None.
    None,
}

impl<C, R> PeerAcceptor for PeerProcessor<C, R>
where
    C: PeerClient + 'static,
    R: PeerRules + 'static,
{
    fn validate_peer_ip(&self, peer: &mut PeerAddress, options: AcceptOptions) -> bool {
        let (parts, config) = (&self.parts, &self.parts.options);
        if config.disable_discovery {
            let ip = &peer.ip;
            heartwood_kernel::warning!(
                "Rejected {ip} because the relay is in non-discovery mode :see_no_evil:"
            );
            return false;
        }
        let private = config.allow_private_ip_ranges;
        if !parts
            .rules
            .is_valid_peer(&mut peer.ip, private, &parts.interfaces)
        {
            return false;
        }
        // The processed text of an address ipaddr.js accepts; a zone index, which only a
        // link-local address has, is refused here.
        let Ok(address) = peer.ip.parse::<IpAddr>() else {
            return false;
        };
        // A private relay takes no candidate but its sentries, wherever the candidate was named.
        if !self.sentry.may_dial(address, None) {
            return false;
        }
        // A devnet's deny file: a listed address is not taken as a new peer.
        #[cfg(feature = "devnet")]
        if crate::devnet::is_denied(config.deny_file.as_deref(), address) {
            return false;
        }
        let repository = &parts.repository;
        let known = [repository.peers(), repository.pending()].concat();
        !repository.has_pending(address)
            && ip::is_whitelisted(&config.whitelist, &peer.ip)
            && !ip::is_blacklisted(&config.blacklist, &peer.ip)
            && self.room(address, &known, options) != Room::None
            && !repository.has_violation(address, parts.clock.monotonic_ms())
            && (self.conflicts.as_ref()).is_none_or(|c| c.takes_from(address))
    }

    async fn validate_and_accept(&self, mut peer: PeerAddress, options: AcceptOptions) {
        if !self.validate_peer_ip(&mut peer, options) {
            return;
        }
        if let Ok(ip) = peer.ip.parse::<IpAddr>() {
            self.accept(ip, peer.port, options).await;
        }
    }
}
