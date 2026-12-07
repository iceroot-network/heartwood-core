//! The peers and the pending peers, held by address in insertion order, as the reference's maps
//! keep them: setting a known IP keeps its place, forgetting one and setting it again moves it
//! last. The address is where a peer is reached (the client's sessions are one per peer IP); who it
//! is, is its node id.
//!
//! Identity is the node id (`docs/spec/wire.md`, "Session policy"). Once a peer's handshake has
//! proved its key, [`PeerRepository::identify`] binds the key's node id to the peer's address: one
//! peer per node id, so a newer authenticated address of the same node replaces the older one, and
//! a node that changes its key at one address is a different peer. A peer that has not finished a
//! handshake has no id and replaces nothing. Bans are the other way round: they stay on the
//! address, and on the node id too, so that a node that changes its key keeps its address's
//! violations and one that changes its address keeps its id's.
//!
//! The repository also keeps the latest protocol violation of each address it does not hold (a
//! forgotten peer, a new peer whose acceptance failed, a caller of the server that is no peer),
//! for the rest of its window, so that a violating address is not accepted while a violation is
//! in its window ([`PeerRepository::has_violation`]). It keeps at most [`KEPT_VIOLATIONS`]
//! addresses, letting the oldest violation go first, and lets each go once its window has passed,
//! so no caller can grow the table or the cost of a probe.
//!
//! The repository is shared by the communicator, the acceptance and the monitor; each call locks
//! it briefly and never across an `.await`, and never while it holds a peer's lock.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

use indexmap::IndexMap;

use crate::node_id::NodeId;
use crate::peer::{FAULT_WINDOW_MS, HelloRefused, SharedPeer};
use crate::utils::insert_bounded;

/// How many addresses the repository keeps a violation of when it holds no peer at them; past
/// it, the address whose violation is the oldest is let go first.
pub const KEPT_VIOLATIONS: usize = 16_384;
/// How many addresses the repository keeps a refused hello of when it holds no peer at them; past
/// it, the oldest goes first.
pub const KEPT_REFUSALS: usize = 1_024;

/// The tables.
#[derive(Debug, Default)]
struct Tables {
    peers: IndexMap<IpAddr, SharedPeer>,
    pending: IndexMap<IpAddr, SharedPeer>,
    violations: Violations<IpAddr>,
    /// The latest refused hello of each address the repository holds no peer at, oldest first.
    refused: IndexMap<IpAddr, HelloRefused>,
    /// The latest violation time of each node id the repository holds no peer for.
    node_violations: Violations<NodeId>,
    /// The node id of each identified peer, by address, and the address of each node id.
    node_of: HashMap<IpAddr, NodeId>,
    address_of: HashMap<NodeId, IpAddr>,
}

/// The latest violation time of each key (an address, or a node id) the repository holds no peer
/// for.
#[derive(Debug)]
struct Violations<K> {
    latest: HashMap<K, i64>,
    /// The times as they were noted; one whose key was noted again later is stale.
    order: VecDeque<(K, i64)>,
}

impl<K> Default for Violations<K> {
    fn default() -> Violations<K> {
        Violations {
            latest: HashMap::new(),
            order: VecDeque::new(),
        }
    }
}

impl<K: Copy + Eq + Hash> Violations<K> {
    /// Note a violation of `key` at `time_ms`, then let the expired ones go and keep the bound.
    fn note(&mut self, key: K, time_ms: i64) {
        if self.latest.get(&key).is_some_and(|kept| *kept >= time_ms) {
            return;
        }
        self.latest.insert(key, time_ms);
        self.order.push_back((key, time_ms));
        self.expire(time_ms);
        let notes = KEPT_VIOLATIONS.saturating_mul(2);
        while self.latest.len() > KEPT_VIOLATIONS || self.order.len() > notes {
            self.pop();
        }
    }

    /// Whether `key` has a violation in its window at `now_ms`.
    fn has(&mut self, key: K, now_ms: i64) -> bool {
        self.expire(now_ms);
        (self.latest.get(&key)).is_some_and(|time| in_window(*time, now_ms))
    }

    fn expire(&mut self, now_ms: i64) {
        while (self.order.front()).is_some_and(|(_, time)| !in_window(*time, now_ms)) {
            self.pop();
        }
    }

    /// Let the oldest note go, and its key with it unless it was noted again later.
    fn pop(&mut self) {
        if let Some((key, time)) = self.order.pop_front()
            && self.latest.get(&key) == Some(&time)
        {
            self.latest.remove(&key);
        }
    }
}

fn in_window(time_ms: i64, now_ms: i64) -> bool {
    now_ms.saturating_sub(time_ms) <= FAULT_WINDOW_MS
}

/// The peers and the pending peers.
#[derive(Debug)]
pub struct PeerRepository {
    tables: Mutex<Tables>,
    /// The address of each peer forgotten, for whoever subscribes (a receiver that falls behind
    /// skips some).
    pub forgotten: tokio::sync::broadcast::Sender<IpAddr>,
}

impl Default for PeerRepository {
    fn default() -> PeerRepository {
        PeerRepository {
            tables: Mutex::default(),
            forgotten: tokio::sync::broadcast::channel(16).0,
        }
    }
}

impl Tables {
    /// Keep `note` for `ip`, which holds no peer, as its latest; the oldest go past the bound.
    fn keep_refusal(&mut self, ip: IpAddr, note: HelloRefused) {
        if (self.refused.get(&ip)).is_some_and(|kept| kept.at_ms > note.at_ms) {
            return;
        }
        insert_bounded(&mut self.refused, ip, note, KEPT_REFUSALS);
    }

    /// Let go of the node id bound to `ip`, returning it.
    fn unbind_address(&mut self, ip: IpAddr) -> Option<NodeId> {
        let node = self.node_of.remove(&ip)?;
        if self.address_of.get(&node) == Some(&ip) {
            self.address_of.remove(&node);
        }
        Some(node)
    }
}

/// What [`PeerRepository::identify`] did.
#[derive(Debug, Clone)]
pub enum Identified {
    /// The id is bound to the peer.
    Bound,
    /// The id is bound to the peer, and the peer that held it at another address was forgotten.
    Replaced(SharedPeer),
}

/// The time of the latest protocol violation of `peer`.
fn latest_violation(peer: &SharedPeer) -> Option<i64> {
    peer.with(|peer| peer.violations.iter().max().copied())
}

impl PeerRepository {
    /// An empty repository.
    pub fn new() -> PeerRepository {
        PeerRepository::default()
    }

    fn with<R>(&self, read: impl FnOnce(&mut Tables) -> R) -> R {
        let mut tables = self.tables.lock().unwrap_or_else(PoisonError::into_inner);
        read(&mut tables)
    }

    /// The peers, in insertion order.
    pub fn peers(&self) -> Vec<SharedPeer> {
        self.with(|tables| tables.peers.values().cloned().collect())
    }

    /// How many peers there are.
    pub fn len(&self) -> usize {
        self.with(|tables| tables.peers.len())
    }

    /// Whether there is no peer.
    pub fn is_empty(&self) -> bool {
        self.with(|tables| tables.peers.is_empty())
    }

    /// The peer at `ip`, if any.
    pub fn get(&self, ip: IpAddr) -> Option<SharedPeer> {
        self.with(|tables| tables.peers.get(&ip).cloned())
    }

    /// Store `peer` under its IP: in the place of a peer already there, else last. Another peer
    /// object in the place of one that was identified is not identified: its handshake has not
    /// been seen.
    pub fn set(&self, peer: SharedPeer) {
        self.with(|tables| {
            let ip = peer.ip();
            if let Some(old) = tables.peers.insert(ip, peer.clone())
                && !old.same(&peer)
            {
                tables.unbind_address(ip);
            }
        });
    }

    /// Forget the peer at `ip`, if any, and the node id bound to it. Its latest protocol violation
    /// is kept for the rest of its window, under its address and under its node id.
    pub fn forget(&self, ip: IpAddr) {
        let forgotten = self.with(|tables| {
            let peer = tables.peers.shift_remove(&ip)?;
            let node = tables.unbind_address(ip);
            Some((peer, node))
        });
        if let Some((peer, node)) = forgotten {
            self.keep_violations(&peer);
            if let (Some(node), Some(time_ms)) = (node, latest_violation(&peer)) {
                self.note_node_violation(node, time_ms);
            }
            let _ = self.forgotten.send(ip);
        }
    }

    /// Bind the node id `node_id`, proved by the handshake with the peer at `ip`, to that peer.
    /// `None` when no peer is held at `ip`. There is one peer per node id: a peer held at another
    /// address under the same id is replaced (forgotten, its violations kept as `forget` keeps
    /// them) and returned, and an id the peer at `ip` was bound to before is let go.
    pub fn identify(&self, ip: IpAddr, node_id: NodeId) -> Option<Identified> {
        let replaced = self.with(|tables| {
            tables.peers.get(&ip)?;
            let elsewhere = tables
                .address_of
                .get(&node_id)
                .copied()
                .filter(|at| *at != ip);
            let replaced = elsewhere.and_then(|at| {
                let peer = tables.peers.shift_remove(&at)?;
                tables.unbind_address(at);
                Some(peer)
            });
            tables.unbind_address(ip);
            tables.node_of.insert(ip, node_id);
            tables.address_of.insert(node_id, ip);
            Some(replaced)
        })?;
        Some(match replaced {
            Some(peer) => {
                self.keep_violations(&peer);
                if let Some(time_ms) = latest_violation(&peer) {
                    self.note_node_violation(node_id, time_ms);
                }
                Identified::Replaced(peer)
            }
            None => Identified::Bound,
        })
    }

    /// The peer identified as `node_id`, if any.
    pub fn get_by_node_id(&self, node_id: NodeId) -> Option<SharedPeer> {
        self.with(|tables| {
            let ip = tables.address_of.get(&node_id)?;
            tables.peers.get(ip).cloned()
        })
    }

    /// The node id the peer at `ip` was identified as, if any.
    pub fn node_id_of(&self, ip: IpAddr) -> Option<NodeId> {
        self.with(|tables| tables.node_of.get(&ip).copied())
    }

    /// Keep a protocol violation at `time_ms` of the node `node_id`, for the rest of its window.
    pub fn note_node_violation(&self, node_id: NodeId, time_ms: i64) {
        self.with(|tables| tables.node_violations.note(node_id, time_ms));
    }

    /// Whether the node `node_id` has a protocol violation in its window at `now_ms`: a kept one,
    /// or one of the peer identified as it.
    pub fn has_node_violation(&self, node_id: NodeId, now_ms: i64) -> bool {
        if self
            .get_by_node_id(node_id)
            .is_some_and(|peer| peer.with(|peer| peer.has_violation(now_ms)))
        {
            return true;
        }
        self.with(|tables| tables.node_violations.has(node_id, now_ms))
    }

    /// Whether a peer at `ip` that proved the node id `node_id` (when it has proved one) is to be
    /// refused for a protocol violation in its window: by its address or by its node id.
    pub fn is_refused(&self, ip: IpAddr, node_id: Option<NodeId>, now_ms: i64) -> bool {
        self.has_violation(ip, now_ms)
            || node_id.is_some_and(|node_id| self.has_node_violation(node_id, now_ms))
    }

    /// Keep the latest protocol violation of `peer`, which the repository does not hold (a new
    /// peer whose acceptance failed), for the rest of its window.
    pub fn keep_violations(&self, peer: &SharedPeer) {
        if let Some(time_ms) = latest_violation(peer) {
            self.note_violation(peer.ip(), time_ms);
        }
        if let Some(note) = peer.with(|peer| peer.hello_refused) {
            self.with(|tables| tables.keep_refusal(peer.ip(), note));
        }
    }

    /// Note that a hello of the caller at `ip` was refused with `code` at `now_ms`: on the peer
    /// held or pending at `ip`, else kept for the address (at most [`KEPT_REFUSALS`] addresses,
    /// the oldest going first). The note scores nothing.
    pub fn note_hello_refused(&self, ip: IpAddr, code: &'static str, now_ms: i64) {
        let held = self.get(ip).or_else(|| self.get_pending(ip));
        if let Some(peer) = held {
            peer.with(|peer| peer.note_hello_refused(code, now_ms));
            return;
        }
        let note = HelloRefused {
            code,
            at_ms: now_ms,
            by_peer: false,
        };
        self.with(|tables| tables.keep_refusal(ip, note));
    }

    /// The hello refused at `ip` most recently, within the window of faults at `now_ms`: the
    /// peer's, else the one kept for the address.
    pub fn hello_refused_at(&self, ip: IpAddr, now_ms: i64) -> Option<HelloRefused> {
        let held = self.get(ip).or_else(|| self.get_pending(ip));
        let note = match held {
            Some(peer) => peer.with(|peer| peer.hello_refused),
            None => self.with(|tables| tables.refused.get(&ip).copied()),
        };
        note.filter(|note| in_window(note.at_ms, now_ms))
    }

    /// The addresses no peer is held or pending at whose hello was refused within the window at
    /// `now_ms`, oldest first, with the refusal. An address that became a peer after its note was
    /// kept is left out (the peer's own record shows its refusal).
    pub fn refused_addresses(&self, now_ms: i64) -> Vec<(IpAddr, HelloRefused)> {
        self.with(|tables| {
            let kept = tables.refused.iter();
            let within = kept.filter(|(_, note)| in_window(note.at_ms, now_ms));
            let no_peer = within.filter(|(ip, _)| {
                !tables.peers.contains_key(*ip) && !tables.pending.contains_key(*ip)
            });
            no_peer.map(|(ip, note)| (*ip, *note)).collect()
        })
    }

    /// Keep a protocol violation at `time_ms` of `ip`, an address the repository holds no peer
    /// at, for the rest of its window.
    pub fn note_violation(&self, ip: IpAddr, time_ms: i64) {
        self.with(|tables| tables.violations.note(ip, time_ms));
    }

    /// Whether the IP has a protocol violation in its window at `now_ms`: the peer held at `ip`,
    /// or a kept violation of `ip`. The kept violations outside their window are let go.
    pub fn has_violation(&self, ip: IpAddr, now_ms: i64) -> bool {
        if self
            .get(ip)
            .is_some_and(|peer| peer.with(|peer| peer.has_violation(now_ms)))
        {
            return true;
        }
        self.with(|tables| tables.violations.has(ip, now_ms))
    }

    /// Whether there is a peer at `ip`.
    pub fn has(&self, ip: IpAddr) -> bool {
        self.with(|tables| tables.peers.contains_key(&ip))
    }

    /// The pending peers, in insertion order.
    pub fn pending(&self) -> Vec<SharedPeer> {
        self.with(|tables| tables.pending.values().cloned().collect())
    }

    /// The pending peer at `ip`, if any.
    pub fn get_pending(&self, ip: IpAddr) -> Option<SharedPeer> {
        self.with(|tables| tables.pending.get(&ip).cloned())
    }

    /// Mark `peer` pending under its IP.
    pub fn set_pending(&self, peer: SharedPeer) {
        self.with(|tables| tables.pending.insert(peer.ip(), peer));
    }

    /// Mark `peer` pending under its IP unless a peer at that IP is pending or already known, in
    /// one step; whether it was marked. A peer stored after the caller's own check for a known
    /// peer, by an acceptance of the same IP that ran to its end meanwhile, is refused here.
    pub fn try_set_pending(&self, peer: SharedPeer) -> bool {
        self.with(|tables| {
            let ip = peer.ip();
            if tables.peers.contains_key(&ip) {
                return false;
            }
            match tables.pending.entry(ip) {
                indexmap::map::Entry::Occupied(_) => false,
                indexmap::map::Entry::Vacant(entry) => {
                    entry.insert(peer);
                    true
                }
            }
        })
    }

    /// Forget the pending peer at `ip`, if any.
    pub fn forget_pending(&self, ip: IpAddr) {
        self.with(|tables| tables.pending.shift_remove(&ip));
    }

    /// Whether a peer at `ip` is pending.
    pub fn has_pending(&self, ip: IpAddr) -> bool {
        self.with(|tables| tables.pending.contains_key(&ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::Peer;

    fn peer(last: u8, port: u16) -> SharedPeer {
        SharedPeer::new(Peer::new(IpAddr::from([192, 0, 2, last]), port))
    }

    fn order(repository: &PeerRepository) -> Vec<(u8, u16)> {
        repository
            .peers()
            .iter()
            .map(|peer| match peer.ip() {
                IpAddr::V4(ip) => (ip.octets()[3], peer.port()),
                IpAddr::V6(_) => unreachable!(),
            })
            .collect()
    }

    #[test]
    fn peers_keep_insertion_order_by_ip() {
        let repository = PeerRepository::new();
        assert!(repository.is_empty());
        repository.set(peer(1, 4002));
        repository.set(peer(2, 4002));
        repository.set(peer(3, 4002));
        // A known IP keeps its place and takes the new peer.
        repository.set(peer(1, 4003));
        assert_eq!(order(&repository), [(1, 4003), (2, 4002), (3, 4002)]);
        // Forgotten and set again, it goes last.
        repository.forget(IpAddr::from([192, 0, 2, 2]));
        repository.set(peer(2, 4004));
        assert_eq!(order(&repository), [(1, 4003), (3, 4002), (2, 4004)]);
        assert_eq!(repository.len(), 3);
        assert!(repository.has(IpAddr::from([192, 0, 2, 3])));
        assert!(repository.get(IpAddr::from([192, 0, 2, 9])).is_none());
    }

    #[test]
    fn violations_outlive_a_forgotten_peer_for_their_window() {
        let repository = PeerRepository::new();
        let violator = peer(4, 4002);
        let ip = violator.ip();
        violator.with(|peer| peer.add_violation(1_000));
        repository.set(violator);
        assert!(repository.has_violation(ip, 1_000));
        repository.forget(ip);
        assert!(!repository.has(ip));
        assert!(repository.has_violation(ip, 601_000));
        assert!(!repository.has_violation(ip, 601_001));
        // A peer that was never stored, and one with infractions only.
        let refused = peer(5, 4002);
        refused.with(|peer| peer.add_violation(2_000));
        repository.keep_violations(&refused);
        assert!(repository.has_violation(refused.ip(), 2_000));
        let slow = peer(6, 4002);
        slow.with(|peer| peer.add_infraction(2_000));
        repository.set(slow.clone());
        repository.forget(slow.ip());
        assert!(!repository.has_violation(slow.ip(), 2_000));
    }

    #[test]
    fn a_refused_hello_is_noted_on_the_peer_or_kept_for_the_address_and_is_bounded() {
        let repository = PeerRepository::new();
        let (held, pending) = (peer(1, 4002), peer(2, 4002));
        repository.set(held.clone());
        repository.set_pending(pending.clone());
        let at = |last: u8| IpAddr::from([192, 0, 2, last]);
        repository.note_hello_refused(at(1), "chain_id_mismatch", 1_000);
        repository.note_hello_refused(at(2), "genesis_mismatch", 1_000);
        repository.note_hello_refused(at(3), "node_id_mismatch", 1_000);
        let code = |peer: &SharedPeer| peer.with(|p| p.hello_refused.map(|note| note.code));
        assert_eq!(code(&held), Some("chain_id_mismatch"));
        assert_eq!(code(&pending), Some("genesis_mismatch"));
        let shown = |last: u8, now| repository.hello_refused_at(at(last), now).map(|n| n.code);
        assert_eq!(shown(1, 1_000), Some("chain_id_mismatch"));
        assert_eq!(shown(3, 1_000), Some("node_id_mismatch"));
        assert_eq!(shown(3, 601_000), Some("node_id_mismatch"));
        assert_eq!(shown(3, 601_001), None);
        // A refused candidate that is dropped keeps its note as an address, the latest first.
        repository.keep_violations(&pending);
        repository.forget_pending(at(2));
        assert_eq!(shown(2, 2_000), Some("genesis_mismatch"));
        // It scores nothing.
        assert!(!repository.has_violation(at(2), 2_000));
        // The addresses kept are bounded, the oldest going first.
        let address =
            |n: u32| IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, (n >> 16) as u16, n as u16]);
        for n in 0..10_000 {
            repository.note_hello_refused(address(n), "chain_id_mismatch", 1_000 + i64::from(n));
        }
        let kept = repository.refused_addresses(5_000);
        assert_eq!(kept.len(), KEPT_REFUSALS);
        assert_eq!(kept.last().map(|(ip, _)| *ip), Some(address(9_999)));
        assert_eq!(repository.hello_refused_at(address(0), 5_000), None);
    }

    #[test]
    fn the_violations_of_addresses_that_are_no_peer_are_bounded() {
        let repository = PeerRepository::new();
        let address =
            |n: u32| IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, (n >> 16) as u16, n as u16]);
        for n in 0..100_000 {
            let refused = SharedPeer::new(Peer::new(address(n), 4002));
            refused.with(|peer| peer.add_violation(1_000 + i64::from(n)));
            repository.keep_violations(&refused);
        }
        let kept = repository.with(|tables| tables.violations.latest.len());
        assert_eq!(kept, KEPT_VIOLATIONS);
        // The latest are kept, in their window; the oldest were let go first.
        assert!(repository.has_violation(address(99_999), 101_000));
        assert!(!repository.has_violation(address(0), 101_000));
        // An address noted again keeps one entry, with its latest time.
        let again = address(99_998);
        repository.note_violation(again, 200_000);
        repository.note_violation(again, 150_000);
        assert_eq!(
            repository.with(|tables| tables.violations.latest.len()),
            KEPT_VIOLATIONS
        );
        assert!(repository.has_violation(again, 800_000));
        assert!(!repository.has_violation(address(99_999), 800_000));
        // Past every window, the table is empty.
        assert!(!repository.has_violation(again, 800_001));
        assert_eq!(repository.with(|tables| tables.violations.order.len()), 0);
    }

    #[test]
    fn pending_peers_are_a_table_of_their_own() {
        let repository = PeerRepository::new();
        let pending = peer(7, 4002);
        repository.set_pending(pending.clone());
        assert!(repository.has_pending(pending.ip()));
        assert!(!repository.has(pending.ip()));
        assert!(repository.get_pending(pending.ip()).unwrap().same(&pending));
        assert_eq!(repository.pending().len(), 1);
        assert!(!repository.try_set_pending(peer(7, 4003)));
        assert_eq!(repository.get_pending(pending.ip()).unwrap().port(), 4002);
        repository.forget_pending(pending.ip());
        assert!(!repository.has_pending(pending.ip()));
        assert!(repository.try_set_pending(peer(7, 4003)));
    }

    #[test]
    fn a_known_peer_is_not_marked_pending() {
        let repository = PeerRepository::new();
        let known = peer(8, 4002);
        repository.set(known.clone());
        assert!(!repository.try_set_pending(peer(8, 4003)));
        assert!(!repository.has_pending(known.ip()));
        assert_eq!(repository.get(known.ip()).unwrap().port(), 4002);
    }

    fn node(n: u8) -> NodeId {
        NodeId([n; 32])
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    #[test]
    fn a_peer_is_known_by_the_node_id_its_handshake_proved() {
        let repository = PeerRepository::new();
        // No peer, no identity.
        assert!(repository.identify(ip(1), node(1)).is_none());
        let first = peer(1, 7668);
        repository.set(first.clone());
        assert!(repository.node_id_of(ip(1)).is_none());
        assert!(matches!(
            repository.identify(ip(1), node(1)),
            Some(Identified::Bound)
        ));
        assert_eq!(repository.node_id_of(ip(1)), Some(node(1)));
        assert!(repository.get_by_node_id(node(1)).unwrap().same(&first));
        assert!(repository.get_by_node_id(node(2)).is_none());
        // Identifying again, as the same node, changes nothing.
        assert!(matches!(
            repository.identify(ip(1), node(1)),
            Some(Identified::Bound)
        ));
        assert_eq!(repository.len(), 1);
    }

    #[test]
    fn a_node_that_comes_from_a_new_address_replaces_its_older_peer() {
        let repository = PeerRepository::new();
        let (old, between, new) = (peer(1, 7668), peer(2, 7668), peer(3, 7668));
        for peer in [&old, &between, &new] {
            repository.set(peer.clone());
        }
        repository.identify(ip(1), node(1));
        repository.identify(ip(2), node(2));
        old.with(|peer| peer.add_violation(5_000));
        let Some(Identified::Replaced(gone)) = repository.identify(ip(3), node(1)) else {
            panic!("the older peer of the node is replaced");
        };
        assert!(gone.same(&old));
        assert!(!repository.has(ip(1)));
        assert_eq!(order(&repository), [(2, 7668), (3, 7668)]);
        assert!(repository.get_by_node_id(node(1)).unwrap().same(&new));
        assert!(repository.node_id_of(ip(1)).is_none());
        // What the old peer did stays against its address and against the node.
        assert!(repository.has_violation(ip(1), 5_000));
        assert!(repository.has_node_violation(node(1), 5_000));
        assert!(!repository.has_node_violation(node(2), 5_000));
        assert!(repository.is_refused(ip(3), Some(node(1)), 5_000));
        assert!(!repository.is_refused(ip(3), None, 5_000));
        assert!(!repository.is_refused(ip(2), Some(node(2)), 5_000));
        // The window ends for both.
        assert!(!repository.is_refused(ip(1), Some(node(1)), 605_001));
    }

    #[test]
    fn a_new_key_at_the_same_address_is_another_peer_and_the_old_id_is_let_go() {
        let repository = PeerRepository::new();
        repository.set(peer(1, 7668));
        repository.identify(ip(1), node(1));
        assert!(matches!(
            repository.identify(ip(1), node(2)),
            Some(Identified::Bound)
        ));
        assert_eq!(repository.node_id_of(ip(1)), Some(node(2)));
        assert!(repository.get_by_node_id(node(1)).is_none());
        assert!(repository.get_by_node_id(node(2)).is_some());
        // A violation of the address stays with the address whatever key it presents.
        let violator = repository.get(ip(1)).unwrap();
        violator.with(|peer| peer.add_violation(1_000));
        repository.forget(ip(1));
        repository.set(peer(1, 7668));
        repository.identify(ip(1), node(3));
        assert!(repository.is_refused(ip(1), Some(node(3)), 1_000));
        // The node it was is refused wherever it comes from.
        assert!(repository.has_node_violation(node(2), 1_000));
        assert!(!repository.has_node_violation(node(1), 1_000));
    }

    #[test]
    fn a_forgotten_peer_loses_its_identity_and_another_object_at_its_address_has_none() {
        let repository = PeerRepository::new();
        let kept = peer(1, 7668);
        repository.set(kept.clone());
        repository.identify(ip(1), node(1));
        // The same handle stored again keeps its identity; another object at the address has not.
        repository.set(kept.clone());
        assert_eq!(repository.node_id_of(ip(1)), Some(node(1)));
        repository.set(peer(1, 7669));
        assert!(repository.node_id_of(ip(1)).is_none());
        assert!(repository.get_by_node_id(node(1)).is_none());
        repository.identify(ip(1), node(1));
        repository.forget(ip(1));
        assert!(repository.get_by_node_id(node(1)).is_none());
        assert!(repository.node_id_of(ip(1)).is_none());
        // No violation, nothing kept.
        assert!(!repository.is_refused(ip(1), Some(node(1)), 0));
    }

    #[test]
    fn the_violations_of_nodes_that_are_no_peer_are_bounded_too() {
        let repository = PeerRepository::new();
        let id = |n: u32| {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&n.to_le_bytes());
            NodeId(bytes)
        };
        for n in 0..100_000 {
            repository.note_node_violation(id(n), 1_000 + i64::from(n));
        }
        let kept = repository.with(|tables| tables.node_violations.latest.len());
        assert_eq!(kept, KEPT_VIOLATIONS);
        assert!(repository.has_node_violation(id(99_999), 101_000));
        assert!(!repository.has_node_violation(id(0), 101_000));
        assert!(!repository.has_node_violation(id(99_999), 800_000));
    }
}
