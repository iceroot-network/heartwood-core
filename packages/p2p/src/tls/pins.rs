//! What the operator pinned, and what the node knows of the peers whose keys a handshake verified.
//!
//! A pin ties an address to a node id: the operator says "the node at this address is the one with
//! this key". The pins of a node are [`PeerPins`]; the dial checks the key the server presents
//! against the pin of the address it dials (before the client signs or sends anything), and the
//! listener checks the key of a client against the pin of the address the client comes from
//! (before the HTTP upgrade).
//!
//! [`PeerKeys`] is the record of the last verified connection per address. A connection enters it
//! only after the handshake finished, the profile was asserted, and the peer's signature was
//! checked against the one key it presented, so an entry always means "the peer at this address
//! proved that it holds the key of this node id". Whether the node id is also the one the operator
//! expects is [`Standing`]: only a pinned id is named by the operator; an id nobody pinned is a
//! key that was proven, not an identity that is known.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

use indexmap::IndexMap;

use super::identity::NodeId;

/// The most addresses [`PeerKeys`] keeps: a node with more peers than this forgets the oldest
/// connection's entry first.
pub const PEER_KEYS_CAPACITY: usize = 4096;

/// The most entries of [`PeerKeys`] that [`PeerKeys::keep`] holds out of the first-out order: past
/// it, the oldest of the kept entries goes like any other.
pub const KEPT_KEYS_CAPACITY: usize = 256;

/// The node ids the operator pinned to addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerPins {
    by_address: HashMap<IpAddr, NodeId>,
    ids: HashSet<NodeId>,
}

/// Two pins that name one address and two ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConflictingPins(pub IpAddr);

impl std::fmt::Display for ConflictingPins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the address {} is pinned to two different node ids",
            self.0
        )
    }
}

impl std::error::Error for ConflictingPins {}

impl PeerPins {
    /// The pins of `entries` (an address and the id of the node expected there). An address listed
    /// twice with the same id is one pin; with two ids it is an error. Addresses are compared in
    /// their canonical form (an IPv4-mapped IPv6 address is the IPv4 address).
    pub fn new(
        entries: impl IntoIterator<Item = (IpAddr, NodeId)>,
    ) -> Result<PeerPins, ConflictingPins> {
        let mut pins = PeerPins::default();
        for (ip, id) in entries {
            let ip = ip.to_canonical();
            if pins
                .by_address
                .insert(ip, id)
                .is_some_and(|before| before != id)
            {
                return Err(ConflictingPins(ip));
            }
            pins.ids.insert(id);
        }
        Ok(pins)
    }

    /// The id pinned to `ip`, if any.
    pub fn expected(&self, ip: IpAddr) -> Option<NodeId> {
        self.by_address.get(&ip.to_canonical()).copied()
    }

    /// Whether `id` is pinned to any address.
    pub fn names(&self, id: &NodeId) -> bool {
        self.ids.contains(id)
    }

    /// The pinned addresses and their ids.
    pub fn entries(&self) -> impl Iterator<Item = (IpAddr, NodeId)> + '_ {
        self.by_address.iter().map(|(ip, id)| (*ip, *id))
    }

    /// How many addresses are pinned.
    pub fn len(&self) -> usize {
        self.by_address.len()
    }

    /// Whether nothing is pinned.
    pub fn is_empty(&self) -> bool {
        self.by_address.is_empty()
    }

    /// Whether a peer at `ip` that proved the key of `id` is the node the operator expects, and
    /// if not, whether the address has a pin it fails. `Err` is a refusal: the address is pinned
    /// to another node.
    pub fn judge(&self, ip: IpAddr, id: NodeId) -> Result<Standing, Mismatch> {
        match self.expected(ip) {
            Some(expected) if expected != id => Err(Mismatch { expected }),
            Some(_) => Ok(Standing::Pinned),
            None if self.names(&id) => Ok(Standing::Pinned),
            None => Ok(Standing::KeyVerified),
        }
    }
}

/// The address is pinned to another node than the one that answered or called.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mismatch {
    /// The node id the address is pinned to.
    pub expected: NodeId,
}

/// What the node knows of a peer whose key was verified by the handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// The peer proved that it holds the key of its node id, and the operator pinned that node id:
    /// the peer is a node the operator named.
    Pinned,
    /// The peer proved that it holds the key of its node id, and nobody pinned it. The link is
    /// encrypted and the key is the one in use, but nothing says who holds it.
    KeyVerified,
}

impl Standing {
    /// The word the logs and the API use.
    pub fn as_str(self) -> &'static str {
        match self {
            Standing::Pinned => "pinned",
            Standing::KeyVerified => "key verified, not pinned",
        }
    }
}

/// The last verified connection of an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerKey {
    /// The id of the key the peer proved to hold.
    pub node_id: NodeId,
    /// Whether the operator pinned that id.
    pub standing: Standing,
    /// Whether the peer called us (otherwise we called it).
    pub inbound: bool,
}

/// The verified keys of peers, by address (see the module documentation).
#[derive(Debug, Default)]
pub struct PeerKeys {
    keys: Mutex<IndexMap<IpAddr, PeerKey>>,
    /// The ids the node's own dials verified, by address: only dials write it.
    dialed: Mutex<IndexMap<IpAddr, NodeId>>,
    /// The ids whose entries go last (see [`PeerKeys::keep`]).
    kept: Mutex<HashSet<NodeId>>,
}

impl PeerKeys {
    /// An empty record.
    pub fn new() -> PeerKeys {
        PeerKeys::default()
    }

    /// Note that a connection with `ip` finished a handshake that verified `key`. The caller has
    /// run [`PeerPins::judge`]; a refused connection is never recorded.
    pub fn record(&self, ip: IpAddr, key: PeerKey) {
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        keys.shift_remove(&ip.to_canonical());
        if keys.len() >= PEER_KEYS_CAPACITY {
            let kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
            while keys.len() >= PEER_KEYS_CAPACITY {
                let going = oldest_to_go(&keys, &kept);
                keys.shift_remove_index(going);
            }
        }
        keys.insert(ip.to_canonical(), key);
        if !key.inbound {
            let mut dialed = self.dialed.lock().unwrap_or_else(PoisonError::into_inner);
            dialed.shift_remove(&ip.to_canonical());
            if dialed.len() >= PEER_KEYS_CAPACITY {
                dialed.shift_remove_index(0);
            }
            dialed.insert(ip.to_canonical(), key.node_id);
        }
    }

    /// The id of the key the node's latest dial to `ip` verified. A connection from `ip`, or a
    /// flood of them, does not change it: the hello of the accepting side is judged against it.
    pub fn dialed(&self, ip: IpAddr) -> Option<NodeId> {
        let dialed = self.dialed.lock().unwrap_or_else(PoisonError::into_inner);
        dialed.get(&ip.to_canonical()).copied()
    }

    /// Hold the entries of `ids` out of the first-out order: when the record is full, the oldest
    /// entry of any other id goes first, so that a flood of other peers cannot make the node forget
    /// where a node it must recognise (a hidden one) connected from. At most
    /// `KEPT_KEYS_CAPACITY` entries are held; past it the oldest of them goes too.
    pub fn keep(&self, ids: impl IntoIterator<Item = NodeId>) {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        kept.extend(ids);
    }

    /// Forget `ip`: its latest connection did not verify a key (a legacy `ws://` connection), so
    /// an earlier one must not stand for it.
    pub fn forget(&self, ip: IpAddr) {
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        keys.shift_remove(&ip.to_canonical());
    }

    /// The last verified connection of `ip`.
    pub fn get(&self, ip: IpAddr) -> Option<PeerKey> {
        let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        keys.get(&ip.to_canonical()).copied()
    }

    /// How many addresses have an entry.
    pub fn len(&self) -> usize {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Whether no address has an entry.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The position of the entry that goes when the record is full: the oldest, unless it is of a kept
/// id, then the oldest that is not (or the oldest of all when more than [`KEPT_KEYS_CAPACITY`]
/// entries are kept).
fn oldest_to_go(keys: &IndexMap<IpAddr, PeerKey>, kept: &HashSet<NodeId>) -> usize {
    if kept.is_empty() {
        return 0;
    }
    let (mut other, mut held) = (None, 0_usize);
    for (position, (_, key)) in keys.iter().enumerate() {
        match kept.contains(&key.node_id) {
            true => held = held.saturating_add(1),
            false => {
                other.get_or_insert(position);
            }
        }
    }
    match other {
        Some(position) if held <= KEPT_KEYS_CAPACITY => position,
        _ => 0,
    }
}

#[cfg(feature = "node")]
impl crate::seams::VerifiedKeys for PeerKeys {
    fn verified_key(&self, ip: IpAddr) -> Option<crate::seams::VerifiedKey> {
        self.get(ip).map(|key| crate::seams::VerifiedKey {
            node_id: key.node_id.to_hex(),
            pinned: key.standing == Standing::Pinned,
        })
    }

    fn dialed_node_id(&self, ip: IpAddr) -> Option<String> {
        let id = self
            .dialed(ip)
            .or_else(|| self.get(ip).map(|key| key.node_id));
        id.map(|id| id.to_hex())
    }

    fn keep(&self, node_ids: &[String]) {
        PeerKeys::keep(self, node_ids.iter().filter_map(|id| NodeId::from_hex(id)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_pin_binds_an_address_to_one_id_in_canonical_form() {
        let (a, b) = (NodeId([1; 32]), NodeId([2; 32]));
        let pins = PeerPins::new([(ip("::ffff:10.0.0.1"), a), (ip("10.0.0.2"), b)]).unwrap();
        assert_eq!(pins.expected(ip("10.0.0.1")), Some(a));
        assert_eq!(pins.expected(ip("::ffff:10.0.0.2")), Some(b));
        assert_eq!(pins.expected(ip("10.0.0.3")), None);
        assert!(pins.names(&a) && !pins.names(&NodeId([3; 32])));
        assert_eq!(pins.len(), 2);
        // The same pin twice is one pin; two ids for one address is an error.
        assert!(PeerPins::new([(ip("10.0.0.1"), a), (ip("10.0.0.1"), a)]).is_ok());
        let clash = PeerPins::new([(ip("10.0.0.1"), a), (ip("10.0.0.1"), b)]);
        assert_eq!(clash.unwrap_err(), ConflictingPins(ip("10.0.0.1")));
    }

    #[test]
    fn a_peer_is_judged_against_the_pin_of_its_address_and_the_pinned_ids() {
        let (a, b, c) = (NodeId([1; 32]), NodeId([2; 32]), NodeId([3; 32]));
        let pins = PeerPins::new([(ip("10.0.0.1"), a), (ip("10.0.0.2"), b)]).unwrap();
        // The pinned address with its id; with another id it is refused, a pinned one included.
        assert_eq!(pins.judge(ip("10.0.0.1"), a), Ok(Standing::Pinned));
        assert_eq!(pins.judge(ip("10.0.0.1"), c), Err(Mismatch { expected: a }));
        assert_eq!(pins.judge(ip("10.0.0.1"), b), Err(Mismatch { expected: a }));
        // A pinned id from an address nobody pinned is that node; any other id is a key only.
        assert_eq!(pins.judge(ip("10.0.0.9"), b), Ok(Standing::Pinned));
        assert_eq!(pins.judge(ip("10.0.0.9"), c), Ok(Standing::KeyVerified));
        // Without pins nothing is refused and nothing is pinned.
        let none = PeerPins::default();
        assert_eq!(none.judge(ip("10.0.0.1"), a), Ok(Standing::KeyVerified));
    }

    #[test]
    fn an_address_that_connects_again_is_the_newest_in_the_record() {
        let keys = PeerKeys::new();
        let key = PeerKey {
            node_id: NodeId([7; 32]),
            standing: Standing::KeyVerified,
            inbound: true,
        };
        let at = |n: usize| IpAddr::from(u32::try_from(n).unwrap().to_be_bytes());
        // Address 0 connects, then 1, then 0 again: 1 is now the older of the two.
        keys.record(at(0), key);
        keys.record(at(1), key);
        keys.record(at(0), key);
        for n in 2..PEER_KEYS_CAPACITY {
            keys.record(at(n), key);
        }
        assert_eq!(keys.len(), PEER_KEYS_CAPACITY);
        // One more address arrives: the oldest goes, and that is 1, not 0.
        keys.record(at(PEER_KEYS_CAPACITY), key);
        assert!(keys.get(at(0)).is_some());
        assert!(keys.get(at(1)).is_none());
        assert_eq!(keys.len(), PEER_KEYS_CAPACITY);
    }

    #[test]
    fn a_connection_from_an_address_does_not_stand_for_the_node_dialled_there() {
        let keys = PeerKeys::new();
        let key = |n, inbound| PeerKey {
            node_id: NodeId([n; 32]),
            standing: Standing::KeyVerified,
            inbound,
        };
        let at = |n: usize| IpAddr::from(u32::try_from(n).unwrap().to_be_bytes());
        keys.record(ip("10.0.0.1"), key(1, false));
        // Another node calls from the same address, and a flood of callers fills the record.
        keys.record(ip("10.0.0.1"), key(2, true));
        for n in 0..=PEER_KEYS_CAPACITY {
            keys.record(at(n), key(3, true));
        }
        assert_eq!(keys.get(ip("10.0.0.1")), None);
        assert_eq!(keys.dialed(ip("10.0.0.1")), Some(NodeId([1; 32])));
        // A later dial replaces it.
        keys.record(ip("::ffff:10.0.0.1"), key(4, false));
        assert_eq!(keys.dialed(ip("10.0.0.1")), Some(NodeId([4; 32])));
    }

    #[test]
    fn the_record_keeps_the_last_connection_and_is_bounded() {
        let keys = PeerKeys::new();
        let key = |n| PeerKey {
            node_id: NodeId([n; 32]),
            standing: Standing::KeyVerified,
            inbound: false,
        };
        keys.record(ip("10.0.0.1"), key(1));
        keys.record(ip("::ffff:10.0.0.1"), key(2));
        assert_eq!(keys.get(ip("10.0.0.1")), Some(key(2)));
        keys.forget(ip("10.0.0.1"));
        assert_eq!(keys.get(ip("10.0.0.1")), None);
        for n in 0..PEER_KEYS_CAPACITY + 10 {
            let octets = u32::try_from(n).unwrap().to_be_bytes();
            keys.record(IpAddr::from(octets), key(7));
        }
        assert_eq!(keys.len(), PEER_KEYS_CAPACITY);
        // The oldest entries went, the newest stayed.
        assert_eq!(keys.get(IpAddr::from(0u32.to_be_bytes())), None);
        let last = u32::try_from(PEER_KEYS_CAPACITY + 9).unwrap().to_be_bytes();
        assert_eq!(keys.get(IpAddr::from(last)), Some(key(7)));
    }

    #[test]
    fn the_entries_of_kept_ids_go_last_and_only_so_many_are_kept() {
        let keys = PeerKeys::new();
        let key = |n: u8| PeerKey {
            node_id: NodeId([n; 32]),
            standing: Standing::KeyVerified,
            inbound: true,
        };
        let at = |n: usize| IpAddr::from(u32::try_from(n).unwrap().to_be_bytes());
        keys.keep([NodeId([9; 32])]);
        // 300 addresses of the kept id connect first, then the record is filled and overfilled.
        let kept = KEPT_KEYS_CAPACITY + 44;
        for n in 0..kept {
            keys.record(at(n), key(9));
        }
        for n in kept..kept + PEER_KEYS_CAPACITY + 10 {
            keys.record(at(n), key(1));
        }
        assert_eq!(keys.len(), PEER_KEYS_CAPACITY);
        // The oldest kept entries went once more than the capacity was held; the newest stayed.
        let held = (0..kept).filter(|&n| keys.get(at(n)).is_some()).count();
        assert_eq!(held, KEPT_KEYS_CAPACITY);
        assert!(keys.get(at(kept - 1)).is_some() && keys.get(at(0)).is_none());
        // Without a kept id the order is plain first-in first-out.
        let plain = PeerKeys::new();
        for n in 0..PEER_KEYS_CAPACITY + 1 {
            plain.record(at(n), key(9));
        }
        assert!(plain.get(at(0)).is_none() && plain.get(at(1)).is_some());
    }
}
