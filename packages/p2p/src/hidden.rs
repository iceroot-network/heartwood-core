//! The peers a relay never names: the `hiddenPeers` option.
//!
//! A relay that runs privately behind sentries must not tell anyone where it is. A node names its
//! peers in its answers to getPeers, which answers to anyone who can reach it; a peer that is
//! hidden is left out of them. The peer list of the API (shown only when the operator switches
//! disclosure on) leaves hidden peers out too: it asks [`HiddenPeers::hides_peer`] with each
//! peer's address and its verified node id. An entry of the option is a network (an address, or an
//! address with a prefix length) or a node id (64 lowercase hexadecimal digits). A peer is hidden when its address is in a listed network, or
//! when the key its last TLS handshake verified has a listed id: an id names a node wherever it
//! connects from, and an address names whoever is there. Either match hides, so the list never
//! advertises more than the operator wrote; a peer whose connection verified no key (a `ws://`
//! one) can only be matched by address.
//!
//! The id of an address is the one [`crate::seams::VerifiedKeys`] knows: the key of the last
//! connection that finished a handshake with it, proven by the peer and not pinned unless the
//! operator pinned it.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

use crate::seams::VerifiedKeys;

/// A block of addresses: an address and the number of leading bits that count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    /// The first address of the block, in canonical form (an IPv4-mapped address as IPv4).
    pub ip: IpAddr,
    /// The prefix length: at most 32 for IPv4, 128 for IPv6.
    pub prefix: u8,
}

impl Network {
    /// Whether `ip` is in the block.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.ip, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => same_bits(
                u128::from(u32::from(net)),
                u128::from(u32::from(ip)),
                32,
                self.prefix,
            ),
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                same_bits(u128::from(net), u128::from(ip), 128, self.prefix)
            }
            _ => false,
        }
    }
}

/// Whether the first `prefix` of `width` bits of `a` and `b` are equal.
fn same_bits(a: u128, b: u128, width: u32, prefix: u8) -> bool {
    let keep = width.saturating_sub(u32::from(prefix));
    a.checked_shr(keep).unwrap_or(0) == b.checked_shr(keep).unwrap_or(0)
}

/// One entry of the `hiddenPeers` option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HiddenEntry {
    /// An address, or a block of addresses.
    Network(Network),
    /// A node id: 64 lowercase hexadecimal digits.
    Node(String),
}

impl HiddenEntry {
    /// The entry written as a node id, an address, or an address and a prefix length
    /// (`10.0.0.0/8`, `2001:db8::/32`). An address alone is a block of one.
    pub fn parse(text: &str) -> Option<HiddenEntry> {
        let is_id = text.len() == 64
            && (text.bytes()).all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if is_id {
            return Some(HiddenEntry::Node(text.to_owned()));
        }
        let (host, prefix) = match text.split_once('/') {
            Some((host, prefix)) => (host, Some(prefix.parse::<u8>().ok()?)),
            None => (text, None),
        };
        let written = host.parse::<IpAddr>().ok()?;
        let ip = written.to_canonical();
        // A prefix length counts in the bits of the family the address is written in; one given
        // to an IPv4-mapped address is not read (write the IPv4 address).
        if written.is_ipv6() && ip.is_ipv4() && prefix.is_some() {
            return None;
        }
        let width: u8 = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(width);
        (prefix <= width).then_some(HiddenEntry::Network(Network { ip, prefix }))
    }
}

/// The peers a relay does not name.
#[derive(Clone, Default)]
pub struct HiddenPeers {
    networks: Vec<Network>,
    ids: HashSet<String>,
    keys: Option<Arc<dyn VerifiedKeys>>,
}

impl std::fmt::Debug for HiddenPeers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HiddenPeers")
            .field("networks", &self.networks.len())
            .field("ids", &self.ids.len())
            .finish_non_exhaustive()
    }
}

impl HiddenPeers {
    /// The peers of `entries`. Without [`HiddenPeers::with_keys`] a node id hides nothing, since
    /// no key was verified.
    pub fn new(entries: impl IntoIterator<Item = HiddenEntry>) -> HiddenPeers {
        let mut hidden = HiddenPeers::default();
        for entry in entries {
            match entry {
                HiddenEntry::Network(network) => hidden.networks.push(network),
                HiddenEntry::Node(id) => {
                    hidden.ids.insert(id);
                }
            }
        }
        hidden
    }

    /// The same list, reading the node ids of peers from `keys`. The record is told to keep the
    /// entries of the listed ids when it is full, so that a flood of other peers cannot make a
    /// hidden node appear.
    pub fn with_keys(mut self, keys: Arc<dyn VerifiedKeys>) -> HiddenPeers {
        let ids: Vec<String> = self.ids.iter().cloned().collect();
        keys.keep(&ids);
        self.keys = Some(keys);
        self
    }

    /// Whether the peer at `ip` is hidden: its address is in a listed network, or the key its last
    /// handshake verified has a listed id.
    pub fn hides(&self, ip: IpAddr) -> bool {
        if self.networks.iter().any(|network| network.contains(ip)) {
            return true;
        }
        if self.ids.is_empty() {
            return false;
        }
        let key = self.keys.as_ref().and_then(|keys| keys.verified_key(ip));
        key.is_some_and(|key| self.ids.contains(&key.node_id))
    }

    /// [`HiddenPeers::hides`] for a peer that carries the id of its key (`node_id`, as the monitor
    /// lists it) with it: hidden by its address, by that id, or by the record's key for the address.
    pub fn hides_peer(&self, ip: IpAddr, node_id: Option<&str>) -> bool {
        self.hides(ip) || node_id.is_some_and(|id| self.ids.contains(id))
    }

    /// How many entries there are: networks and node ids.
    pub fn len(&self) -> usize {
        self.networks.len().saturating_add(self.ids.len())
    }

    /// Whether nothing is hidden.
    pub fn is_empty(&self) -> bool {
        self.networks.is_empty() && self.ids.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seams::VerifiedKey;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn entry(text: &str) -> HiddenEntry {
        HiddenEntry::parse(text).unwrap()
    }

    #[test]
    fn an_entry_is_an_address_a_block_or_a_node_id() {
        let id = "ab".repeat(32);
        assert_eq!(entry(&id), HiddenEntry::Node(id));
        assert_eq!(
            entry("10.1.2.3"),
            HiddenEntry::Network(Network {
                ip: ip("10.1.2.3"),
                prefix: 32
            })
        );
        assert_eq!(
            entry("::ffff:10.1.2.3"),
            HiddenEntry::Network(Network {
                ip: ip("10.1.2.3"),
                prefix: 32
            })
        );
        assert_eq!(
            entry("2001:db8::/32"),
            HiddenEntry::Network(Network {
                ip: ip("2001:db8::"),
                prefix: 32
            })
        );
        for bad in [
            "",
            "10.0.0.0/33",
            "2001:db8::/129",
            "10.0.0.1/x",
            "::ffff:10.0.0.0/8",
            "host",
            &"AB".repeat(32),
            &"ab".repeat(31),
            &"zz".repeat(32),
        ] {
            assert_eq!(HiddenEntry::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_block_holds_the_addresses_of_its_prefix_and_only_its_family() {
        let net = |text| match entry(text) {
            HiddenEntry::Network(network) => network,
            HiddenEntry::Node(_) => unreachable!(),
        };
        let block = net("10.1.0.0/16");
        assert!(block.contains(ip("10.1.200.9")) && block.contains(ip("::ffff:10.1.0.1")));
        assert!(!block.contains(ip("10.2.0.1")) && !block.contains(ip("2001:db8::1")));
        let all = net("0.0.0.0/0");
        assert!(all.contains(ip("203.0.113.9")) && !all.contains(ip("2001:db8::1")));
        let one = net("192.0.2.7");
        assert!(one.contains(ip("192.0.2.7")) && !one.contains(ip("192.0.2.8")));
        let six = net("2001:db8:1::/48");
        assert!(six.contains(ip("2001:db8:1:ffff::1")) && !six.contains(ip("2001:db8:2::1")));
    }

    struct Keys;

    impl VerifiedKeys for Keys {
        fn verified_key(&self, ip: IpAddr) -> Option<VerifiedKey> {
            // 192.0.2.9 holds the key whose id is 0x11 repeated; 192.0.2.10 has none.
            (ip == self::ip("192.0.2.9")).then(|| VerifiedKey {
                node_id: "11".repeat(32),
                pinned: false,
            })
        }
    }

    #[test]
    fn a_peer_is_hidden_by_its_address_or_by_the_key_it_proved() {
        let by_id = HiddenPeers::new([entry(&"11".repeat(32))]);
        assert!(!by_id.is_empty() && by_id.len() == 1);
        // No keys known: an id hides nothing.
        assert!(!by_id.hides(ip("192.0.2.9")));
        let by_id = by_id.with_keys(Arc::new(Keys));
        assert!(by_id.hides(ip("192.0.2.9")));
        assert!(
            !by_id.hides(ip("192.0.2.10")),
            "no key, no id, no entry for it"
        );
        // The address is hidden whatever key it presents; an id elsewhere is hidden elsewhere.
        let both = HiddenPeers::new([entry("192.0.2.10"), entry(&"11".repeat(32))]);
        let both = both.with_keys(Arc::new(Keys));
        assert!(both.hides(ip("192.0.2.10")) && both.hides(ip("192.0.2.9")));
        assert!(!both.hides(ip("192.0.2.11")));
        assert!(!HiddenPeers::default().hides(ip("192.0.2.9")));
    }

    #[test]
    fn a_peer_that_carries_its_key_id_is_hidden_by_it_without_the_record() {
        let id = "11".repeat(32);
        let hidden = HiddenPeers::new([entry(&id), entry("203.0.113.0/24")]);
        // The id on the peer hides it at any address, with no record of keys behind the list.
        assert!(hidden.hides_peer(ip("192.0.2.77"), Some(&id)));
        assert!(!hidden.hides_peer(ip("192.0.2.77"), Some(&"22".repeat(32))));
        assert!(!hidden.hides_peer(ip("192.0.2.77"), None));
        // The address still hides, with or without an id.
        assert!(hidden.hides_peer(ip("203.0.113.5"), None));
        assert!(hidden.hides_peer(ip("::ffff:203.0.113.5"), Some(&"22".repeat(32))));
    }
}
