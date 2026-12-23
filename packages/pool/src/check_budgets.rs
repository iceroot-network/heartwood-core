//! The bounds the pool puts on the work it does to refuse an entry: where a batch came from, the
//! checks a peer may have failed at one block, the witness checks of transactions that cannot be
//! admitted at one tip, and the views a peer may have built for transactions whose witness was not
//! verified first (`docs/spec/operations.md` section 3). They are rules of the pool, not of a block.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};

/// How many evidence verifications of one peer may fail at one block before the pool answers that
/// peer's next evidence `view_unavailable` (`Retry`) without verifying it.
pub const EVIDENCE_CHECK_BUDGET: usize = 4;

/// How many witnesses of transactions whose nonce is not their sender's next the pool verifies at
/// one tip, all sources together; beyond it such a transaction is refused on its nonce unverified.
pub const OFF_NONCE_CHECK_BUDGET: usize = 64;

/// How many of those one peer may use at one tip.
pub const OFF_NONCE_CHECK_BUDGET_PER_PEER: usize = 16;

/// How many views one peer may make the pool build at one tip for transactions whose witness was
/// not verified first (a sender without a record, one with a key change pending, a nonce past the
/// bound above) and whose sender has transactions held; beyond it the pool answers `view_unavailable`
/// (`Retry`) without building the view. Without this bound the refusals of such transactions are
/// not counted against their sender, and nothing else would limit the views they cost.
pub const UNCHECKED_VIEW_BUDGET_PER_PEER: usize = 32;

/// The peers whose counts are kept at once; a peer beyond them is treated as having spent its
/// budget.
const PEERS_KEPT: usize = 4_096;

/// Where a batch of entries came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// This node: its own API, its own observer, its stored rows. Never limited per peer.
    Local,
    /// The peer at this address.
    Peer(IpAddr),
}

/// The block a peer is counted in: an IPv4 address by itself (an IPv4-mapped IPv6 address as its
/// IPv4 address), an IPv6 address by its /64, the smallest block one subscriber holds, since an
/// address of a /64 costs its holder nothing. The rate limiter, the handshake limits and the
/// scores of the p2p server count a source the same way.
fn source_key(peer: IpAddr) -> IpAddr {
    match peer.to_canonical() {
        IpAddr::V6(v6) => Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64)).into(),
        v4 => v4,
    }
}

/// A count for each source: the addresses of one IPv6 /64 share one.
#[derive(Debug, Default)]
pub(crate) struct PeerCounts(BTreeMap<IpAddr, usize>);

impl PeerCounts {
    /// Whether `peer` has used `limit`, or cannot be counted any more.
    pub(crate) fn spent(&self, peer: &IpAddr, limit: usize) -> bool {
        let count = self.0.get(&source_key(*peer));
        count.map_or(self.0.len() >= PEERS_KEPT, |count| *count >= limit)
    }

    /// One more for `peer`.
    pub(crate) fn add(&mut self, peer: IpAddr) {
        let peer = source_key(peer);
        if self.0.len() < PEERS_KEPT || self.0.contains_key(&peer) {
            let count = self.0.entry(peer).or_insert(0);
            *count = count.saturating_add(1);
        }
    }

    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }
}

/// The witness checks of off-nonce transactions that remain at the tip being judged.
#[derive(Debug, Default)]
pub(crate) struct OffNonceChecks {
    tip: u32,
    used: usize,
    peers: PeerCounts,
}

impl OffNonceChecks {
    /// Take one check for a transaction from `source` at `tip`: whether one remains.
    pub(crate) fn take(&mut self, source: Source, tip: u32) -> bool {
        if self.tip != tip {
            self.tip = tip;
            self.used = 0;
            self.peers.clear();
        }
        if self.used >= OFF_NONCE_CHECK_BUDGET {
            return false;
        }
        if let Source::Peer(peer) = source {
            if self.peers.spent(&peer, OFF_NONCE_CHECK_BUDGET_PER_PEER) {
                return false;
            }
            self.peers.add(peer);
        }
        self.used += 1;
        true
    }
}

/// The views built for transactions whose witness was not verified first, for each peer at the tip
/// being judged.
#[derive(Debug, Default)]
pub(crate) struct UncheckedViews {
    tip: u32,
    peers: PeerCounts,
}

impl UncheckedViews {
    /// Take one view for a transaction from `source` at `tip`: whether the peer has one left. This
    /// node's own posts are never limited.
    pub(crate) fn take(&mut self, source: Source, tip: u32) -> bool {
        let Source::Peer(peer) = source else {
            return true;
        };
        if self.tip != tip {
            self.tip = tip;
            self.peers.clear();
        }
        if self.peers.spent(&peer, UNCHECKED_VIEW_BUDGET_PER_PEER) {
            return false;
        }
        self.peers.add(peer);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(last: u8) -> Source {
        Source::Peer(IpAddr::from([10, 0, 0, last]))
    }

    #[test]
    fn a_peer_has_its_share_of_the_tip_and_a_new_tip_starts_again() {
        let mut checks = OffNonceChecks::default();
        for _ in 0..OFF_NONCE_CHECK_BUDGET_PER_PEER {
            assert!(checks.take(peer(1), 7));
        }
        assert!(!checks.take(peer(1), 7));
        assert!(checks.take(peer(2), 7), "another peer's share is its own");
        assert!(checks.take(peer(1), 8), "a new tip");
    }

    #[test]
    fn the_tip_has_a_bound_for_all_sources() {
        let mut checks = OffNonceChecks::default();
        for _ in 0..OFF_NONCE_CHECK_BUDGET {
            assert!(checks.take(Source::Local, 3));
        }
        assert!(!checks.take(Source::Local, 3));
        assert!(!checks.take(peer(9), 3));
    }

    #[test]
    fn a_peer_has_its_share_of_views_at_a_tip_and_this_node_has_no_bound() {
        let mut views = UncheckedViews::default();
        for _ in 0..UNCHECKED_VIEW_BUDGET_PER_PEER {
            assert!(views.take(peer(1), 5));
        }
        assert!(!views.take(peer(1), 5));
        assert!(views.take(peer(2), 5), "another peer's share is its own");
        assert!(views.take(Source::Local, 5));
        assert!(views.take(peer(1), 6), "a new tip");
    }

    fn v6(block: u16, host: u16) -> IpAddr {
        IpAddr::from([0x2001, 0xdb8, 0, block, 0, 0, 0, host])
    }

    #[test]
    fn the_addresses_of_one_ipv6_64_share_a_count_and_other_blocks_do_not() {
        let mut counts = PeerCounts::default();
        counts.add(v6(1, 1));
        counts.add(v6(1, 2));
        assert!(counts.spent(&v6(1, 3), 2), "a third address of the /64");
        assert!(counts.spent(&v6(1, 1), 2));
        assert!(!counts.spent(&v6(2, 1), 1), "another /64");
        assert_eq!(counts.0.len(), 1);
    }

    #[test]
    fn ipv4_addresses_are_counted_one_by_one_and_a_mapped_address_as_its_ipv4() {
        let mut counts = PeerCounts::default();
        let a = IpAddr::from([192, 0, 2, 1]);
        counts.add(a);
        assert!(counts.spent(&a, 1));
        assert!(!counts.spent(&IpAddr::from([192, 0, 2, 2]), 1));
        let mapped = IpAddr::V6(std::net::Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped());
        assert!(counts.spent(&mapped, 1));
    }

    #[test]
    fn the_budgets_of_the_tip_count_a_64_as_one_peer() {
        let mut checks = OffNonceChecks::default();
        for n in 0..OFF_NONCE_CHECK_BUDGET_PER_PEER as u16 {
            assert!(checks.take(Source::Peer(v6(1, n)), 7));
        }
        assert!(!checks.take(Source::Peer(v6(1, 999)), 7));
        assert!(checks.take(Source::Peer(v6(2, 1)), 7));
        let mut views = UncheckedViews::default();
        for n in 0..UNCHECKED_VIEW_BUDGET_PER_PEER as u16 {
            assert!(views.take(Source::Peer(v6(1, n)), 5));
        }
        assert!(!views.take(Source::Peer(v6(1, 999)), 5));
        assert!(views.take(Source::Peer(v6(2, 1)), 5));
    }

    #[test]
    fn the_peers_kept_are_bounded() {
        let mut counts = PeerCounts::default();
        for n in 0..PEERS_KEPT as u32 {
            counts.add(IpAddr::from(n.to_be_bytes()));
        }
        let beyond = IpAddr::from([255, 255, 255, 255]);
        assert!(counts.spent(&beyond, 1));
        counts.add(beyond);
        assert_eq!(counts.0.len(), PEERS_KEPT);
    }
}
