//! One node id, one peer: the acceptance of peers, with the id each peer's handshake proved bound
//! to it in the repository (`PeerRepository::identify`), so that a key behind many addresses is
//! one peer and not as many.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use heartwood_p2p::seams::{PeerAcceptor, VerifiedKeys};
use heartwood_p2p::tls::NodeId;
use heartwood_p2p::{AcceptOptions, PeerRepository};
use heartwood_p2p_wire::replies::PeerAddress;

use super::services::proven_node_id;

/// An acceptor that, after each acceptance, binds the node id the address's handshake verified to
/// the peer held at the address. An address with no verified key (a peer reached over plain
/// transport) or no stored peer (an acceptance that stored none) is left as it is; a peer held at
/// another address under the same id is replaced by the repository, and nothing is evicted. An
/// address whose handshake proved the node's own id is the node itself (behind an address on none
/// of its interfaces, such as a NAT's outside address): its peer is forgotten, and the address is
/// never taken as a peer again while the node runs.
pub struct IdentifyingAcceptor<A> {
    inner: Arc<A>,
    repository: Arc<PeerRepository>,
    keys: Arc<dyn VerifiedKeys>,
    own: Option<NodeId>,
    itself: Mutex<HashSet<IpAddr>>,
}

impl<A> IdentifyingAcceptor<A> {
    /// `inner`, binding ids from `keys` into `repository`.
    pub fn new(
        inner: Arc<A>,
        repository: Arc<PeerRepository>,
        keys: Arc<dyn VerifiedKeys>,
    ) -> IdentifyingAcceptor<A> {
        IdentifyingAcceptor {
            inner,
            repository,
            keys,
            own: None,
            itself: Mutex::new(HashSet::new()),
        }
    }

    /// The acceptor, knowing the node's own id `own`.
    pub fn with_own_id(mut self, own: NodeId) -> IdentifyingAcceptor<A> {
        self.own = Some(own);
        self
    }

    fn identify(&self, ip: IpAddr) {
        let Some(id) = proven_node_id(self.keys.as_ref(), ip).map(NodeId) else {
            return;
        };
        if self.own == Some(id) {
            let mut itself = self.itself.lock().unwrap_or_else(PoisonError::into_inner);
            itself.insert(ip.to_canonical());
            drop(itself);
            self.repository.forget(ip);
        } else {
            self.repository.identify(ip, id);
        }
    }

    /// Whether `ip` is an address whose handshake proved the node's own id.
    fn is_itself(&self, ip: &str) -> bool {
        let itself = self.itself.lock().unwrap_or_else(PoisonError::into_inner);
        ip.parse::<IpAddr>()
            .is_ok_and(|ip| itself.contains(&ip.to_canonical()))
    }
}

impl<A: PeerAcceptor> PeerAcceptor for IdentifyingAcceptor<A> {
    fn validate_peer_ip(&self, peer: &mut PeerAddress, options: AcceptOptions) -> bool {
        !self.is_itself(&peer.ip) && self.inner.validate_peer_ip(peer, options)
    }

    async fn validate_and_accept(&self, peer: PeerAddress, options: AcceptOptions) {
        if self.is_itself(&peer.ip) {
            return;
        }
        let ip = peer.ip.parse::<IpAddr>();
        self.inner.validate_and_accept(peer, options).await;
        if let Ok(ip) = ip {
            self.identify(ip);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_p2p::tls::{PeerKey, PeerKeys, Standing};
    use heartwood_p2p::{Peer, SharedPeer};

    /// An acceptor that stores the peer it is asked to accept, as the processor does.
    struct Storing(Arc<PeerRepository>);

    impl PeerAcceptor for Storing {
        fn validate_peer_ip(&self, _peer: &mut PeerAddress, _options: AcceptOptions) -> bool {
            true
        }
        async fn validate_and_accept(&self, peer: PeerAddress, _options: AcceptOptions) {
            let ip = peer.ip.parse().unwrap();
            self.0.set(SharedPeer::new(Peer::new(ip, peer.port)));
        }
    }

    fn address(n: u8) -> PeerAddress {
        PeerAddress {
            ip: format!("203.0.113.{n}"),
            port: 27668,
        }
    }

    fn key(id: u8) -> PeerKey {
        PeerKey {
            node_id: NodeId([id; 32]),
            standing: Standing::KeyVerified,
            inbound: true,
        }
    }

    #[tokio::test]
    async fn an_accepted_peer_is_bound_to_the_id_its_handshake_proved_and_one_id_is_one_peer() {
        let repository = Arc::new(PeerRepository::new());
        let keys = Arc::new(PeerKeys::new());
        let acceptor = IdentifyingAcceptor::new(
            Arc::new(Storing(Arc::clone(&repository))),
            Arc::clone(&repository),
            Arc::clone(&keys) as Arc<dyn VerifiedKeys>,
        );
        let (one, two, three) = (address(1), address(2), address(3));
        for (peer, id) in [(&one, 7), (&three, 9)] {
            keys.record(peer.ip.parse().unwrap(), key(id));
        }
        keys.record(two.ip.parse().unwrap(), key(7));
        let ip = |peer: &PeerAddress| peer.ip.parse::<IpAddr>().unwrap();
        acceptor
            .validate_and_accept(one.clone(), AcceptOptions::default())
            .await;
        assert_eq!(repository.node_id_of(ip(&one)), Some(NodeId([7; 32])));
        // The same key from a second address: one peer, the newer address.
        acceptor
            .validate_and_accept(two.clone(), AcceptOptions::default())
            .await;
        assert!(!repository.has(ip(&one)), "the older address is replaced");
        assert!(repository.has(ip(&two)));
        assert_eq!(repository.node_id_of(ip(&two)), Some(NodeId([7; 32])));
        // Another id is another peer, and nothing is evicted.
        acceptor
            .validate_and_accept(three.clone(), AcceptOptions::default())
            .await;
        assert!(repository.has(ip(&two)) && repository.has(ip(&three)));
        // An address whose handshake proved no key stays unbound.
        let plain = address(4);
        acceptor
            .validate_and_accept(plain.clone(), AcceptOptions::default())
            .await;
        assert!(repository.has(ip(&plain)));
        assert_eq!(repository.node_id_of(ip(&plain)), None);
    }

    #[tokio::test]
    async fn an_address_whose_handshake_proved_the_node_s_own_id_is_never_a_peer() {
        let repository = Arc::new(PeerRepository::new());
        let keys = Arc::new(PeerKeys::new());
        let acceptor = IdentifyingAcceptor::new(
            Arc::new(Storing(Arc::clone(&repository))),
            Arc::clone(&repository),
            Arc::clone(&keys) as Arc<dyn VerifiedKeys>,
        )
        .with_own_id(NodeId([5; 32]));
        // The node's outside address, on none of its interfaces, reaches the node itself.
        let (outside, other) = (address(1), address(2));
        keys.record(outside.ip.parse().unwrap(), key(5));
        keys.record(other.ip.parse().unwrap(), key(6));
        let ip = |peer: &PeerAddress| peer.ip.parse::<IpAddr>().unwrap();
        acceptor
            .validate_and_accept(outside.clone(), AcceptOptions::default())
            .await;
        assert!(
            !repository.has(ip(&outside)),
            "the node is not its own peer"
        );
        assert!(repository.get_by_node_id(NodeId([5; 32])).is_none());
        // The address is not taken again, in either form.
        let mut again = outside.clone();
        assert!(!acceptor.validate_peer_ip(&mut again, AcceptOptions::default()));
        let mut mapped = PeerAddress {
            ip: format!("::ffff:{}", outside.ip),
            ..outside.clone()
        };
        assert!(!acceptor.validate_peer_ip(&mut mapped, AcceptOptions::default()));
        acceptor
            .validate_and_accept(outside.clone(), AcceptOptions::default())
            .await;
        assert!(!repository.has(ip(&outside)));
        // Another node is a peer as before.
        acceptor
            .validate_and_accept(other.clone(), AcceptOptions::default())
            .await;
        assert_eq!(repository.node_id_of(ip(&other)), Some(NodeId([6; 32])));
    }
}
