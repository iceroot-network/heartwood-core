//! One node id, one peer: the acceptance of peers, with the id each peer's handshake proved bound
//! to it in the repository (`PeerRepository::identify`), so that a key behind many addresses is
//! one peer and not as many.

use std::net::IpAddr;
use std::sync::Arc;

use heartwood_p2p::seams::{PeerAcceptor, VerifiedKeys};
use heartwood_p2p::tls::NodeId;
use heartwood_p2p::{AcceptOptions, PeerRepository};
use heartwood_p2p_wire::replies::PeerAddress;

use super::services::proven_node_id;

/// An acceptor that, after each acceptance, binds the node id the address's handshake verified to
/// the peer held at the address. An address with no verified key (a peer reached over plain
/// transport) or no stored peer (an acceptance that stored none) is left as it is; a peer held at
/// another address under the same id is replaced by the repository, and nothing is evicted.
pub struct IdentifyingAcceptor<A> {
    inner: Arc<A>,
    repository: Arc<PeerRepository>,
    keys: Arc<dyn VerifiedKeys>,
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
        }
    }

    fn identify(&self, ip: IpAddr) {
        if let Some(id) = proven_node_id(self.keys.as_ref(), ip) {
            self.repository.identify(ip, NodeId(id));
        }
    }
}

impl<A: PeerAcceptor> PeerAcceptor for IdentifyingAcceptor<A> {
    fn validate_peer_ip(&self, peer: &mut PeerAddress, options: AcceptOptions) -> bool {
        self.inner.validate_peer_ip(peer, options)
    }

    async fn validate_and_accept(&self, peer: PeerAddress, options: AcceptOptions) {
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
}
