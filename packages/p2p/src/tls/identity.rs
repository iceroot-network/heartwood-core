//! A node's identity: its ML-DSA-65 key and the id that names it.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use heartwood_primitives::mldsa::{AnyPublicKey, MlDsaSeed};
use rustls::pki_types::CertificateDer;
use rustls::sign::CertifiedKey;

use super::keys::{Role, TlsSigningKey, spki_of};
use crate::seed::SeedRef;

pub use crate::node_id::NodeId;

/// Something that holds the seed of an ML-DSA-65 key for as long as a connection may need it: the
/// node key file's key, or any other seed. The secret stays inside its holder and is wiped there.
pub trait SeedSource: Send + Sync + 'static {
    /// The seed, lent for as long as the returned value lives: a holder that keeps the bytes in
    /// memory of its own lends a copy that is wiped when it is dropped.
    fn seed(&self) -> SeedRef<'_>;
}

impl SeedSource for MlDsaSeed {
    fn seed(&self) -> SeedRef<'_> {
        SeedRef::Borrowed(self)
    }
}

#[cfg(feature = "node")]
impl SeedSource for crate::identity::NodeKey {
    fn seed(&self) -> SeedRef<'_> {
        crate::identity::NodeKey::seed(self)
    }
}

/// The key a node presents on its connections, with what the TLS stack needs of it. One identity
/// serves every connection of the node.
#[derive(Debug, Clone)]
pub struct NodeIdentity {
    signatures: Arc<AtomicU64>,
    as_server: Arc<CertifiedKey>,
    as_client: Arc<CertifiedKey>,
    public: AnyPublicKey,
    node_id: NodeId,
}

impl NodeIdentity {
    /// The identity of the key whose seed `source` holds.
    pub fn new(source: Arc<dyn SeedSource>) -> NodeIdentity {
        let signatures = Arc::new(AtomicU64::new(0));
        let public = source.seed().public_key();
        let node_id = NodeId::of(&public);
        let certified = |role| {
            let key =
                TlsSigningKey::counting(source.clone(), role, public.clone(), signatures.clone());
            let spki = CertificateDer::from(spki_of(&public));
            Arc::new(CertifiedKey::new(vec![spki], Arc::new(key)))
        };
        NodeIdentity {
            as_server: certified(Role::Server),
            as_client: certified(Role::Client),
            signatures,
            public,
            node_id,
        }
    }

    /// The identity of the node key file in `config_dir` (`node-key.json`), read as the relay reads
    /// it: refused when it is a link or when its group or others have any permission, and read
    /// through the descriptor that was checked.
    #[cfg(feature = "node")]
    pub fn load(
        config_dir: &std::path::Path,
    ) -> Result<NodeIdentity, crate::identity::NodeKeyError> {
        let key = crate::identity::load(config_dir)?;
        Ok(NodeIdentity::new(Arc::new(key)))
    }

    /// The node's id.
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// The node key's public key.
    pub fn public_key(&self) -> &AnyPublicKey {
        &self.public
    }

    /// The number of CertificateVerify signatures this identity has made since it was built.
    pub fn signatures_made(&self) -> u64 {
        self.signatures.load(Ordering::Relaxed)
    }

    /// The key as the TLS stack holds it for `role`: the same raw public key, and a signer that
    /// signs that role's CertificateVerify input only. For the tests that build misbuilt peers
    /// by hand; a node builds its configurations with [`super::TlsProfile`].
    #[doc(hidden)]
    pub fn certified_key(&self, role: Role) -> Arc<CertifiedKey> {
        match role {
            Role::Server => self.as_server.clone(),
            Role::Client => self.as_client.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    #[test]
    fn the_identity_of_a_seed_has_the_id_of_its_key() {
        let seed = MlDsaSeed::from_bytes(Zeroizing::new([0x11; 32]));
        let key = seed.public_key();
        let identity = NodeIdentity::new(Arc::new(seed));
        assert_eq!(identity.node_id(), NodeId::of(&key));
        let other = NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([0x12; 32]))));
        assert_ne!(other.node_id(), identity.node_id());
    }
}
