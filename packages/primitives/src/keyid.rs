//! Key ids and node ids: the tagged SHA-256 of a public key's scheme byte and bytes
//! (`heartwood/key-id/v1` and `heartwood/node-id/v1`).

use crate::domain::{DomainTag, tagged_hash};
use crate::sig::SchemeId;

/// A key id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId(pub [u8; 32]);

impl KeyId {
    /// The id of the key `key` of `scheme`: the scheme's wire byte is part of the hash, so the
    /// same bytes under another scheme are another key.
    pub fn of(scheme: SchemeId, key: &[u8]) -> KeyId {
        KeyId(tagged_hash(
            DomainTag::KeyId,
            &[&[scheme.wire_value()], key],
        ))
    }
}

/// A node id: the same hash under another tag, so that a node's identity cannot be confused with
/// the key id of the same key.
pub fn node_id(scheme: SchemeId, node_key: &[u8]) -> [u8; 32] {
    tagged_hash(DomainTag::NodeId, &[&[scheme.wire_value()], node_key])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;
    use crate::test_support::example_key;

    #[test]
    fn key_id_and_node_id_of_the_example_key_are_the_specified_ones() {
        let key = example_key("alice");
        assert_eq!(
            hex::encode(&key.key_id().0),
            "fdd8a2856015d81b281ad3d413cc17b495756a22c2644ff89bd43b654957c3fa"
        );
        let node = node_id(key.scheme(), key.as_bytes());
        assert_eq!(
            hex::encode(&node),
            "d3ccd06b5ab6a46faf27f746eda8af0f36ddefe0a01c1aeb514901dc7b0b0665"
        );
        assert_ne!(node, key.key_id().0);
    }
}
