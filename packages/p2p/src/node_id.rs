//! A node's id: the hash of the one ML-DSA-65 key it is authenticated by (`docs/spec/wire.md`,
//! "Node identity").
//!
//! The id lives apart from the TLS module so that the parts of the crate that only name nodes
//! (seed entries, the peer repository, the hello check) need no TLS.

use std::fmt;

use heartwood_primitives::domain::{DomainTag, tagged_hash};
use heartwood_primitives::hex;
use heartwood_primitives::mldsa::AnyPublicKey;

/// A node's id: `TH("heartwood/node-id/v1", u8 scheme || node key)`, where `TH` is the repository's
/// tagged hash, the scheme byte is the key's scheme (ML-DSA-65) and the key is its 1,952 raw
/// bytes. No certificate authority names a node: the key does.
///
/// Provisional: the tag text and this construction are final only when the stage that freezes the
/// tag registry says so; until then a change to either changes every node id.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(pub [u8; 32]);

impl NodeId {
    /// The id of the node key `key`.
    pub fn of(key: &AnyPublicKey) -> NodeId {
        NodeId(tagged_hash(
            DomainTag::NodeId,
            &[&[key.scheme().wire_value()], key.as_bytes()],
        ))
    }

    /// The id written as 64 lowercase hexadecimal digits.
    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }

    /// The id in `text`: 64 lowercase hexadecimal digits, the form [`NodeId::to_hex`] writes and
    /// the only form there is, so that one id is never two strings.
    pub fn from_hex(text: &str) -> Option<NodeId> {
        if text.len() != 64 || text.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return None;
        }
        let bytes = hex::decode(text).ok()?;
        <[u8; 32]>::try_from(bytes.as_slice()).ok().map(NodeId)
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({})", self.to_hex())
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_primitives::hash::sha256;
    use heartwood_primitives::mldsa::MlDsaSeed;
    use heartwood_primitives::sig::SchemeId;
    use zeroize::Zeroizing;

    /// The specification's example key for `label`: the first 1,952 bytes of
    /// `SHA-256(seed || u32(0)) || SHA-256(seed || u32(1)) || ...`, `seed = "spec-example/key/" ||
    /// label` (`docs/spec/primitives.md`). Nobody holds a secret key for it.
    fn example_key(label: &str) -> AnyPublicKey {
        let seed = format!("spec-example/key/{label}");
        let mut key = Vec::new();
        let mut counter = 0u32;
        while key.len() < 1952 {
            let mut input = seed.clone().into_bytes();
            input.extend_from_slice(&counter.to_le_bytes());
            key.extend_from_slice(&sha256(&input));
            counter += 1;
        }
        key.truncate(1952);
        AnyPublicKey::from_bytes(SchemeId::MlDsa65, &key).expect("a 1,952-byte key")
    }

    #[test]
    fn the_node_id_is_the_tagged_hash_of_the_scheme_byte_and_the_key() {
        let seed = MlDsaSeed::from_bytes(Zeroizing::new([0x11; 32]));
        let key = seed.public_key();
        let tag = b"heartwood/node-id/v1";
        let mut preimage = vec![u8::try_from(tag.len()).unwrap_or(0)];
        preimage.extend_from_slice(tag);
        preimage.push(key.scheme().wire_value());
        preimage.extend_from_slice(key.as_bytes());
        assert_eq!(NodeId::of(&key), NodeId(sha256(&preimage)));
        let other = MlDsaSeed::from_bytes(Zeroizing::new([0x12; 32])).public_key();
        assert_ne!(NodeId::of(&other), NodeId::of(&key));
    }

    #[test]
    fn the_node_id_of_the_specifications_example_key_is_the_stated_one() {
        let spec = include_str!("../../../docs/spec/wire.md");
        let block = spec
            .split("```example node_identity\n")
            .nth(1)
            .and_then(|rest| rest.split("\n```").next())
            .expect("the example block");
        let stated = block
            .lines()
            .find_map(|line| line.strip_prefix("node_id = "))
            .expect("the node id");
        assert_eq!(NodeId::of(&example_key("alice")).to_hex(), stated);
    }

    /// The node ids of the recorded `address_from_key` vectors (class I01): the independent
    /// reference's node id of each public key.
    #[test]
    fn the_node_id_equals_the_reference_on_every_recorded_key() {
        let records = include_str!("../../../vectors/id/I01.jsonl");
        let mut checked = 0;
        for line in records.lines() {
            let record: serde_json::Value = serde_json::from_str(line).expect("a record");
            if record["op"] != "address_from_key" {
                continue;
            }
            let key =
                hex::decode(record["input"]["public_key"].as_str().expect("a key")).expect("hex");
            let key = AnyPublicKey::from_bytes(SchemeId::MlDsa65, &key).expect("a 1,952-byte key");
            let stated = record["output"]["node_id"].as_str().expect("a node id");
            assert_eq!(NodeId::of(&key).to_hex(), stated);
            checked += 1;
        }
        assert!(checked >= 30, "{checked} records");
    }

    #[test]
    fn a_node_id_reads_back_from_its_hex_and_nothing_else() {
        let id = NodeId([0xab; 32]);
        assert_eq!(NodeId::from_hex(&id.to_hex()), Some(id));
        assert_eq!(id.to_string(), id.to_hex());
        assert_eq!(NodeId::from_hex(&"AB".repeat(32)), None);
        assert_eq!(NodeId::from_hex(&"ab".repeat(31)), None);
        assert_eq!(NodeId::from_hex(&"zz".repeat(32)), None);
        assert_eq!(NodeId::from_hex(""), None);
    }
}
