//! The manifest: every input of a build with its SHA-256, the builder's commit and every output
//! hash (`genesis.md`, Reproducibility).
//!
//! The build fills the entries it can compute from its inputs: the network without its pinned hash,
//! the milestones (their heights and fingerprints), the profile (the seed fixture of a development
//! network, or the distribution), the ceremony nonce, each signed request and the exclusion list.
//! A caller that holds the files adds the SHA-256 of their texts as further entries and sets the
//! builder's commit. The manifest is a value: [`GenesisManifest::to_json`] writes it beside the
//! genesis files.

use heartwood_primitives::hash::{sha256, sha256_concat};
use heartwood_primitives::hex;
use serde_json::{Map, Value, json};

use super::{GenesisError, GenesisInputs, GenesisProfile, KeyExclusionList};
use crate::blocks::BuiltBlock;
use crate::managers::config::Milestones;

/// The `format` member of the manifest's JSON.
pub const FORMAT: &str = "heartwood-genesis-manifest/1";

/// One file or value of the manifest and its SHA-256, in lowercase hexadecimal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    /// What it is: `profile`, `milestones`, `distribution`, `ceremony-nonce`, a request file's name.
    pub name: String,
    /// Its SHA-256.
    pub sha256: String,
}

impl ManifestEntry {
    /// The entry `name` for the SHA-256 `digest`.
    pub fn new(name: impl Into<String>, digest: &[u8; 32]) -> ManifestEntry {
        ManifestEntry {
            name: name.into(),
            sha256: hex::encode(digest),
        }
    }
}

/// The manifest of a build.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GenesisManifest {
    /// The ceremony nonce, which the manifest records in the clear (it is public once fixed).
    pub ceremony_nonce: [u8; 32],
    /// Every input, in a fixed order.
    pub inputs: Vec<ManifestEntry>,
    /// The commit of the builder.
    pub builder_commit: String,
    /// Every output: the block's hash, the ceremony id, the files' hashes.
    pub outputs: Vec<ManifestEntry>,
}

impl GenesisManifest {
    /// Whether the nonce, the inputs and the outputs equal `other`'s. The builder's commit is not
    /// compared: another builder, at another commit, may rebuild the same block.
    pub fn same_as(&self, other: &GenesisManifest) -> bool {
        self.ceremony_nonce == other.ceremony_nonce
            && self.inputs == other.inputs
            && self.outputs == other.outputs
    }

    /// The manifest as the JSON text that is written beside the genesis files.
    pub fn to_json(&self) -> Result<String, GenesisError> {
        let entries = |list: &[ManifestEntry]| -> Vec<Value> {
            list.iter()
                .map(|entry| json!({"name": entry.name, "sha256": entry.sha256}))
                .collect()
        };
        let mut document = Map::new();
        document.insert("format".into(), json!(FORMAT));
        document.insert(
            "ceremonyNonce".into(),
            json!(hex::encode(&self.ceremony_nonce)),
        );
        document.insert("builderCommit".into(), json!(self.builder_commit));
        document.insert("inputs".into(), Value::Array(entries(&self.inputs)));
        document.insert("outputs".into(), Value::Array(entries(&self.outputs)));
        let mut text = serde_json::to_string_pretty(&Value::Object(document))
            .map_err(|error| GenesisError::refused("bad_value", error.to_string()))?;
        text.push('\n');
        Ok(text)
    }
}

/// The manifest of the build of `inputs` that made `block` under `ceremony`.
pub(crate) fn of_build(
    inputs: &GenesisInputs,
    ceremony: &[u8; 32],
    block: &BuiltBlock,
) -> GenesisManifest {
    let mut entries = Vec::new();
    // The pinned hash is a result of the build, not an input of it.
    let mut network = inputs.network.clone();
    network.genesis_hash = None;
    entries.push(ManifestEntry::new(
        "network",
        &sha256(network.to_json().to_string().as_bytes()),
    ));
    entries.push(ManifestEntry::new(
        "milestones",
        &milestones_digest(&inputs.milestones),
    ));
    match &inputs.profile {
        GenesisProfile::Devnet(spec) => {
            entries.push(ManifestEntry::new("devnet-seeds", &spec.seeds.digest()));
        }
        GenesisProfile::Distribution(spec) => {
            entries.push(ManifestEntry::new(
                "distribution",
                &distribution_digest(spec),
            ));
        }
    }
    entries.push(ManifestEntry::new(
        "ceremony-nonce",
        &sha256(&inputs.ceremony_nonce),
    ));
    let requests = [
        (
            "pool-conversion",
            inputs
                .pool_conversions
                .iter()
                .map(|t| &t.0)
                .collect::<Vec<_>>(),
        ),
        ("name", inputs.names.iter().map(|t| &t.0).collect()),
        (
            "validator-request",
            inputs.validator_requests.iter().map(|r| &r.0.0).collect(),
        ),
    ];
    for (kind, list) in requests {
        for (index, bytes) in list.into_iter().enumerate() {
            entries.push(ManifestEntry::new(
                format!("{kind}/{index}"),
                &sha256(bytes),
            ));
        }
    }
    if let Some(list) = &inputs.excluded_keys {
        entries.push(ManifestEntry::new(
            "exclusion-list",
            &exclusion_digest(list),
        ));
    }
    let outputs = vec![
        ManifestEntry::new("genesis-hash", block.id.as_bytes()),
        ManifestEntry::new("ceremony-id", ceremony),
        ManifestEntry::new("block-sha256", &sha256(&block.bytes)),
        ManifestEntry::new("payload-root", &block.header.payload_root),
        ManifestEntry::new("witness-root", &block.header.witness_root),
    ];
    GenesisManifest {
        ceremony_nonce: inputs.ceremony_nonce,
        inputs: entries,
        builder_commit: String::new(),
        outputs,
    }
}

/// SHA-256 over the height and fingerprint of each milestone entry: the consensus keys of the file.
/// The network-scope keys (the version floors, the protocol version) are not covered; a caller that
/// holds the file's text adds its hash as an entry of its own. This is the value of the manifest's
/// `milestones` entry, so a node holding the manifest can compare it with the file it loaded.
pub fn milestones_digest(milestones: &Milestones) -> [u8; 32] {
    milestones_prefix_digest(milestones, milestones.entries().len())
}

/// [`milestones_digest`] of the first `count` entries of the file: what the manifest of a chain
/// records before a release appended the entries after them.
pub fn milestones_prefix_digest(milestones: &Milestones, count: usize) -> [u8; 32] {
    let entries = milestones.entries().iter().take(count);
    let heights: Vec<[u8; 4]> = entries
        .clone()
        .map(|entry| entry.height.to_le_bytes())
        .collect();
    let mut parts: Vec<&[u8]> = Vec::new();
    for (entry, height) in entries.zip(&heights) {
        parts.push(height);
        parts.push(&entry.fingerprint);
    }
    sha256_concat(parts)
}

/// A count as four little-endian bytes, saturating at `u32::MAX`.
fn count_le(count: usize) -> [u8; 4] {
    u32::try_from(count).unwrap_or(u32::MAX).to_le_bytes()
}

/// The length of a name in a digest preimage: one byte below 255, and 255 followed by the length
/// as four bytes for 255 and more, so that no two different lists of names have one preimage.
pub(super) fn put_length(bytes: &mut Vec<u8>, length: usize) {
    match u8::try_from(length) {
        Ok(short) if short < u8::MAX => bytes.push(short),
        _ => {
            bytes.push(u8::MAX);
            bytes.extend_from_slice(&count_le(length));
        }
    }
}

fn distribution_digest(spec: &super::DistributionSpec) -> [u8; 32] {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&count_le(spec.pools.len()));
    for pool in &spec.pools {
        put_length(&mut bytes, pool.name.len());
        bytes.extend_from_slice(pool.name.as_bytes());
        bytes.extend_from_slice(&pool.account);
        bytes.extend_from_slice(&pool.amount.to_le_bytes());
    }
    bytes.extend_from_slice(&count_le(spec.lines.len()));
    for line in &spec.lines {
        bytes.extend_from_slice(&line.recipient);
        bytes.extend_from_slice(&line.amount.to_le_bytes());
    }
    sha256(&bytes)
}

fn exclusion_digest(list: &KeyExclusionList) -> [u8; 32] {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&count_le(list.key_ids.len()));
    for id in &list.key_ids {
        bytes.extend_from_slice(id);
    }
    bytes.extend_from_slice(&count_le(list.addresses.len()));
    for address in &list.addresses {
        bytes.extend_from_slice(address);
    }
    sha256(&bytes)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_length_of_255_or_more_is_not_confused_with_a_shorter_one() {
        let mut short = Vec::new();
        super::put_length(&mut short, 254);
        assert_eq!(short, [254]);
        let mut at_edge = Vec::new();
        super::put_length(&mut at_edge, 255);
        assert_eq!(at_edge, [255, 255, 0, 0, 0]);
        let mut long = Vec::new();
        super::put_length(&mut long, 300);
        assert_eq!(long, [255, 44, 1, 0, 0]);
    }

    use super::*;

    #[test]
    fn the_json_names_every_part_and_ends_with_a_newline() {
        let manifest = GenesisManifest {
            ceremony_nonce: [7; 32],
            inputs: vec![ManifestEntry::new("network", &[1; 32])],
            builder_commit: "abc".into(),
            outputs: vec![ManifestEntry::new("genesis-hash", &[2; 32])],
        };
        let text = manifest.to_json().expect("json");
        assert!(text.ends_with("}\n"));
        let value: Value = serde_json::from_str(&text).expect("valid json");
        assert_eq!(value["format"], FORMAT);
        assert_eq!(value["ceremonyNonce"], "07".repeat(32));
        assert_eq!(value["builderCommit"], "abc");
        assert_eq!(value["inputs"][0]["name"], "network");
        assert_eq!(value["outputs"][0]["sha256"], "02".repeat(32));
    }

    #[test]
    fn two_manifests_are_the_same_whatever_commit_wrote_them() {
        let mut one = GenesisManifest::default();
        let mut two = GenesisManifest::default();
        one.builder_commit = "a".into();
        two.builder_commit = "b".into();
        assert!(one.same_as(&two));
        two.outputs.push(ManifestEntry::new("x", &[0; 32]));
        assert!(!one.same_as(&two));
    }
}
