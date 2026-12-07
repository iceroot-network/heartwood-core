//! The chain of a devnet: the genesis the generator writes into `genesis/`, what the devnet reads
//! back from it, and the node keys each node holds.
//!
//! Every key of a development network comes from the public seed fixture, so the generator's
//! `wallets.json` holds, for each genesis validator in the genesis block's order, its address, its
//! consensus seed and its node seed. A devnet reads that file once and gives each node the
//! consensus seeds of the validators it hosts and one node key: the node seed of the first
//! validator it hosts, or, for a relay with no validator, a seed derived from the devnet's seed
//! and the node's number.

use std::fs;
use std::path::Path;

use heartwood_crypto::genesis::devnet::EntrySetting;
use heartwood_kernel::Clock;
use heartwood_primitives::hash::sha256;
use heartwood_primitives::keyid::{KeyId, node_id};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{SchemeId, hex};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::devnet::manifest::{crypto_files, io};
use crate::devnet::{CRYPTO_FILES, NETWORK, Result};
use crate::errors::DevnetError;
use crate::seams::{ChainGenerator, GenerateOptions, Profile};

/// The generator's file of every seed of the chain, in the `genesis/` directory.
pub(crate) const WALLETS: &str = "wallets.json";
/// The generator's record of the build, written beside the `crypto` directory.
pub(crate) const MANIFEST: &str = "genesis-manifest.json";

/// A node key: its seed (64 hexadecimal digits, wiped when dropped), its key id and its node id.
pub(crate) struct NodeKey {
    pub(crate) seed: Zeroizing<String>,
    pub(crate) key_id: KeyId,
    pub(crate) node_id: String,
}

impl NodeKey {
    /// The node key of the seed in `text` (64 hexadecimal digits).
    pub(crate) fn from_seed(text: &str) -> Option<NodeKey> {
        let bytes = Zeroizing::new(hex::decode_array::<32>(text).ok()?);
        Some(NodeKey::from_bytes(bytes))
    }

    fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> NodeKey {
        let seed = Zeroizing::new(hex::encode(bytes.as_slice()));
        let public = MlDsaSeed::from_bytes(bytes).public_key();
        let node_id = hex::encode(&node_id(SchemeId::MlDsa65, public.as_bytes()));
        NodeKey {
            seed,
            key_id: public.key_id(),
            node_id,
        }
    }

    /// The node key of relay `k` that hosts no validator: derived from the devnet's seed text,
    /// so that the same devnet has the same keys on every machine.
    pub(crate) fn derived(devnet_seed: &str, k: u32) -> NodeKey {
        let mut preimage = b"heartwood devnet relay node key\n".to_vec();
        preimage.extend_from_slice(devnet_seed.as_bytes());
        preimage.push(0);
        preimage.extend_from_slice(&k.to_be_bytes());
        NodeKey::from_bytes(Zeroizing::new(sha256(&preimage)))
    }
}

/// A genesis validator of the devnet, with the seeds its node needs.
pub(crate) struct ChainValidator {
    /// The validator's name.
    pub(crate) name: String,
    /// The validator's account address as text.
    pub(crate) address: String,
    /// The consensus seed, 64 hexadecimal digits.
    pub(crate) consensus_seed: Zeroizing<String>,
    /// The node seed, 64 hexadecimal digits.
    pub(crate) node_seed: Zeroizing<String>,
    /// The node id the genesis block registers for the validator, as the generator reports it.
    pub(crate) node_id: String,
}

/// What a devnet reads back from the chain the generator wrote.
pub(crate) struct Chain {
    /// The genesis hash, 64 hexadecimal digits.
    pub(crate) genesis_hash: String,
    /// The network epoch, `YYYY-MM-DDTHH:MM:SSZ`.
    pub(crate) epoch: String,
    /// The four crypto files, in [`CRYPTO_FILES`] order.
    pub(crate) files: Vec<(&'static str, Vec<u8>)>,
    /// The generator's `genesis-manifest.json`, which every node holds beside its `crypto`
    /// directory so that it can compare the milestones it loads with the one the build recorded.
    pub(crate) manifest: Vec<u8>,
    /// The validators in the genesis block's order.
    pub(crate) validators: Vec<ChainValidator>,
}

fn guard(text: impl Into<String>) -> DevnetError {
    DevnetError::Guard(text.into())
}

/// The ceremony nonce of the devnet seed `seed`, 64 hexadecimal digits: the same seed and epoch
/// give the same chain.
pub(crate) fn nonce_of(seed: &str) -> String {
    let mut preimage = b"heartwood devnet ceremony nonce\n".to_vec();
    preimage.extend_from_slice(seed.as_bytes());
    hex::encode(&sha256(&preimage))
}

/// What shapes the chain beyond its seed and epoch: the options of `init` that reach the
/// generator. The devnet records them in its manifest, so a re-stamp or a regeneration makes the
/// same kind of chain. The default is the chain a devnet always had.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Shape {
    /// The fixture validators whose accounts receive the milestones' donations.
    pub(crate) donation_validators: Option<[u32; 2]>,
    /// Whether the chain counts its rounds by slot from its first block.
    pub(crate) rounds_by_slot: bool,
    /// Whether the finality fields are lifted from the first block above the genesis block.
    pub(crate) fields_from: bool,
    /// The extra milestone entries above height 1 (a development option).
    pub(crate) milestone_entries: Vec<EntrySetting>,
}

/// Have the generator write the chain of `seed` with the epoch `epoch` into `genesis`, then read
/// it back. With `force` the files of an earlier chain in the directory are overwritten. `shape`
/// names the donation recipients and the rounds' counting.
pub(crate) fn generate(
    genesis: &Path,
    seed: &str,
    epoch: &str,
    force: bool,
    shape: Shape,
    generator: &dyn ChainGenerator,
    clock: &dyn Clock,
) -> Result<Chain> {
    let options = GenerateOptions {
        network: NETWORK.to_owned(),
        seed: seed.to_owned(),
        epoch: Some(epoch.to_owned()),
        profile: Profile::Devnet,
        hrp: None,
        ceremony_nonce: Some(nonce_of(seed)),
        token: None,
        symbol: None,
        explorer: None,
        out: genesis.to_path_buf(),
        chain_only: true,
        force,
        donation_validators: shape.donation_validators,
        rounds_by_slot: shape.rounds_by_slot,
        fields_from: shape.fields_from,
        milestone_entries: shape.milestone_entries,
    };
    let generated = generator.generate(&options, clock)?;
    let files = crypto_files(&genesis.join("crypto"))?;
    let network = json_of(&files, 0)?;
    let name = text_of(network.get("name")).unwrap_or_default();
    if !heartwood_kernel::is_devnet_network(&name) {
        return Err(guard(format!("the network is named {name:?}, not devnet")));
    }
    let hash = text_of(network.get("genesisHash"));
    let epoch = text_of(network.get("epoch"));
    let (Some(genesis_hash), Some(epoch)) = (hash, epoch) else {
        return Err(guard("the chain has no genesis hash or no epoch"));
    };
    if genesis_hash != generated.genesis_id {
        return Err(guard(format!(
            "network.json pins the genesis hash {genesis_hash}, the generator made {}",
            generated.genesis_id
        )));
    }
    let wallets = genesis.join(WALLETS);
    let validators = read_validators(&wallets, &generated)?;
    let manifest_path = genesis.join(MANIFEST);
    let manifest = fs::read(&manifest_path).map_err(io(&manifest_path))?;
    Ok(Chain {
        genesis_hash,
        epoch,
        files,
        manifest,
        validators,
    })
}

fn text_of(value: Option<&Value>) -> Option<String> {
    value.and_then(Value::as_str).map(str::to_owned)
}

fn json_of(files: &[(&str, Vec<u8>)], index: usize) -> Result<Value> {
    let bytes = files.get(index).map(|(_, bytes)| bytes.as_slice());
    let name = CRYPTO_FILES.get(index).copied().unwrap_or("a crypto file");
    serde_json::from_slice(bytes.unwrap_or_default())
        .map_err(|error| guard(format!("{name} is not JSON: {error}")))
}

/// The validators of `wallets.json`, which must be those the generator reports, in the same
/// order. The node id each node key makes is checked against the file's when the key is used.
fn read_validators(
    wallets: &Path,
    generated: &crate::seams::Generated,
) -> Result<Vec<ChainValidator>> {
    let bytes = Zeroizing::new(fs::read(wallets).map_err(io(wallets))?);
    let document: Value = serde_json::from_slice(&bytes)
        .map_err(|error| guard(format!("{WALLETS} is not JSON: {error}")))?;
    let listed = document.get("validators").and_then(Value::as_array);
    let listed = listed.ok_or_else(|| guard(format!("{WALLETS} has no validators")))?;
    if listed.len() != generated.validators.len() {
        return Err(guard(format!(
            "{WALLETS} lists {} validators, the generator made {}",
            listed.len(),
            generated.validators.len()
        )));
    }
    let mut chain = Vec::with_capacity(listed.len());
    for (entry, made) in listed.iter().zip(&generated.validators) {
        let field = |key: &str| text_of(entry.get(key));
        let secret = |key: &str| field(key).map(Zeroizing::new);
        let (Some(name), Some(address), Some(consensus), Some(node), Some(id)) = (
            field("name"),
            field("address"),
            secret("consensusSeed"),
            secret("nodeSeed"),
            field("nodeId"),
        ) else {
            return Err(guard(format!("a validator of {WALLETS} is incomplete")));
        };
        if name != made.name {
            return Err(guard(format!(
                "{WALLETS} lists {name} where the generator made {}",
                made.name
            )));
        }
        if hex::decode_array::<32>(&consensus).is_err() {
            return Err(guard(format!(
                "the consensus seed of {name} is not 32 bytes"
            )));
        }
        if hex::decode_array::<32>(&node).is_err() {
            return Err(guard(format!("the node seed of {name} is not 32 bytes")));
        }
        chain.push(ChainValidator {
            name,
            address,
            consensus_seed: consensus,
            node_seed: node,
            node_id: id,
        });
    }
    Ok(chain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ceremony_nonce_follows_the_seed_and_nothing_else() {
        let nonce = nonce_of("heartwood-devnet");
        assert_eq!(nonce.len(), 64);
        assert_eq!(nonce, nonce_of("heartwood-devnet"));
        assert_ne!(nonce, nonce_of("another"));
    }

    #[test]
    fn a_relay_without_validators_has_a_key_derived_from_the_seed_and_its_number() {
        let first = NodeKey::derived("heartwood-devnet", 6);
        let again = NodeKey::derived("heartwood-devnet", 6);
        assert_eq!(first.node_id, again.node_id);
        assert_eq!(first.seed.as_str(), again.seed.as_str());
        assert_ne!(
            first.node_id,
            NodeKey::derived("heartwood-devnet", 7).node_id
        );
        assert_ne!(first.node_id, NodeKey::derived("another", 6).node_id);
        // The id is the one the seed's key makes.
        let rebuilt = NodeKey::from_seed(&first.seed).unwrap();
        assert_eq!(rebuilt.node_id, first.node_id);
        assert!(NodeKey::from_seed("00").is_none());
    }
}
