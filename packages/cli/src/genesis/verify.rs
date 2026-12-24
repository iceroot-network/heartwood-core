//! `genesis verify`: rebuild the genesis from the published inputs and compare it with the
//! published files, byte for byte and hash for hash, and judge the same policy again.
//!
//! A genesis whose bytes match but whose inputs break the profile does not verify, and neither
//! does a published file (the genesis file, its manifest, the pinned `network.json`) that is not
//! what the rebuild writes.

use std::path::Path;

use heartwood_crypto::blocks::{BuiltBlock, decode_genesis_block};
use heartwood_crypto::genesis::distribution;
use heartwood_crypto::genesis::{GenesisManifest, GenesisOutput, ManifestEntry};
use heartwood_primitives::hex;
use serde_json::Value;

use super::GenesisCliError;
use super::assemble::{
    full_manifest, genesis_document, genesis_inputs, pinned_network, read_inputs,
};
use super::files::{check_format, hex32, parse_json, read_text, text_member};

#[cfg(test)]
mod tests;

/// What `genesis verify` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The genesis hash.
    pub genesis_hash: String,
    /// The ceremony id.
    pub ceremony_id: String,
    /// The number of transactions in the block.
    pub transactions: u32,
}

fn differs(what: &str) -> GenesisCliError {
    GenesisCliError::Differs {
        what: what.to_owned(),
    }
}

fn entries(value: &Value, key: &str, file: &str) -> Result<Vec<ManifestEntry>, GenesisCliError> {
    let mut entries = Vec::new();
    let items = value
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| GenesisCliError::input(file, format!("{key}: a list")))?;
    for item in items {
        let name = text_member(item, "name", file)?;
        let digest = hex32(text_member(item, "sha256", file)?, "sha256", file)?;
        entries.push(ManifestEntry::new(name, &digest));
    }
    Ok(entries)
}

fn read_manifest(text: &str, file: &str) -> Result<GenesisManifest, GenesisCliError> {
    let value = parse_json(text, file)?;
    check_format(&value, heartwood_crypto::genesis::manifest::FORMAT, file)?;
    let nonce = text_member(&value, "ceremonyNonce", file)?;
    Ok(GenesisManifest {
        ceremony_nonce: hex32(nonce, "ceremonyNonce", file)?,
        inputs: entries(&value, "inputs", file)?,
        builder_commit: text_member(&value, "builderCommit", file)?.to_owned(),
        outputs: entries(&value, "outputs", file)?,
    })
}

/// The published genesis as the builder's value: the block of `genesisBlock.json`, its hash and
/// ceremony id, and the manifest without the file entries the command adds.
fn published_output(
    genesis_text: &str,
    manifest: &GenesisManifest,
) -> Result<GenesisOutput, GenesisCliError> {
    let file = "genesisBlock.json";
    let value = parse_json(genesis_text, file)?;
    let text = |key: &str| text_member(&value, key, file);
    let bytes = hex::decode(text("block")?)
        .map_err(|_| GenesisCliError::input(file, "block: hexadecimal digits"))?;
    let listed = |version: u8, _height: u32| version == 1;
    let (header, id) = {
        let block = decode_genesis_block(&bytes, listed)
            .map_err(|error| GenesisCliError::input(file, error.code().to_owned()))?;
        (block.header, block.id)
    };
    let genesis_hash = hex32(text("id")?, "id", file)?;
    let ceremony_id = hex32(text("ceremonyId")?, "ceremonyId", file)?;
    let mut core = manifest.clone();
    core.inputs.retain(|entry| !entry.name.starts_with("file/"));
    core.outputs
        .retain(|entry| !entry.name.starts_with("file/"));
    Ok(GenesisOutput {
        block: BuiltBlock { header, id, bytes },
        genesis_hash,
        ceremony_id,
        manifest: core,
    })
}

/// `genesis verify`: the genesis in `genesis_dir` (`genesisBlock.json`, `genesis-manifest.json`,
/// `network.json`) against a rebuild from the inputs in `inputs_dir`.
pub fn verify(inputs_dir: &Path, genesis_dir: &Path) -> Result<Verified, GenesisCliError> {
    let published = read_inputs(inputs_dir)?;
    let inputs = genesis_inputs(&published)?;
    let genesis_text = read_text(&genesis_dir.join("genesisBlock.json"))?;
    let manifest_text = read_text(&genesis_dir.join("genesis-manifest.json"))?;
    let network_text = read_text(&genesis_dir.join("network.json"))?;
    let stated = read_manifest(&manifest_text, "genesis-manifest.json")?;
    let output = published_output(&genesis_text, &stated)?;
    distribution::verify_distribution(&output, &inputs, &published.plan, &published.fixture)?;
    // The published block equals the rebuild (verified above), so the files the rebuild would write
    // are written from it.
    if genesis_document(&inputs, &output, &published)? != genesis_text {
        return Err(differs("genesisBlock.json"));
    }
    if pinned_network(&inputs, output.genesis_hash)? != network_text {
        return Err(differs("network.json"));
    }
    let mut full = full_manifest(&output, &published, &genesis_text, &network_text);
    // Compare both lists in order, including every file entry in its original list.
    if !full.same_as(&stated) {
        let missing = published
            .texts
            .iter()
            .map(|(name, _)| name.as_str())
            .find(|name| !stated.inputs.iter().any(|entry| entry.name == *name));
        return Err(differs(
            missing.unwrap_or("the hashes of the files in the manifest"),
        ));
    }
    // The manifest file is what the rebuild writes, member for member and byte for byte; the
    // builder's own commit is the one thing it does not fix.
    full.builder_commit.clone_from(&stated.builder_commit);
    if full.to_json()? != manifest_text {
        return Err(differs("genesis-manifest.json"));
    }
    Ok(Verified {
        genesis_hash: hex::encode(&output.genesis_hash),
        ceremony_id: hex::encode(&output.ceremony_id),
        transactions: output.block.header.number_of_transactions,
    })
}
