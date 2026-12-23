//! `devnet milestone-append`: the release writer of a development network. It adds one milestone
//! entry, read from a file, to the milestones file of each node it is told to, and to no other
//! file. The loader judges every new file before any is written; a refusal writes nothing. The
//! manifest records, per node, the entries added and the digest of the file the node now runs, so
//! that the start checks and `reset --regenerate` know the node's files. A devnet that never had a
//! release records nothing of the kind, so its manifest and every node file stay as they were.

use std::fs;
use std::path::{Path, PathBuf};

use heartwood_crypto::{Milestones, Network};
use heartwood_primitives::hash::sha256;
use heartwood_primitives::hex;
use serde_json::Value;

use crate::devnet::manifest::{io, write};
use crate::devnet::{Manifest, Release, Result};
use crate::errors::DevnetError;

fn refuse(text: impl Into<String>) -> DevnetError {
    DevnetError::Guard(text.into())
}

/// The entry in `text`: a JSON object with a `height` of 1 or more and the settings of the entry.
fn read_entry(text: &str) -> Result<Value> {
    let entry: Value = serde_json::from_str(text).map_err(|e| refuse(format!("the entry: {e}")))?;
    let height = entry.get("height").and_then(Value::as_u64);
    match (entry.as_object(), height) {
        (Some(_), Some(height)) if height >= 1 => Ok(entry),
        _ => Err(refuse("the entry is an object with a height of 1 or more")),
    }
}

/// Refuse a network that is not a development network, naming it.
pub fn check_development(name: &str) -> Result<()> {
    match heartwood_kernel::is_devnet_network(name) {
        true => Ok(()),
        false => Err(refuse(format!(
            "milestone-append is for a development network: {name:?} is not one"
        ))),
    }
}

/// The milestones file `text` with `entry` after its last entry, in the form the generator writes,
/// judged by the node's loader for `network` (the asset release's rules included).
fn appended(text: &str, entry: &Value, network: &Network) -> Result<String> {
    let mut file: Value = serde_json::from_str(text).map_err(|e| refuse(e.to_string()))?;
    let list = file.get_mut("milestones").and_then(Value::as_array_mut);
    list.ok_or_else(|| refuse("milestones.json holds no list of entries"))?
        .push(entry.clone());
    let mut made = serde_json::to_string_pretty(&file).map_err(|e| refuse(e.to_string()))?;
    made.push('\n');
    let loaded = Milestones::load_seedbed(&made, network.hrp, network.chain_id);
    loaded.map_err(|e| refuse(format!("the loader refuses: {e}")))?;
    Ok(made)
}

/// Add each entry of `items` to its node's milestones file, in order, and record it. Every file is
/// judged before the first is written.
fn append_all(manifest: &mut Manifest, items: &[(u32, Value)]) -> Result<()> {
    let mut files: Vec<(u32, PathBuf, String)> = Vec::new();
    for (k, entry) in items {
        let crypto = manifest.node(*k)?.paths().config.join("crypto");
        let read = |name: &str| fs::read_to_string(crypto.join(name)).map_err(io(&crypto));
        let network = Network::load(&read("network.json")?).map_err(|e| refuse(e.to_string()))?;
        check_development(&network.name)?;
        let earlier = files.iter().position(|(node, ..)| node == k);
        let before = match earlier {
            Some(at) => files.remove(at).2,
            None => read("milestones.json")?,
        };
        let after = appended(&before, entry, &network)?;
        files.push((*k, crypto.join("milestones.json"), after));
    }
    for (_, path, text) in &files {
        write(path, text.as_bytes())?;
    }
    for (k, entry) in items {
        manifest.note(*k, |release| release.entries.push(entry.to_string()));
    }
    for (k, _, text) in &files {
        let digest = hex::encode(&sha256(text.as_bytes()));
        manifest.note(*k, |release| release.milestones = digest);
    }
    Ok(())
}

/// Add the entry in the file `entry` to the milestones file of each node of `nodes`, a node named
/// twice once. Gives the number of nodes reached.
pub fn milestone_append(root: &Path, nodes: &[u32], entry: &Path) -> Result<usize> {
    let root = std::path::absolute(root).map_err(io(root))?;
    let mut manifest = Manifest::read(&root)?;
    let entry = read_entry(&fs::read_to_string(entry).map_err(io(entry))?)?;
    let mut picked = nodes.to_vec();
    picked.sort_unstable();
    picked.dedup();
    if picked.is_empty() {
        return Err(refuse("no node is named"));
    }
    let items: Vec<(u32, Value)> = picked.into_iter().map(|k| (k, entry.clone())).collect();
    append_all(&mut manifest, &items)?;
    manifest.write(&root)?;
    Ok(items.len())
}

/// Make the releases of an earlier devnet again on the node files of `manifest`, node by node in
/// order, and record them in `manifest`, which the caller writes.
pub(crate) fn replay(manifest: &mut Manifest, releases: &[Release]) -> Result<()> {
    let mut items = Vec::new();
    for release in releases {
        for text in &release.entries {
            items.push((release.node, read_entry(text)?));
        }
    }
    append_all(manifest, &items)
}

impl Manifest {
    /// Change the record of node `node`'s releases, made when the node has none yet.
    fn note(&mut self, node: u32, change: impl FnOnce(&mut Release)) {
        if let Some(release) = self.releases.iter_mut().find(|r| r.node == node) {
            return change(release);
        }
        let (entries, milestones) = (Vec::new(), String::new());
        let mut release = Release {
            node,
            entries,
            milestones,
        };
        change(&mut release);
        self.releases.push(release);
    }
}
