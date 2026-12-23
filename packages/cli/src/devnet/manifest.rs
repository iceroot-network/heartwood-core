//! The manifest `devnet.json`, the crypto files' hashes, and the file helpers of the devnet: JSON
//! written with 4-space indentation and a final newline, as the devnet tooling writes it, and
//! the manifest written last by an atomic rename, so that its presence marks a complete devnet.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use heartwood_primitives::hash::sha256;
use heartwood_primitives::hex;
use nix::fcntl::OFlag;
use serde_json::{Map, Value, json};

use heartwood_crypto::genesis::devnet::check_donation_validators;
use heartwood_crypto::genesis::devnet::{
    EntrySetting, MAX_FIXTURE_VALIDATORS, NodeOption, check_entry_scope, check_entry_settings,
};

use crate::devnet::check_seat_split;
use crate::devnet::{CRYPTO_FILES, MANIFEST, MAX_NODES, Manifest, ManifestNode, NETWORK, Release};
use crate::devnet::{Result, plan};
use crate::errors::DevnetError;
use crate::seams::ProcessOps;
use crate::supervisor::signals::is_locked;

/// The manifest's format.
const FORMAT: u64 = 1;

/// The error for `path` from an I/O error.
pub(crate) fn io(path: &Path) -> impl FnOnce(std::io::Error) -> DevnetError + '_ {
    |error| {
        let message = error.to_string();
        DevnetError::Io {
            path: path.to_path_buf(),
            message,
        }
    }
}

/// `value` as JSON with 4-space indentation and a final newline.
pub(crate) fn pretty(value: &Value) -> String {
    // serde_json indents by two spaces and escapes every line break inside a string, so the
    // leading spaces of each line are its indentation alone.
    let two = serde_json::to_string_pretty(value).unwrap_or_default();
    let mut out = String::with_capacity(two.len().saturating_mul(2));
    for line in two.lines() {
        let body = line.trim_start_matches(' ');
        let depth = line.len().saturating_sub(body.len());
        out.extend(std::iter::repeat_n(' ', depth.saturating_mul(2)));
        out.extend([body, "\n"]);
    }
    out
}

/// Write `bytes` to `path`.
pub(crate) fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes).map_err(io(path))
}

/// Write `bytes` to `path` with mode 0600, so that no group or other user can read it.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    let options = options.write(true).create(true).truncate(true).mode(0o600);
    let options = options.custom_flags(OFlag::O_NOFOLLOW.bits());
    let mut file = options.open(path).map_err(io(path))?;
    let private = file.set_permissions(fs::Permissions::from_mode(0o600));
    private
        .and_then(|()| file.write_all(bytes))
        .map_err(io(path))
}

/// Remove `path`, a file or a directory tree, when it exists; a symbolic link is removed, not
/// followed.
pub(crate) fn remove(path: &Path) -> Result<()> {
    let removed = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
    };
    removed.map_err(io(path))
}

/// The entries of `root` a devnet writes that exist: the manifest and its temporary file,
/// `genesis/` and every `node<k>/`.
fn entries(root: &Path) -> Vec<PathBuf> {
    let names = [
        MANIFEST.to_owned(),
        format!("{MANIFEST}.tmp"),
        "genesis".into(),
    ];
    let nodes = (1..=MAX_NODES).map(|k| format!("node{k}"));
    let paths = names.into_iter().chain(nodes).map(|name| root.join(name));
    paths
        .filter(|path| fs::symlink_metadata(path).is_ok())
        .collect()
}

/// Make room for a new devnet in `root`: nothing to do when it holds no devnet's files; with
/// `force`, stop the processes the old manifest names and give the files, which the caller
/// removes once its own checks pass; otherwise refuse.
pub(crate) fn clear(root: &Path, force: bool, ops: &dyn ProcessOps) -> Result<Vec<PathBuf>> {
    let existing = entries(root);
    if existing.is_empty() {
        return Ok(existing);
    }
    if !force {
        let root = root.to_path_buf();
        return Err(DevnetError::Exists { root });
    }
    match Manifest::read(root) {
        Ok(old) => {
            let every: Vec<u32> = old.nodes.iter().map(|node| node.index).collect();
            crate::devnet::control::stop_nodes(&old, &every, None, false, ops)?;
        }
        Err(_) => refuse_running(root)?,
    }
    Ok(existing)
}

/// Refuse when a process of a devnet whose manifest cannot be read still runs: it holds a lock
/// under `node<k>/data/run`, and removing its files would leave it running unseen.
fn refuse_running(root: &Path) -> Result<()> {
    for k in 1..=MAX_NODES {
        let run = root.join(format!("node{k}/data/run"));
        let Ok(files) = fs::read_dir(&run) else {
            continue;
        };
        for file in files.flatten() {
            let path = file.path();
            let is_lock = path
                .extension()
                .is_some_and(|extension| extension == "lock");
            if is_lock && is_locked(&path)? {
                let reason = format!(
                    "its manifest cannot be read and node{k} still runs ({}); stop it first",
                    file.file_name().to_string_lossy()
                );
                let root = root.to_path_buf();
                return Err(DevnetError::Manifest { root, reason });
            }
        }
    }
    Ok(())
}

/// Remove the devnet's files from `root` after a failed `init`, as far as that works.
pub(crate) fn remove_all(root: &Path) {
    for path in entries(root) {
        let _ = remove(&path);
    }
}

/// The four crypto files of the `crypto` directory `dir`: name and bytes, in [`CRYPTO_FILES`]
/// order.
pub(crate) fn crypto_files(dir: &Path) -> Result<Vec<(&'static str, Vec<u8>)>> {
    let read = |name: &'static str| {
        let path = dir.join(name);
        fs::read(&path)
            .map(|bytes| (name, bytes))
            .map_err(io(&path))
    };
    CRYPTO_FILES.into_iter().map(read).collect()
}

/// The SHA-256 of each file, in hex, by name.
pub(crate) fn hashes(files: &[(&str, Vec<u8>)]) -> Vec<(String, String)> {
    let hash = |(name, bytes): &(&str, Vec<u8>)| ((*name).to_owned(), hex::encode(&sha256(bytes)));
    files.iter().map(hash).collect()
}

impl Manifest {
    /// The manifest of the devnet in `root`.
    pub fn read(root: &Path) -> Result<Manifest> {
        let root = std::path::absolute(root).map_err(io(root))?;
        let path = root.join(MANIFEST);
        let text = match fs::read(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Err(format!("it has no {MANIFEST}")),
            text => Ok(text.map_err(io(&path))?),
        };
        let value = text.and_then(|text| {
            let value = serde_json::from_slice::<Value>(&text);
            value.map_err(|error| error.to_string())
        });
        let manifest = value.and_then(|value| parse(&root, &value));
        manifest.map_err(|reason| DevnetError::Manifest { root, reason })
    }

    /// Write the manifest into `root`, atomically.
    pub(crate) fn write(&self, root: &Path) -> Result<()> {
        let [a, b, c] = self.address_prefix;
        let failover: Vec<String> = self.failover.iter().map(ToString::to_string).collect();
        let hashes = self.crypto_hashes.iter();
        let crypto: Map<String, Value> = hashes
            .map(|(n, h)| (n.clone(), h.as_str().into()))
            .collect();
        let node = |node: &ManifestNode| {
            let hosts: Vec<String> = node.forger_hosts.iter().map(ToString::to_string).collect();
            let forger = node.forger_address.map(|address| address.to_string());
            let (index, address) = (node.index, node.address.to_string());
            json!({ "node": index, "address": address, "forgerAddress": forger,
                    "forgerHosts": hosts, "validators": node.validators,
                    "nodeId": node.node_id })
        };
        let mut value = json!({
            "format": FORMAT, "version": env!("CARGO_PKG_VERSION"), "network": NETWORK,
            "seed": self.seed, "addressPrefix": format!("{a}.{b}.{c}"),
            "validators": self.validators, "relays": self.relays, "failover": failover,
            "epochDelay": self.epoch_delay, "core": self.core, "epoch": self.epoch,
            "minNetworkReach": self.min_network_reach, "logLevel": self.log_level,
            "genesisHash": self.genesis_hash, "crypto": crypto,
            "nodes": self.nodes.iter().map(node).collect::<Vec<_>>(),
        });
        // Written only when the chain was made with named recipients or by slot: a default
        // devnet's manifest is the text it always was.
        if let (Some(pair), Some(object)) = (self.donation_validators, value.as_object_mut()) {
            object.insert("donationValidators".to_owned(), json!(pair));
        }
        if let (true, Some(object)) = (self.rounds_by_slot, value.as_object_mut()) {
            object.insert("roundsBySlot".to_owned(), json!(true));
        }
        if let (true, Some(object)) = (self.fields_from, value.as_object_mut()) {
            object.insert("fieldsFrom".to_owned(), json!(true));
        }
        if let (Some(parts), Some(object)) = (&self.seat_split, value.as_object_mut()) {
            object.insert("seatSplit".to_owned(), json!(parts));
        }
        if let (false, Some(object)) = (self.milestone_entries.is_empty(), value.as_object_mut()) {
            let texts = self
                .milestone_entries
                .iter()
                .map(entry_text)
                .collect::<Vec<_>>();
            object.insert("milestoneEntries".to_owned(), json!(texts));
        }
        if let (false, Some(object)) = (self.node_options.is_empty(), value.as_object_mut()) {
            let texts = self.node_options.iter().map(ToString::to_string);
            object.insert("nodeOptions".to_owned(), json!(texts.collect::<Vec<_>>()));
        }
        if let (false, Some(object)) = (self.releases.is_empty(), value.as_object_mut()) {
            let release = |r: &Release| json!({ "node": r.node, "entries": r.entries, "milestones": r.milestones });
            let listed: Vec<Value> = self.releases.iter().map(release).collect();
            object.insert("releases".to_owned(), json!(listed));
        }
        let (temp, path) = (root.join(format!("{MANIFEST}.tmp")), root.join(MANIFEST));
        write_private(&temp, pretty(&value).as_bytes())?;
        fs::rename(&temp, &path).map_err(io(&path))
    }
}

/// The manifest in `value`; the nodes are planned again from the layout it records.
fn parse(root: &Path, value: &Value) -> Result<Manifest, String> {
    let get = |key: &str| value.get(key).ok_or_else(|| format!("{key} is missing"));
    let invalid = |key: &str| format!("{key} is not valid");
    let text = |key: &str| {
        let text = get(key)?.as_str().map(str::to_owned);
        text.ok_or_else(|| invalid(key))
    };
    let count = |key: &str| {
        let number = get(key)?.as_u64().and_then(|n| u32::try_from(n).ok());
        number.ok_or_else(|| invalid(key))
    };
    let list = |key: &str| get(key)?.as_array().ok_or_else(|| invalid(key));
    if get("format")?.as_u64() != Some(FORMAT) {
        return Err(format!("its format is not {FORMAT}"));
    }
    let prefix = text("addressPrefix")?;
    let bytes: Option<Vec<u8>> = prefix.split('.').map(|part| part.parse().ok()).collect();
    let prefix = bytes.and_then(|bytes| <[u8; 3]>::try_from(bytes).ok());
    let address_prefix = prefix.ok_or_else(|| invalid("addressPrefix"))?;
    if address_prefix[0] != 127 {
        return Err("addressPrefix is not in 127.0.0.0/8".to_owned());
    }
    let failover = list("failover")?
        .iter()
        .map(|entry| entry.as_str()?.parse().ok());
    let failover: Vec<_> = failover
        .collect::<Option<_>>()
        .ok_or_else(|| invalid("failover"))?;
    let crypto = get("crypto")?;
    let hash = |name: &&str| Some(((*name).to_owned(), crypto.get(name)?.as_str()?.to_owned()));
    let crypto_hashes = CRYPTO_FILES.iter().map(hash).collect::<Option<Vec<_>>>();
    let crypto_hashes = crypto_hashes.ok_or_else(|| invalid("crypto"))?;
    let (validators, relays) = (count("validators")?, count("relays")?);
    // A manifest with no `core` key is a devnet of relays and forgers.
    let core = value.get("core").map_or(Ok(false), |core| {
        core.as_bool().ok_or_else(|| invalid("core"))
    })?;
    let donation_validators = donation_validators(value)?;
    // Absent in a devnet of rounds counted by height; present only as `true`.
    let rounds_by_slot = match value.get("roundsBySlot") {
        None => false,
        Some(Value::Bool(true)) => true,
        Some(_) => return Err(invalid("roundsBySlot")),
    };
    // Absent unless the finality fields are lifted; present only as `true`, and only for a chain
    // by slot.
    let fields_from = match value.get("fieldsFrom") {
        None => false,
        Some(Value::Bool(true)) if rounds_by_slot => true,
        Some(_) => return Err(invalid("fieldsFrom")),
    };
    let seat_split = seat_split(value, validators)?;
    let milestone_entries = milestone_entries(value, rounds_by_slot)?;
    let node_options = node_options(value)?;
    let releases = releases(value)?;
    let planned = plan(root, address_prefix, validators, relays, &failover, core);
    let mut nodes = planned.map_err(|error| error.to_string())?;
    let listed = list("nodes")?;
    if listed.len() != nodes.len() {
        return Err(invalid("nodes"));
    }
    for (node, item) in nodes.iter_mut().zip(listed) {
        let names = item.get("validators").and_then(Value::as_array);
        let names = names
            .into_iter()
            .flatten()
            .map(|name| name.as_str().map(str::to_owned));
        node.validators = names
            .collect::<Option<_>>()
            .ok_or_else(|| invalid("nodes[].validators"))?;
        let id = item.get("nodeId").and_then(Value::as_str);
        node.node_id = id
            .map(str::to_owned)
            .ok_or_else(|| invalid("nodes[].nodeId"))?;
    }
    // A recorded split is the layout the nodes list: a regeneration makes the one it records.
    let hosted = |node: &ManifestNode| u32::try_from(node.validators.len()).ok();
    if let Some(parts) = &seat_split
        && !nodes
            .iter()
            .zip(parts)
            .all(|(node, part)| hosted(node) == Some(*part))
    {
        return Err(invalid("seatSplit"));
    }
    Ok(Manifest {
        seed: text("seed")?,
        address_prefix,
        validators,
        relays,
        failover,
        epoch_delay: count("epochDelay")?,
        core,
        min_network_reach: count("minNetworkReach")?,
        log_level: text("logLevel")?,
        donation_validators,
        rounds_by_slot,
        fields_from,
        seat_split,
        milestone_entries,
        node_options,
        releases,
        genesis_hash: text("genesisHash")?,
        epoch: text("epoch")?,
        crypto_hashes,
        nodes,
    })
}

/// An extra milestone entry setting as `init` was given it, `HEIGHT:KEY=VALUE`.
fn entry_text(setting: &EntrySetting) -> String {
    format!("{}:{}={}", setting.height, setting.key, setting.value)
}

/// The recorded extra milestone settings: absent for a default devnet, else settings in the form
/// `init` takes them, at height 1 for a chain by slot and above it for any other.
fn milestone_entries(value: &Value, rounds_by_slot: bool) -> Result<Vec<EntrySetting>, String> {
    let invalid = || "milestoneEntries is not valid".to_owned();
    let Some(listed) = value.get("milestoneEntries") else {
        return Ok(Vec::new());
    };
    let items = listed.as_array().ok_or_else(invalid)?;
    let settings: Option<Vec<EntrySetting>> = items
        .iter()
        .map(|item| item.as_str()?.parse().ok())
        .collect();
    let settings = settings.filter(|list| !list.is_empty());
    let settings = settings.ok_or_else(invalid)?;
    check_entry_scope(&settings, rounds_by_slot).map_err(|_| invalid())?;
    check_entry_settings(&settings).map_err(|_| invalid())?;
    Ok(settings)
}

/// The recorded node options: absent for a devnet that sets none, else options in the form `init`
/// takes them. Their keys and values are judged when the node files are made (`init`, and so
/// `reset --regenerate`), not here: a manifest stays readable, and `stop` and `status` work, after
/// the table of the options the nodes know has changed.
fn node_options(value: &Value) -> Result<Vec<NodeOption>, String> {
    let invalid = || "nodeOptions is not valid".to_owned();
    let Some(listed) = value.get("nodeOptions") else {
        return Ok(Vec::new());
    };
    let items = listed.as_array().ok_or_else(invalid)?;
    let options: Option<Vec<NodeOption>> = items
        .iter()
        .map(|item| item.as_str()?.parse().ok())
        .collect();
    options.filter(|list| !list.is_empty()).ok_or_else(invalid)
}

/// The recorded releases: absent for a devnet that never had one, else, per node, its entries and
/// the digest of its milestones file.
fn releases(value: &Value) -> Result<Vec<Release>, String> {
    let invalid = || "releases is not valid".to_owned();
    let Some(listed) = value.get("releases") else {
        return Ok(Vec::new());
    };
    let item = |item: &Value| {
        let node = u32::try_from(item.get("node")?.as_u64()?).ok()?;
        let entries = item.get("entries")?.as_array()?.iter();
        let entries: Option<Vec<String>> = entries.map(|e| Some(e.as_str()?.to_owned())).collect();
        let milestones = item.get("milestones")?.as_str()?.to_owned();
        let sound = milestones.len() == 64 && entries.as_ref().is_some_and(|e| !e.is_empty());
        sound.then_some(Release {
            node,
            entries: entries?,
            milestones,
        })
    };
    let items = listed.as_array().ok_or_else(invalid)?.iter();
    let items: Option<Vec<Release>> = items.map(item).collect();
    items.filter(|list| !list.is_empty()).ok_or_else(invalid)
}

/// The recorded seat split: absent for an even split, else one number per validator node that
/// passes [`check_seat_split`].
fn seat_split(value: &Value, validators: u32) -> Result<Option<Vec<u32>>, String> {
    let invalid = || "seatSplit is not valid".to_owned();
    let Some(listed) = value.get("seatSplit") else {
        return Ok(None);
    };
    let items = listed.as_array().ok_or_else(invalid)?;
    let number = |item: &Value| item.as_u64().and_then(|n| u32::try_from(n).ok());
    let parts: Option<Vec<u32>> = items.iter().map(number).collect();
    let parts = parts.ok_or_else(invalid)?;
    check_seat_split(&parts, validators).map_err(|_| invalid())?;
    Ok(Some(parts))
}

/// The recorded donation recipients: absent for a default devnet, else two distinct fixture
/// validator indices.
fn donation_validators(value: &Value) -> Result<Option<[u32; 2]>, String> {
    let invalid = || "donationValidators is not valid".to_owned();
    let Some(listed) = value.get("donationValidators") else {
        return Ok(None);
    };
    let items = listed.as_array().ok_or_else(invalid)?;
    let number = |item: &Value| item.as_u64().and_then(|n| u32::try_from(n).ok());
    let numbers: Option<Vec<u32>> = items.iter().map(number).collect();
    let pair = numbers.and_then(|numbers| <[u32; 2]>::try_from(numbers).ok());
    let pair = pair.ok_or_else(invalid)?;
    check_donation_validators(pair, MAX_FIXTURE_VALIDATORS).map_err(|_| invalid())?;
    Ok(Some(pair))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_is_indented_by_four_spaces() {
        let value =
            json!({ "list": [{ "ip": "127.0.0.11", "port": 6002 }], "none": [], "text": "a\nb" });
        assert_eq!(
            pretty(&value),
            "{\n    \"list\": [\n        {\n            \"ip\": \"127.0.0.11\",\n            \"port\": 6002\n        }\n    ],\n    \"none\": [],\n    \"text\": \"a\\nb\"\n}\n"
        );
    }
}
