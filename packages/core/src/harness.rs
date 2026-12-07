//! The harness's seams of `relay run` (feature `difftest`), which no release build has.
//!
//! A relay of a harness build whose environment names a directory ([`DIR_VARIABLE`], in the
//! process's environment or the node's `.env`) writes one line per applied, reverted and restarted
//! state into that directory, one file per start (`digest-0001.jsonl`, `digest-0002.jsonl`, ...),
//! each line whole. The lines are the canonical state digest (CSD-2) of the state after the
//! change; the live-run code (`tools/difftest/src/live/id_digest.rs`) reads them:
//!
//! ```json
//! {"step":"apply","h":54,"id":"<block id, 64 hex>","csd":"<CSD-2 height digest, 64 hex>",
//!  "chain":"<CSD-2 chain digest, 64 hex>","issued":"<ROOT issued>","burned":"<ROOT burned>",
//!  "hosted":"<ROOT hosted>"}
//! ```
//!
//! `step` is `genesis` (a start on the state of the genesis block), `restart` (a start on a later
//! state), `apply` (a block applied above every height applied in this start), `reapply` (a block
//! applied at or below one) or `revert` (the state a removal went back to). The chain digest of a
//! height is not part of the state: it is carried from the heights this start has seen, and for the
//! state a start restores from the lines of the earlier starts' files. A start that cannot give
//! the chain digest of a state it was handed, or cannot write its file, stops the process with a
//! message: a run whose lines are missing must not look like a run that has none.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use heartwood_blockchain::CommitObserver;
use heartwood_kernel::config::Env;
use heartwood_primitives::{AssetId, hex};
use heartwood_state::State;
use heartwood_state::digest::{Csd2, chain_digest, csd2};
use heartwood_state::machine::Applied;

use crate::app::relay::Extras;

/// The variable that names a relay's directory of harness files.
pub const DIR_VARIABLE: &str = "HEARTWOOD_DIFFTEST_DIR";

/// The height of the genesis block.
const GENESIS: u32 = 1;

/// What a relay of a harness build starts with besides the release build's parts: the digest
/// writer, when `env` names a directory. A directory that cannot be used refuses the start.
pub fn extras(env: &Env) -> Result<Extras, String> {
    let mut extras = Extras::default();
    if let Some(dir) = env.get(DIR_VARIABLE).filter(|dir| !dir.is_empty()) {
        extras.observer = Some(Box::new(DigestWriter::open(Path::new(dir))?));
    }
    Ok(extras)
}

/// A state of a past start: its height, block id and chain digest.
struct Past {
    height: u32,
    id: [u8; 32],
    chain: [u8; 32],
}

/// Writes the digest lines of one start of the relay.
pub struct DigestWriter {
    file: File,
    /// The lines of the earlier starts' files, in order.
    past: Vec<Past>,
    /// The block id and chain digest at each height this start knows.
    chains: BTreeMap<u32, ([u8; 32], [u8; 32])>,
    /// The highest height applied in this start.
    highest: Option<u32>,
}

impl DigestWriter {
    /// The writer of the next start in `dir`: the directory is made (mode 0700) when it is not
    /// there, the earlier starts' files are read, and a file of its own is made (mode 0600).
    pub fn open(dir: &Path) -> Result<DigestWriter, String> {
        let at = |what: &str, error: &dyn std::fmt::Display| {
            format!("{DIR_VARIABLE} {}: {what}: {error}", dir.display())
        };
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| at("cannot be made", &e))?;
        let mut files: Vec<(u32, std::path::PathBuf)> = Vec::new();
        for entry in fs::read_dir(dir).map_err(|e| at("cannot be read", &e))? {
            let entry = entry.map_err(|e| at("cannot be read", &e))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let number = (name.strip_prefix("digest-")).and_then(|n| n.strip_suffix(".jsonl"));
            if let Some(number) = number.and_then(|n| n.parse::<u32>().ok()) {
                files.push((number, entry.path()));
            }
        }
        files.sort();
        let mut past = Vec::new();
        for (_, path) in &files {
            let text = fs::read_to_string(path).map_err(|e| at("cannot be read", &e))?;
            past.extend(read_past(&text).map_err(|e| format!("{}: {e}", path.display()))?);
        }
        let next = files
            .last()
            .map_or(1, |(number, _)| number.saturating_add(1));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(format!("digest-{next:04}.jsonl")))
            .map_err(|e| at("cannot hold a new digest file", &e))?;
        Ok(DigestWriter {
            file,
            past,
            chains: BTreeMap::new(),
            highest: None,
        })
    }

    /// The chain digest of the state at `height` whose block is `id`, from this start or an
    /// earlier one.
    fn chain_of(&self, height: u32, id: &[u8; 32]) -> Option<[u8; 32]> {
        let here = self.chains.get(&height).filter(|(known, _)| known == id);
        let past = (self.past.iter().rev()).find(|p| p.height == height && p.id == *id);
        here.map(|(_, chain)| *chain).or(past.map(|p| p.chain))
    }

    /// Write the line of `state` after `step`, with the chain digest `chain`.
    fn write(
        &mut self,
        step: &str,
        state: &State,
        digest: &Csd2,
        chain: [u8; 32],
    ) -> Result<(), String> {
        let root = state.ledger().supply().get(&AssetId::ROOT);
        let root = root.ok_or("ROOT is not registered")?;
        let tip = state.tip();
        let line = format!(
            "{{\"step\":\"{step}\",\"h\":{},\"id\":\"{}\",\"csd\":\"{}\",\"chain\":\"{}\",\
             \"issued\":\"{}\",\"burned\":\"{}\",\"hosted\":\"{}\"}}\n",
            tip.height,
            hex::encode(tip.id.as_bytes()),
            hex::encode(&digest.height_digest),
            hex::encode(&chain),
            root.issued.units(),
            root.burned.units(),
            root.hosted.units()
        );
        self.chains.insert(tip.height, (*tip.id.as_bytes(), chain));
        // One write for the whole line, so a kill leaves at most a last line without its newline.
        (self.file.write_all(line.as_bytes()))
            .map_err(|e| format!("the line cannot be written: {e}"))
    }

    /// The start: `state` is what the relay restored from its store.
    pub fn try_restarted(&mut self, state: &State) -> Result<(), String> {
        let (height, id) = (state.height(), *state.tip().id.as_bytes());
        let digest = csd2(state).map_err(|e| format!("the state digest: {e}"))?;
        let chain = if height == GENESIS {
            chain_digest(&[0; 32], &digest.height_digest)
        } else {
            (self.chain_of(height, &id)).ok_or_else(|| {
                format!(
                    "no earlier digest file holds the chain digest of the restored height {height}"
                )
            })?
        };
        self.chains.clear();
        self.highest = None;
        let step = if height == GENESIS {
            "genesis"
        } else {
            "restart"
        };
        self.write(step, state, &digest, chain)
    }

    /// A block was applied; `state` is the state after it.
    pub fn try_applied(&mut self, state: &State) -> Result<(), String> {
        let height = state.height();
        let before = height.checked_sub(1).and_then(|h| self.chains.get(&h));
        let before = before
            .ok_or_else(|| format!("no chain digest of the height before {height}"))?
            .1;
        let digest = csd2(state).map_err(|e| format!("the state digest: {e}"))?;
        let chain = chain_digest(&before, &digest.height_digest);
        let step = match self.highest {
            Some(highest) if height <= highest => "reapply",
            _ => "apply",
        };
        self.highest = Some(self.highest.map_or(height, |highest| highest.max(height)));
        self.chains.retain(|known, _| *known < height);
        self.write(step, state, &digest, chain)
    }

    /// Blocks were removed; `state` is the state after the removal.
    pub fn try_reverted(&mut self, state: &State) -> Result<(), String> {
        let (height, id) = (state.height(), *state.tip().id.as_bytes());
        let chain = (self.chain_of(height, &id)).ok_or_else(|| {
            format!("no chain digest of the state reverted to at height {height}")
        })?;
        let digest = csd2(state).map_err(|e| format!("the state digest: {e}"))?;
        self.chains.retain(|known, _| *known < height);
        self.write("revert", state, &digest, chain)
    }
}

/// The states the lines of a digest file hold, in order. A last line without its newline is a
/// write a kill cut short and is left out.
fn read_past(text: &str) -> Result<Vec<Past>, String> {
    let mut out = Vec::new();
    for (i, line) in text.split_inclusive('\n').enumerate() {
        if !line.ends_with('\n') {
            continue;
        }
        let at = |what: &str| format!("line {}: {what}", i.saturating_add(1));
        let value: serde_json::Value =
            serde_json::from_str(line).map_err(|e| at(&e.to_string()))?;
        let height = value.get("h").and_then(serde_json::Value::as_u64);
        let height = height
            .and_then(|h| u32::try_from(h).ok())
            .ok_or_else(|| at("no h"))?;
        let bytes = |key: &str| {
            let text = value.get(key).and_then(serde_json::Value::as_str);
            text.and_then(|t| hex::decode_array::<32>(t).ok())
                .ok_or_else(|| at(&format!("no {key} of 64 hex digits")))
        };
        out.push(Past {
            height,
            id: bytes("id")?,
            chain: bytes("chain")?,
        });
    }
    Ok(out)
}

/// Stop the process with the reason: a harness whose lines are not written is a failed run.
fn must(result: Result<(), String>) {
    if let Err(reason) = result {
        eprintln!("the harness cannot write its digest ({DIR_VARIABLE}): {reason}");
        std::process::exit(70);
    }
}

impl CommitObserver for DigestWriter {
    fn applied(&mut self, state: &State, _block: &[u8], _applied: &Applied) {
        must(self.try_applied(state));
    }

    fn reverted(&mut self, state: &State) {
        must(self.try_reverted(state));
    }

    fn restarted(&mut self, state: &State) {
        must(self.try_restarted(state));
    }
}
