//! The fuzz corpus of the asset layer's decode targets replayed through the model's decoder.
//!
//! Every file of a target's corpus is read by the production reader of each body the target reads
//! and by the model (`decode` with the body's kind). The two must agree: both refuse with the same
//! code, or both accept, and the production reader writes an accepted body back to exactly the
//! bytes read. The model's driver has no operation that writes a body or judges a single field, so
//! the model's own re-encoding is not compared, and the corpus of the field target is counted and
//! reported NOT RUNNABLE.
//!
//! The files are read as they are; nothing is written, cut or changed.

use std::fs;
use std::path::Path;

use heartwood_crypto::assets::{
    AssetCreate, AssetExit, AssetMetadataUpdate, AuthorityPropose, AuthorityTarget, Swap,
};
use heartwood_primitives::hex;
use serde_json::json;

use super::python::{Model, ModelError};

/// `multisig.maxKeys` of the networks of this release, as the swap target reads.
const MAX_WITNESS_ENTRIES: u8 = 5;

/// The longest input the swap target reads.
const MAX_SWAP_INPUT: usize = 32_768;

/// The targets whose corpus is replayed, with the kinds each input is read as.
pub const TARGETS: [(&str, &[&str]); 2] = [
    (
        "ac_body_decode",
        &[
            "asset_create",
            "asset_metadata_update",
            "authority_propose",
            "authority_accept",
            "authority_cancel",
            "authority_renounce",
            "asset_exit",
        ],
    ),
    ("swap_offer_decode", &["swap"]),
];

/// The target whose inputs the model's driver cannot be asked about.
pub const NOT_ASKED: &str = "asset_fields";

/// The production reader of the body `kind`: the bytes an accepted body is written back to, or
/// the refusal's code. `None` for a kind no target reads.
fn node(kind: &str, data: &[u8]) -> Option<Result<Vec<u8>, &'static str>> {
    let code = |error: heartwood_crypto::assets::AssetBodyError| error.code();
    Some(match kind {
        "asset_create" => (AssetCreate::from_bytes(data).map(|b| b.to_bytes())).map_err(code),
        "asset_metadata_update" => {
            (AssetMetadataUpdate::from_bytes(data).map(|b| b.to_bytes())).map_err(code)
        }
        "authority_propose" => {
            (AuthorityPropose::from_bytes(data).map(|b| b.to_bytes())).map_err(code)
        }
        "authority_accept" | "authority_cancel" | "authority_renounce" => {
            (AuthorityTarget::from_bytes(data).map(|b| b.to_bytes())).map_err(code)
        }
        "asset_exit" => (AssetExit::from_bytes(data).map(|b| b.to_bytes())).map_err(code),
        "swap" => (Swap::from_bytes(data, MAX_WITNESS_ENTRIES).map(|b| b.to_bytes())).map_err(code),
        _ => return None,
    })
}

/// The result of a replay.
#[derive(Debug, Default)]
pub struct Replay {
    /// Per target: the files read and the questions asked of both readers.
    pub targets: Vec<(&'static str, usize, usize)>,
    /// The files of the target the model cannot be asked about.
    pub not_asked: usize,
    /// One text per question the two readers answer differently.
    pub differences: Vec<String>,
}

impl Replay {
    /// Whether at least one question was asked and none was answered differently.
    pub fn agrees(&self) -> bool {
        self.differences.is_empty() && self.targets.iter().any(|(_, _, asked)| *asked > 0)
    }

    /// Whether every target had files and the model could be asked about all of them.
    pub fn is_complete(&self) -> bool {
        self.agrees() && self.not_asked == 0 && self.targets.iter().all(|(_, files, _)| *files > 0)
    }

    /// The report as text.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for (target, files, asked) in &self.targets {
            out.push_str(&format!(
                "{target}: {files} corpus files, {asked} questions asked of both readers\n"
            ));
        }
        out.push_str(&format!(
            "{NOT_ASKED}: {} corpus files, NOT RUNNABLE (the model's driver judges no single field)\n",
            self.not_asked
        ));
        for difference in &self.differences {
            out.push_str(&format!("DIFFERENT {difference}\n"));
        }
        out.push_str(&format!(
            "{} differences; the replay is {}\n",
            self.differences.len(),
            if self.is_complete() {
                "complete"
            } else {
                "NOT complete"
            }
        ));
        out
    }
}

/// The files of a corpus directory in name order; none when the directory does not exist.
fn files_of(dir: &Path) -> Result<Vec<std::path::PathBuf>, String> {
    let Ok(listing) = fs::read_dir(dir) else {
        return Ok(Vec::new());
    };
    let mut files = Vec::new();
    for entry in listing {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        if path.is_file() {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// Replay the corpus under `corpus` (one directory per target) through `model`.
pub fn replay(corpus: &Path, model: &mut Model) -> Result<Replay, String> {
    let mut result = Replay {
        not_asked: files_of(&corpus.join(NOT_ASKED))?.len(),
        ..Replay::default()
    };
    (model.ask(&json!({ "op": "reset" }))).map_err(|e| e.to_string())?;
    for (target, kinds) in TARGETS {
        let files = files_of(&corpus.join(target))?;
        let mut asked = 0;
        for file in &files {
            let data = fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
            if target == "swap_offer_decode" && data.len() > MAX_SWAP_INPUT {
                continue;
            }
            for kind in kinds {
                let Some(ours) = node(kind, &data) else {
                    continue;
                };
                let request = json!({ "op": "decode", "kind": kind, "hex": hex::encode(&data) });
                let theirs = match model.ask(&request) {
                    Ok(answer) => answer,
                    Err(ModelError::Fault(text)) => json!({ "fault": text }),
                    Err(error) => return Err(error.to_string()),
                };
                asked += 1;
                let agree = match (&ours, theirs.get("error").and_then(|code| code.as_str())) {
                    (Err(code), Some(model_code)) => *code == model_code,
                    (Ok(written), None) => theirs.get("body").is_some() && *written == data,
                    _ => false,
                };
                if !agree {
                    let ours = match &ours {
                        Ok(_) => "accepted".to_owned(),
                        Err(code) => format!("refused {code}"),
                    };
                    result.differences.push(format!(
                        "{} as {kind}: the node {ours}, the model answers {}",
                        file.display(),
                        theirs.to_string().chars().take(200).collect::<String>()
                    ));
                }
            }
        }
        result.targets.push((target, files.len(), asked));
    }
    Ok(result)
}
