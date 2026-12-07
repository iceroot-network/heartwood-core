//! The crypto files of a network: `network.json`, `milestones.json`, `genesisBlock.json` and
//! `exceptions.json`, from a network's `crypto` directory.
//!
//! All four must be there: a missing file refuses the start and is named, where the reference
//! falls back to its built-in preset; there are no built-in networks. The network and milestone
//! files pass the strict schema ([`crate::config::schema_id`]) before the crypto crate's loaders
//! read them; `exceptions.json` must be exactly `{}`; the genesis block's JSON is checked by the
//! genesis path that builds the first state.
//!
//! A fifth file is optional: `checkpoint.json`, the release checkpoint (`docs/finality.md` section
//! 14.1). Without it the network has no checkpoint and nothing changes; with it, it is read
//! strictly by the crypto crate's loader ([`read_checkpoint`], [`parse_checkpoint`]). It is not part
//! of [`CryptoTexts`] or [`CryptoFiles`], whose four files every start needs.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use heartwood_crypto::errors::ConfigError;
use heartwood_crypto::genesis::manifest;
use heartwood_crypto::managers::CHECKPOINT_FILE;
use heartwood_crypto::{Checkpoint, Milestones, Network};
use serde_json::Value;
use thiserror::Error;

use crate::config::schema_id::{self as schema, SchemaError};

/// The file names, in the order the reference's loader reads them.
#[rustfmt::skip]
pub const FILES: [&str; 4] =
    ["network.json", "milestones.json", "genesisBlock.json", "exceptions.json"];

/// The texts of the four files, each `None` when its file is missing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CryptoTexts {
    /// `network.json`.
    pub network: Option<String>,
    /// `milestones.json`.
    pub milestones: Option<String>,
    /// `genesisBlock.json`.
    pub genesis: Option<String>,
    /// `exceptions.json`.
    pub exceptions: Option<String>,
}

/// A network's crypto configuration, loaded and checked.
#[derive(Debug, Clone, PartialEq)]
pub struct CryptoFiles {
    /// The network description.
    pub network: Network,
    /// The milestones, merged and checked.
    pub milestones: Milestones,
    /// The text of `milestones.json`, whose entries the store's applied-entry digests cover.
    pub milestones_text: String,
    /// The genesis block's JSON.
    pub genesis: Value,
}

/// The crypto files were refused; the node does not start. Every refusal names the file.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoFilesError {
    /// One or more of the four files is missing.
    #[error("the crypto configuration lacks {}; all four files are required", files.join(", "))]
    Missing {
        /// The missing files, in [`FILES`] order.
        files: Vec<&'static str>,
    },
    /// A file could not be read.
    #[error("cannot read {file}: {detail}")]
    Read {
        /// The file.
        file: &'static str,
        /// Why.
        detail: String,
    },
    /// A file is not JSON.
    #[error("{file} is not JSON: {detail}")]
    Json {
        /// The file.
        file: &'static str,
        /// Why.
        detail: String,
    },
    /// A file breaks the strict schema.
    #[error(transparent)]
    Schema(#[from] SchemaError),
    /// The crypto crate's loader refused the network or milestone file.
    #[error("{file}: {source}")]
    Config {
        /// The file.
        file: &'static str,
        /// The loader's refusal.
        source: ConfigError,
    },
    /// The genesis manifest beside the crypto files records other milestones than `milestones.json`
    /// holds: the files are not those of one chain.
    #[error(
        "milestones.json does not match {MANIFEST_FILE}: the manifest records the milestones digest {recorded}, the file makes {found}; use the files of one chain"
    )]
    MilestonesDiffer {
        /// The digest the manifest records, as written there.
        recorded: String,
        /// The digest of the milestones the node loaded.
        found: String,
    },
    /// The genesis manifest cannot say what milestones the chain has.
    #[error("{MANIFEST_FILE} cannot be used: {detail}")]
    Manifest {
        /// Why.
        detail: &'static str,
    },
}

/// The genesis manifest `network generate` writes beside a network's `crypto` directory.
pub const MANIFEST_FILE: &str = "genesis-manifest.json";

/// The genesis manifest in `config_dir`, if it is there, against the milestones in `files`: the
/// digest the manifest records for the milestones must be the one of the file the node loaded, or
/// of its first `k` entries for some `k` (a release appended the others), or two chains with one
/// genesis hash but other milestones would fork at the first height they differ. A directory with no manifest (a node that was given the four files only) passes; a
/// manifest that is there but cannot be read, or lacks the record, is refused.
pub fn check_manifest(config_dir: &Path, files: &CryptoFiles) -> Result<(), CryptoFilesError> {
    let text = match fs::read_to_string(config_dir.join(MANIFEST_FILE)) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(CryptoFilesError::Read {
                file: MANIFEST_FILE,
                detail: error.to_string(),
            });
        }
    };
    let manifest = json(MANIFEST_FILE, &text)?;
    if manifest.get("format").and_then(Value::as_str) != Some(manifest::FORMAT) {
        return Err(CryptoFilesError::Manifest {
            detail: "it is not a genesis manifest",
        });
    }
    let recorded = (manifest.get("inputs").and_then(Value::as_array))
        .into_iter()
        .flatten()
        .find(|entry| entry.get("name").and_then(Value::as_str) == Some("milestones"))
        .and_then(|entry| entry.get("sha256").and_then(Value::as_str))
        .ok_or(CryptoFilesError::Manifest {
            detail: "it records no milestones digest",
        })?;
    let digest = manifest::milestones_digest(&files.milestones);
    let found = manifest::ManifestEntry::new("milestones", &digest).sha256;
    // A release may append entries: the record may be the digest of the first `k` entries.
    let prefix = |count| manifest::milestones_prefix_digest(&files.milestones, count);
    let recorded_prefix = (1..=files.milestones.entries().len())
        .any(|count| manifest::ManifestEntry::new("milestones", &prefix(count)).sha256 == recorded);
    if recorded_prefix {
        return Ok(());
    }
    if !is_digest(recorded) {
        return Err(CryptoFilesError::Manifest {
            detail: "its milestones digest is not 64 hexadecimal digits",
        });
    }
    Err(CryptoFilesError::MilestonesDiffer {
        recorded: recorded.to_owned(),
        found,
    })
}

/// Whether `text` is a digest as the manifest writes it: 64 lowercase hexadecimal digits.
fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Read and check the four files in `dir` (see [`parse`]).
pub fn load(dir: &Path) -> Result<CryptoFiles, CryptoFilesError> {
    let read = |file: &'static str| match fs::read_to_string(dir.join(file)) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(CryptoFilesError::Read {
            file,
            detail: error.to_string(),
        }),
    };
    let [network, milestones, genesis, exceptions] = FILES.map(read);
    parse(&CryptoTexts {
        network: network?,
        milestones: milestones?,
        genesis: genesis?,
        exceptions: exceptions?,
    })
}

/// The text of the optional `checkpoint.json` in `dir`: `None` when the file is not there.
pub fn read_checkpoint(dir: &Path) -> Result<Option<String>, CryptoFilesError> {
    match fs::read_to_string(dir.join(CHECKPOINT_FILE)) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(CryptoFilesError::Read {
            file: CHECKPOINT_FILE,
            detail: error.to_string(),
        }),
    }
}

/// The release checkpoint of the text `text` of `checkpoint.json`: `None` without a text, the
/// crypto crate's strict reading otherwise, whose refusal names the file.
pub fn parse_checkpoint(text: Option<&str>) -> Result<Option<Checkpoint>, CryptoFilesError> {
    text.map(Checkpoint::load)
        .transpose()
        .map_err(|source| CryptoFilesError::Config {
            file: CHECKPOINT_FILE,
            source,
        })
}

/// The JSON of `file`, whose text is `text`.
fn json(file: &'static str, text: &str) -> Result<Value, CryptoFilesError> {
    serde_json::from_str(text).map_err(|error| CryptoFilesError::Json {
        file,
        detail: error.to_string(),
    })
}

/// Check the four files' `texts` and load them: every file present, each one JSON, the strict
/// schema of the network, milestone and exceptions files, then the crypto crate's loaders of the
/// network and milestone files. The first refusal, in [`FILES`] order within each step, is
/// returned.
pub fn parse(texts: &CryptoTexts) -> Result<CryptoFiles, CryptoFilesError> {
    let all = [
        &texts.network,
        &texts.milestones,
        &texts.genesis,
        &texts.exceptions,
    ];
    let missing: Vec<&'static str> = (FILES.into_iter().zip(all))
        .filter_map(|(file, text)| text.is_none().then_some(file))
        .collect();
    let [
        Some(network),
        Some(milestones),
        Some(genesis),
        Some(exceptions),
    ] = all
    else {
        return Err(CryptoFilesError::Missing { files: missing });
    };
    let [network_file, milestones_file, genesis_file, exceptions_file] = FILES;
    let network_json = json(network_file, network)?;
    let milestones_json = json(milestones_file, milestones)?;
    let genesis = json(genesis_file, genesis)?;
    schema::check_network(&network_json)?;
    schema::check_milestones(&milestones_json)?;
    schema::check_exceptions(&json(exceptions_file, exceptions)?)?;
    let config = |file: &'static str| move |source| CryptoFilesError::Config { file, source };
    let network = Network::load(network).map_err(config(network_file))?;
    Ok(CryptoFiles {
        // The asset release's loader: `config.md`'s checks and the release's rules of its keys,
        // for this network's own chain id; a file without a key of the release loads as before.
        milestones: Milestones::load_seedbed(milestones, network.hrp, network.chain_id)
            .map_err(config(milestones_file))?,
        milestones_text: milestones.clone(),
        network,
        genesis,
    })
}

#[cfg(test)]
mod tests {
    use super::{is_digest, parse_checkpoint, read_checkpoint};

    #[test]
    fn the_checkpoint_file_is_optional_and_read_when_there() {
        let dir = std::env::temp_dir().join(format!(
            "heartwood-kernel-checkpoint-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(read_checkpoint(&dir), Ok(None));
        assert_eq!(parse_checkpoint(None), Ok(None));
        let text = r#"{"height":7,"blockId":"6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b","finalizedHeight":7}"#;
        std::fs::write(dir.join("checkpoint.json"), text).unwrap();
        let held = read_checkpoint(&dir).unwrap();
        assert_eq!(held.as_deref(), Some(text));
        let checkpoint = parse_checkpoint(held.as_deref()).unwrap().unwrap();
        assert_eq!((checkpoint.height, checkpoint.finalized_height), (7, 7));
        assert_eq!(checkpoint.block_id.as_bytes(), &[0x6b; 32]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_digest_is_sixty_four_lowercase_hexadecimal_digits() {
        let digest = "0123456789abcdef".repeat(4);
        assert!(is_digest(&digest));
        assert!(!is_digest(&digest[1..]));
        assert!(!is_digest(&format!("{digest}0")));
        assert!(!is_digest(&digest.to_uppercase()));
        assert!(!is_digest(&"g".repeat(64)));
        assert!(!is_digest(""));
    }
}
