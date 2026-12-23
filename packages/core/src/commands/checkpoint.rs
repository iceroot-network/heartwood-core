//! `heartwood checkpoint show|verify`: the release checkpoint of a network (`docs/finality.md`
//! section 14.1, `checkpoint.json`) and the relay's stored chain against it.
//!
//! - `show` prints the checkpoint the release carries for the instance's network, or the one a
//!   development network's crypto directory holds: its height, block id, finalized height and
//!   source (`embedded`, or the file's path); `no checkpoint` when there is none. Exit 0; a
//!   checkpoint file that is refused is an error (exit 2).
//! - `verify` opens the relay's store read-only and reads the block at the checkpoint's height:
//!   `match` and `not reached` exit 0, `mismatch` exits 1; no checkpoint, no store or a store that
//!   cannot be read exits 2. It changes nothing and starts nothing.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand};
use heartwood_cli::instance::{InstanceFlags, resolve};
use heartwood_crypto::Checkpoint;
use heartwood_crypto::blocks::BlockId;
use heartwood_crypto::managers::CHECKPOINT_FILE;
use heartwood_database::{ChainRead, Reader, Settings};
use heartwood_kernel::config::Role;
use heartwood_kernel::config::embedded::{self, Source};
use heartwood_primitives::hex;
use serde_json::json;

use crate::app::relay::process_context;
use crate::config::Base;

/// A checkpoint command.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum CheckpointCommand {
    /// Print the network's release checkpoint (requires a relay profile from `config publish`).
    Show(ShowFlags),
    /// Check the relay's stored chain against the release checkpoint.
    Verify(VerifyFlags),
}

/// The flags of `checkpoint show`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct ShowFlags {
    /// The instance.
    #[command(flatten)]
    pub instance: InstanceFlags,
    /// Print JSON.
    #[arg(long)]
    pub json: bool,
}

/// The flags of `checkpoint verify`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct VerifyFlags {
    /// The instance.
    #[command(flatten)]
    pub instance: InstanceFlags,
}

/// What `verify` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The stored chain holds the checkpoint's block.
    Match {
        /// The checkpoint's height.
        height: u32,
    },
    /// The stored chain ends below the checkpoint's height.
    NotReached {
        /// The stored tip's height.
        tip: u32,
        /// The checkpoint's height.
        height: u32,
    },
    /// The stored block at the checkpoint's height is another.
    Mismatch {
        /// The checkpoint's height.
        height: u32,
        /// The stored block's id.
        stored: BlockId,
        /// The checkpoint's block id.
        expected: BlockId,
    },
}

impl Verdict {
    /// The line `verify` prints.
    pub fn line(&self) -> String {
        match self {
            Verdict::Match { height } => format!("match at height {height}"),
            Verdict::NotReached { tip, height } => format!("not reached: tip {tip} below {height}"),
            Verdict::Mismatch {
                height,
                stored,
                expected,
            } => format!(
                "mismatch at height {height}: stored {}, checkpoint {}",
                hex::encode(stored.as_bytes()),
                hex::encode(expected.as_bytes())
            ),
        }
    }

    /// The exit status: 1 for a mismatch, 0 otherwise.
    pub fn status(&self) -> u8 {
        u8::from(matches!(self, Verdict::Mismatch { .. }))
    }
}

/// The checkpoint of the network `network` whose crypto directory is `dir`, and its source:
/// `embedded` for a network the release carries, else the file's path.
pub fn read(network: &str, dir: &Path) -> Result<Option<(Checkpoint, String)>, String> {
    let checkpoint = crate::config::load_checkpoint(network, dir)?;
    let source = match embedded::source(network).map_err(|error| error.to_string())? {
        Source::Embedded(_) => "embedded".to_owned(),
        Source::Directory => dir.join(CHECKPOINT_FILE).display().to_string(),
    };
    Ok(checkpoint.map(|checkpoint| (checkpoint, source)))
}

/// The text `show` prints for `found`, as JSON when `as_json`.
pub fn shown(found: Option<&(Checkpoint, String)>, as_json: bool) -> String {
    match (found, as_json) {
        (None, false) => "no checkpoint".to_owned(),
        (None, true) => json!({ "checkpoint": null }).to_string(),
        (Some((checkpoint, source)), false) => format!(
            "height {}\nblockId {}\nfinalizedHeight {}\nsource {source}",
            checkpoint.height,
            hex::encode(checkpoint.block_id.as_bytes()),
            checkpoint.finalized_height
        ),
        (Some((checkpoint, source)), true) => json!({
            "height": checkpoint.height,
            "blockId": hex::encode(checkpoint.block_id.as_bytes()),
            "finalizedHeight": checkpoint.finalized_height,
            "source": source,
        })
        .to_string(),
    }
}

/// The stored chain of the store of `settings`, opened read-only, against `checkpoint`.
pub fn verify(settings: &Settings, checkpoint: &Checkpoint) -> Result<Verdict, String> {
    if !settings.path.is_file() {
        return Err(format!("there is no store in {}", settings.path.display()));
    }
    let reader = Reader::open(settings).map_err(|error| error.to_string())?;
    let height = checkpoint.height;
    let tip = reader.tip_height().map_err(|error| error.to_string())?;
    let tip = tip.ok_or("the store has no block")?;
    if tip < height {
        return Ok(Verdict::NotReached { tip, height });
    }
    let stored = (reader.block_id_at(height))
        .map_err(|error| error.to_string())?
        .map(BlockId::from_bytes)
        .ok_or_else(|| format!("the store holds no block at height {height}"))?;
    Ok(if stored == checkpoint.block_id {
        Verdict::Match { height }
    } else {
        Verdict::Mismatch {
            height,
            stored,
            expected: checkpoint.block_id,
        }
    })
}

/// Run `command`; the process's exit status.
pub fn run(command: CheckpointCommand) -> ExitCode {
    let (instance, as_json) = match &command {
        CheckpointCommand::Show(flags) => (&flags.instance, flags.json),
        CheckpointCommand::Verify(flags) => (&flags.instance, false),
    };
    let answer = located(instance).and_then(|(network, dir, data)| {
        let found = read(&network, &dir)?;
        if matches!(command, CheckpointCommand::Show(_)) {
            return Ok((shown(found.as_ref(), as_json), 0));
        }
        let (checkpoint, _) = found.ok_or("no checkpoint for this network")?;
        let verdict = verify(&Settings::in_data_dir(&data), &checkpoint)?;
        Ok((verdict.line(), verdict.status()))
    });
    match answer {
        Ok((text, status)) => {
            println!("{text}");
            ExitCode::from(status)
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

/// The network, the crypto directory and the data directory of the relay that `flags` name.
fn located(flags: &InstanceFlags) -> Result<(String, PathBuf, PathBuf), String> {
    let (process, home, cwd) = process_context()?;
    let env = |name: &str| std::env::var(name).ok();
    let instance = resolve(heartwood_cli::Role::Relay, flags, &env, &home, &cwd)
        .map_err(|error| error.to_string())?;
    let names = (Some(&*instance.token), Some(&*instance.network));
    let base = Base::load(Role::Relay, names, None, (&process, &home, &cwd))?;
    let crypto = base.paths.config.join("crypto");
    Ok((base.network, crypto, base.paths.data))
}
