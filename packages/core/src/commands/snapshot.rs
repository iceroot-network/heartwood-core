//! `heartwood snapshot rollback`: the relay's stored chain rolled back to the last block of the
//! round before the requested height's round, as the reference's `snapshot:rollback` does, with
//! the relay's lock checked and then held for the whole command. Rollback is the only snapshot
//! command: the snapshot formats are not built.
//!
//! The command resolves the relay's instance, refuses while the relay runs (the reference's text,
//! with the instance's name), takes the relay's lock (and removes the pid file a relay that died
//! left, so that `relay stop` meanwhile signals nothing), reads the relay's configuration and crypto
//! files, and opens the store only when the data directory holds one of the configured network.
//! It logs the reference's lines through the logger (`<token>-<network>-snapshot` in the log
//! directory) and exits with 0 when it rolled back, 1 on every refusal. The next start of the
//! relay replays the chain to the target and writes the next round's rows again. Before the plan
//! is made the store's applied milestone entry at height 1 is compared with the first entry of
//! `crypto/milestones.json`, as at the start: a changed first entry, or a store that holds blocks
//! and no entry at height 1, refuses the rollback. Then, while a marker of an owed write of the
//! relay's finality anchor file is in the data directory or in the store's directory
//! (`finality-anchor.owed`), or either place cannot be looked at, the rollback is refused, whatever
//! its target, on every network. Then, on a network that enforces finality, a target below the
//! relay's finality anchor file is refused, naming the anchor, and so is a file the start would
//! refuse; without the file the rollback goes on. The file is never written here.

use std::fmt::Display;
use std::path::Path;
use std::process::ExitCode;

use clap::{Args, Subcommand};
use heartwood_blockchain::ChainStore;
use heartwood_blockchain::rollback;
use heartwood_cli::instance::{InstanceFlags, resolve};
use heartwood_cli::supervisor::{run_dir, signals::take_lock};
use heartwood_crypto::Milestones;
use heartwood_database::ChainRead;
use heartwood_database::{Reader, Settings};
use heartwood_kernel::config::Role;
use heartwood_kernel::log::Level;
use serde_json::json;

use crate::app::relay::process_context;
use crate::config::{Base, Package};

/// A snapshot command.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum SnapshotCommand {
    /// Roll the relay's stored chain back to the last block of a finished round.
    Rollback(RollbackFlags),
}

/// The flags of `snapshot rollback`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct RollbackFlags {
    /// The instance.
    #[command(flatten)]
    pub instance: InstanceFlags,
    /// The height to roll back to; its round's first block and the blocks above it go.
    #[arg(long, allow_negative_numbers = true)]
    pub height: Option<i64>,
    /// The number of blocks to roll back, when no height is given.
    #[arg(long, allow_negative_numbers = true)]
    pub number: Option<i64>,
}

/// Run `command`; the process's exit status.
pub fn run(command: SnapshotCommand) -> ExitCode {
    let SnapshotCommand::Rollback(flags) = command;
    match roll_back(&flags) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => crate::exit(Err(error)),
    }
}

/// The rollback `flags` ask for: whether it was made, else it was refused with the reference's
/// lines logged; an error when the command cannot run.
fn roll_back(flags: &RollbackFlags) -> Result<bool, String> {
    let (process, home, cwd) = process_context()?;
    let env = |name: &str| std::env::var(name).ok();
    let role = heartwood_cli::Role::Relay;
    let instance = resolve(role, &flags.instance, &env, &home, &cwd).map_err(text)?;
    super::core::refuse_running(&instance, &[heartwood_cli::Role::Core]).map_err(text)?;
    let settings = Settings::in_data_dir(&instance.paths.data);
    if !settings.path.is_file() {
        return Err(format!("there is no store in {}", settings.path.display()));
    }
    run_dir(&instance).map_err(text)?;
    let running = format!("The \"{}\" process is already running", instance.name());
    let _lock = take_lock(&instance.lock_path())
        .map_err(text)?
        .ok_or(running)?;
    // The lock is held, so a pid file that is there names no running relay but one that died
    // without removing it; it goes, so that `relay stop` never signals the process it names.
    let _ = std::fs::remove_file(instance.pid_path());
    let names = (Some(&*instance.token), Some(&*instance.network));
    let base = Base::load(Role::Relay, names, None, (&process, &home, &cwd))?;
    let files = crate::config::load_node_crypto(&base.network, &base.paths.config)?;
    let logger = base
        .app
        .plugins
        .iter()
        .find(|p| p.package == Package::Logger.name());
    let logger = logger.map_or_else(|| json!({}), |plugin| plugin.options.clone());
    let logger = crate::options::logger(&logger, &base.env).map_err(text)?;
    let stem = format!("{}-{}-snapshot", instance.token, instance.network);
    let _logs = heartwood_logger::init(&logger, &base.paths.log, &stem).map_err(text)?;
    let data = &instance.paths.data;
    let chain = (files.network.chain_id, files.network.genesis_hash);
    let request = (flags.height, flags.number);
    let mut logged = |level, line| log([(level, line)]);
    roll_back_in(data, chain, &files.milestones, request, &mut logged)
}

/// The rollback `request` asks for on the store of the data directory `data`, which must hold the
/// chain `(chain id, genesis hash)` of the network whose milestones are `milestones`: whether it
/// was made, else it was refused; each line is handed to `log` at its level as it comes, the first
/// lines before anything is deleted and the last after. An error when the store cannot be read, is
/// not this network's or has no block. The store, the anchor file and the markers of an owed write
/// of that file are all looked up from the one directory `data`. The request is judged before
/// anything is deleted ([`rollback::plan_judged`]): first the store's applied first milestone
/// entry against the first entry of `milestones`, then the plan, then the markers, on every
/// network, then, where `milestones` enforce finality, the anchor file.
///
/// # Errors
///
/// The store's error, or the text of a store that is not this network's or has no block.
pub fn roll_back_in(
    data: &Path,
    (chain_id, genesis_hash): (u64, Option<[u8; 32]>),
    milestones: &Milestones,
    request: (Option<i64>, Option<i64>),
    log: &mut dyn FnMut(Level, String),
) -> Result<bool, String> {
    let settings = Settings::in_data_dir(data);
    // Keep the instance lock throughout. Refusals must leave even a version 3 store untouched.
    let mut reader = Reader::for_recovery(&settings).map_err(text)?;
    let snapshot = reader.snapshot().map_err(text)?;
    let meta = snapshot.meta().map_err(text)?;
    let ours = |hash: &[u8; 32]| {
        meta.as_ref()
            .is_some_and(|meta| meta.chain_id == chain_id && meta.genesis_id == *hash)
    };
    let Some(genesis) = genesis_hash.filter(ours) else {
        return Err(format!(
            "{} is not this network's store",
            settings.path.display()
        ));
    };
    let tip = snapshot
        .last_block()
        .map_err(text)?
        .ok_or("the store has no block")?
        .block;
    let current = tip.height;
    // The first milestone entry is compared as at the start, a marker of an owed finality anchor
    // write refuses the rollback, and on a network that enforces finality the anchor file is
    // judged, before anything is deleted.
    let chain = (chain_id, genesis);
    let guarded = rollback::plan_judged(&snapshot, request, current, milestones, data, chain);
    let refused = match guarded {
        Ok(plan) => {
            drop(snapshot);
            drop(reader);
            let mut store = ChainStore::open(&settings).map_err(text)?;
            if store
                .database()
                .last_block()
                .map_err(text)?
                .map(|block| block.block)
                != Some(tip)
            {
                return Err("the store changed while planning the rollback".to_owned());
            }
            // The first lines are logged before anything is deleted, the last after.
            for line in plan.opening() {
                log(Level::Info, line);
            }
            match rollback::roll_back(&mut store, &plan) {
                Ok(rolled) => {
                    log(Level::Info, rolled.landing(&plan));
                    return Ok(true);
                }
                Err(error) => vec![
                    (Level::Error, "Rollback failed".to_owned()),
                    (Level::Error, text(error)),
                ],
            }
        }
        Err(refusal) => refusal.lines(),
    };
    for (level, line) in refused {
        log(level, line);
    }
    Ok(false)
}

/// An error's text.
fn text(error: impl Display) -> String {
    error.to_string()
}

/// Log `lines`, each at its level (the rollback's are info or error lines).
fn log(lines: impl IntoIterator<Item = (Level, String)>) {
    for (level, line) in lines {
        match level {
            Level::Error => heartwood_kernel::error!("{line}"),
            _ => heartwood_kernel::info!("{line}"),
        }
    }
}
