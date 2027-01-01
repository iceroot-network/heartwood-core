//! `heartwood snapshot rollback`: the relay's stored chain rolled back to the last block of the
//! round before the requested height's round, as the reference's `snapshot:rollback` does, with
//! the relay's lock checked and then held for the whole command. Rollback is the only snapshot
//! command: the snapshot formats are not built.
//!
//! The command resolves the relay's instance, refuses while the relay runs (the reference's text,
//! with the instance's name), takes the relay's lock (and removes the pid file a relay that died
//! left, so that `relay stop` meanwhile signals nothing), reads the relay's configuration and crypto
//! files, and opens the store only when the data directory holds one of the configured network.
//! The instance whose store it is about is the first line of its output.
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
//! refuse; without the file the rollback goes on. The file is never written here. Last, a
//! rollback that removes more blocks than `databaseRollback.maxBlockRewind` of the
//! `heartwood-blockchain` entry in the `relay` profile of `app.json` allows (10,000 by default;
//! that profile counts on a host that runs a core too) is refused.

use std::fmt::Display;
use std::path::Path;
use std::process::ExitCode;

use clap::{Args, Subcommand};
use heartwood_blockchain::{BlockchainOptions, ChainStore};
use heartwood_blockchain::{milestones, rollback};
use heartwood_cli::doneln;
use heartwood_cli::instance::{InstanceFlags, resolve};
use heartwood_cli::recovery::Confirm;
use heartwood_cli::supervisor::{run_dir, signals::take_lock};
use heartwood_crypto::{Milestones, managers::config::SEALING_HEIGHT};
use heartwood_database::ChainRead;
use heartwood_database::{Reader, Settings};
use heartwood_kernel::config::CryptoFiles;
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
    run_with(flags, None)
}

/// An update may offer a guarded rollback in the verified release.
pub(super) fn run_with(flags: RollbackFlags, offer: Option<&mut dyn Confirm>) -> ExitCode {
    match roll_back(&flags, offer) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => crate::exit(Err(error)),
    }
}

fn roll_back(flags: &RollbackFlags, offer: Option<&mut dyn Confirm>) -> Result<bool, String> {
    let request = (flags.height, flags.number);
    let (process, home, cwd) = process_context()?;
    let env = |name: &str| std::env::var(name).ok();
    let role = heartwood_cli::Role::Relay;
    let instance = resolve(role, &flags.instance, &env, &home, &cwd).map_err(text)?;
    // A core or an indexer of the instance holds the relay's lock while it runs: it is named.
    super::core::refuse_running(&instance, &role.held_by()).map_err(text)?;
    let settings = Settings::in_data_dir(&instance.paths.data);
    if SEALING_HEIGHT.is_none() && !settings.path.is_file() {
        return Err(format!("there is no store in {}", settings.path.display()));
    }
    doneln!("instance: {}-{}", instance.token, instance.network);
    run_dir(&instance).map_err(text)?;
    let running = format!("The \"{}\" process is already running", instance.name());
    let _locks = if offer.is_some() {
        crate::app::store_upgrade::lock_roles(&instance)?
    } else {
        let lock = take_lock(&instance.lock_path()).map_err(text)?;
        vec![lock.ok_or(running)?]
    };
    // The lock is held, so a pid file that is there names no running relay but one that died
    // without removing it; it goes, so that `relay stop` never signals the process it names.
    let _ = std::fs::remove_file(instance.pid_path());
    let names = (Some(&*instance.token), Some(&*instance.network));
    let base = Base::load(Role::Relay, names, None, (&process, &home, &cwd))?;
    let files = crate::config::load_node_crypto(&base.network, &base.paths.config)?;
    let options = |package: Package| {
        let mut plugins = base.app.plugins.iter();
        let plugin = plugins.find(|p| p.package == package.name());
        plugin.map_or_else(|| json!({}), |plugin| plugin.options.clone())
    };
    let logger = crate::options::logger(&options(Package::Logger), &base.env).map_err(text)?;
    let bounds = crate::options::blockchain(&options(Package::Blockchain)).map_err(text)?;
    let request = (request, bounds.database_rollback.max_block_rewind);
    let stem = format!("{}-{}-snapshot", instance.token, instance.network);
    let _logs = heartwood_logger::init(&logger, &base.paths.log, &stem).map_err(text)?;
    let data = &instance.paths.data;
    let chain = (files.network.chain_id, files.network.genesis_hash);
    if let Some(height) = SEALING_HEIGHT {
        crate::selftest::at_start("snapshot rollback").map_err(text)?;
        let stores = crate::app::generation::selected(data)?;
        return roll_back_at(
            (data, &stores),
            chain,
            &files.milestones,
            request,
            Some((height, &files, &instance.token)),
            &mut log,
            offer,
        );
    }
    guarded(data, chain, &files.milestones, request, &mut log, offer)
}

/// The rollback `request` asks for on the store of the data directory `data`, which must hold the
/// chain `(chain id, genesis hash)` of the network whose milestones are `milestones`: whether it
/// was made, else it was refused; each line is handed to `log` at its level as it comes, the first
/// lines before anything is deleted and the last after. An error when the store cannot be read, is
/// not this network's or has no block. The store, the anchor file and the markers of an owed write
/// of that file are all looked up from the one directory `data`. The request is judged before
/// anything is deleted ([`rollback::plan_judged`]): first the store's applied first milestone
/// entry against the first entry of `milestones`, then the plan, then the markers, on every
/// network, then, where `milestones` enforce finality, the anchor file, then the default bound
/// of `databaseRollback.maxBlockRewind` ([`rollback::within_bound`]).
///
/// # Errors
///
/// The store's error, or the text of a store that is not this network's or has no block.
pub fn roll_back_in(
    data: &Path,
    chain: (u64, Option<[u8; 32]>),
    milestones: &Milestones,
    request: (Option<i64>, Option<i64>),
    log: &mut dyn FnMut(Level, String),
) -> Result<bool, String> {
    let bounds = BlockchainOptions::default().database_rollback;
    let request = (request, bounds.max_block_rewind);
    guarded(data, chain, milestones, request, log, None)
}

/// In offer mode derive the request from the store alone. A clean store needs no action. A plan
/// that removes more than `rewind` blocks is refused before anything is deleted.
pub fn guarded(
    data: &Path,
    (chain_id, genesis_hash): (u64, Option<[u8; 32]>),
    milestones: &Milestones,
    (request, rewind): ((Option<i64>, Option<i64>), u32),
    log: &mut dyn FnMut(Level, String),
    offer: Option<&mut dyn Confirm>,
) -> Result<bool, String> {
    if SEALING_HEIGHT.is_some() {
        return Err("a configured rollback requires the selected profile".into());
    }
    roll_back_at(
        (data, data),
        (chain_id, genesis_hash),
        milestones,
        (request, rewind),
        None,
        log,
        offer,
    )
}

fn roll_back_at(
    roots: (&Path, &Path),
    (chain_id, genesis_hash): (u64, Option<[u8; 32]>),
    milestones: &Milestones,
    (request, rewind): ((Option<i64>, Option<i64>), u32),
    history: Option<(u32, &CryptoFiles, &str)>,
    log: &mut dyn FnMut(Level, String),
    offer: Option<&mut dyn Confirm>,
) -> Result<bool, String> {
    let (data, stores) = roots;
    let settings = Settings::in_data_dir(stores);
    if history.is_some() && !settings.path.is_file() {
        return Err(format!("there is no store in {}", settings.path.display()));
    }
    let mut reader = match history {
        Some((height, _, _)) => Reader::open_sealing(&settings, height),
        None => Reader::for_recovery(&settings),
    }
    .map_err(text)?;
    let snapshot = reader.snapshot().map_err(text)?;
    let meta = snapshot.meta().map_err(text)?;
    let Some(genesis) = genesis_hash
        .filter(|id| meta.is_some_and(|m| m.chain_id == chain_id && m.genesis_id == *id))
    else {
        return Err(format!(
            "{} is not this network's store",
            settings.path.display()
        ));
    };
    let last = snapshot.last_block().map_err(text)?;
    let tip = last.ok_or("the store has no block")?.block;
    let current = tip.height;
    // The first milestone entry is compared as at the start, a marker of an owed finality anchor
    // write refuses the rollback, and on a network that enforces finality the anchor file is
    // judged, before anything is deleted.
    let chain = (chain_id, genesis);
    let request = if offer.is_some() {
        let stored = snapshot.milestone_entries().map_err(text)?;
        let entries = milestones::entry_rows(milestones);
        let Some(height) = milestones::first_changed(&stored, &entries, current) else {
            return Ok(true);
        };
        let error = heartwood_blockchain::StartError::Milestones { height };
        if stored.iter().any(|entry| entry.height == height) {
            return Err(text(error));
        }
        log(Level::Error, text(error));
        (Some(i64::from(height)), None)
    } else {
        request
    };
    let guarded = rollback::plan_judged_in(&snapshot, request, current, milestones, roots, chain);
    let guarded = guarded.and_then(|plan| rollback::within_bound(plan, rewind));
    let refused = match guarded {
        Ok(plan) => {
            if let Some(input) = offer {
                let (height, target, path) = (plan.requested, plan.target, data.display());
                let question = format!(
                    "Run `heartwood snapshot rollback --height {height}` in {path}? This rewinds the tip from {current} to {target}. Confirm only after backing up."
                );
                if input.confirm(&question) != Some(true) {
                    return Err("chain rollback declined".into());
                }
            }
            drop(snapshot);
            drop(reader);
            let mut store = match history {
                Some((height, _, _)) => ChainStore::open_sealing(&settings, height),
                None => ChainStore::open(&settings),
            }
            .map_err(text)?;
            let last = store.database().last_block().map_err(text)?;
            if last.map(|b| b.block) != Some(tip) {
                return Err("the store changed while planning the rollback".to_owned());
            }
            if let Some((_, files, token)) = history {
                use crate::app::network::{NetworkRules, pinned_genesis};
                let (pin, bytes) = pinned_genesis(files)?;
                let rules = NetworkRules::for_profile(files, &pin, token)?;
                let db = store.database();
                heartwood_blockchain::restore::check_before_clear(db, &rules, &pin, &bytes)
                    .map_err(text)?;
                // Recheck debt and the stable anchor after the potentially long replay.
                crate::app::generation::no_debt(data, stores)?;
                let floor = db.history_floor().map_err(text)?;
                crate::app::generation::check_anchor(data, chain_id, &pin.genesis_hash, db, floor)?;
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
fn log(level: Level, line: String) {
    match level {
        Level::Error => heartwood_kernel::error!("{line}"),
        _ => heartwood_kernel::info!("{line}"),
    }
}

#[cfg(test)]
mod tests;
