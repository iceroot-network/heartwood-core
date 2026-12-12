//! The core role's composition root: one process holding the relay's and the forger's locks of
//! its instance besides its own ([`heartwood_cli::Role::also_locks`]), the relay's components and
//! then the forger, the forger reaching its relay on loopback with the relay's node id pinned.
//!
//! The process holds a node key and consensus seeds, so it takes the precautions of a seed holder
//! first. `relay::launch` runs the relay's side and, for this role, the forger of the same
//! instance in the same runtime ([`super::forger::attach`]); a signal stops the forger, then the
//! relay in order.

use thiserror::Error;

use crate::app::forger::ForgerError;
use crate::app::relay::RelayError;
use crate::commands::core::CoreRun;

/// The core role could not start, or stopped on a fatal error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreError {
    /// The configuration was refused.
    #[error("{0}")]
    Config(String),
    /// The relay's side failed.
    #[error(transparent)]
    Relay(#[from] RelayError),
    /// The forger's side failed.
    #[error(transparent)]
    Forger(#[from] ForgerError),
}

impl crate::Exit for CoreError {
    fn status(&self) -> u8 {
        match self {
            CoreError::Relay(error) => error.status(),
            _ => 1,
        }
    }
}

/// Run the core role with the flags `run` until a signal or a fatal error, with the process's
/// environment and directories, as `relay run` and `forger run` do.
pub fn run_core(run: &CoreRun) -> Result<(), CoreError> {
    let (process, home, cwd) = super::relay::process_context().map_err(CoreError::Config)?;
    let relay = crate::config::RelayConfig::load_as(
        heartwood_kernel::config::Role::Core,
        &run.relay,
        &process,
        &home,
        &cwd,
    )?;
    // Before any key file or passphrase is read: no core file, no attach, private directories
    // (the relay's launch does it again, which changes nothing).
    super::hardening::seed_holder(&relay.paths, &relay.network).map_err(CoreError::Config)?;
    // The forger's key file is checked by the forger's rules before the relay's side starts.
    if let Some(forger) = relay.forger() {
        let dir = &forger.base.paths.config;
        let network = &forger.base.network;
        super::forger::check_keys_in_dir(
            dir,
            network,
            &forger.base.token,
            run.relay.passphrase_file.as_deref(),
        )?;
    }
    Ok(super::relay::launch(
        heartwood_cli::Role::Core,
        relay,
        &run.relay,
    )?)
}
