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
    let mut relay = crate::config::RelayConfig::load_as(
        heartwood_kernel::config::Role::Core,
        &run.relay,
        &process,
        &home,
        &cwd,
    )?;
    relay.first_start_without_record = run.first_start_without_record;
    relay.never_signed = run.never_signed.clone();
    // Before any key file or passphrase is read: no core file, no attach, private directories
    // (the relay's launch does it again, which changes nothing).
    super::hardening::seed_holder(&relay.paths, &relay.network).map_err(CoreError::Config)?;
    check_forger(&relay, run.relay.passphrase_file.as_deref())?;
    Ok(super::relay::launch(
        heartwood_cli::Role::Core,
        relay,
        &run.relay,
    )?)
}

/// The forger of the core role `relay`, checked by the forger's rules before the relay's side
/// starts: its key file, opened with `passphrase_file` when one is given, `--never-signed` and its
/// signing record.
fn check_forger(
    relay: &crate::config::RelayConfig,
    passphrase_file: Option<&std::path::Path>,
) -> Result<(), CoreError> {
    let Some(forger) = relay.forger() else {
        return Ok(());
    };
    let dir = &forger.base.paths.config;
    let (network, token) = (&forger.base.network, &forger.base.token);
    super::forger::check_keys_in_dir(dir, network, token, passphrase_file)?;
    // A `--never-signed` address the key file does not hold is refused now, as the forger's
    // start refuses it, and not once the relay and its API are up.
    let loaded = heartwood_cli::config_forger::load(dir).map_err(super::forger::config)?;
    let held: Vec<_> = loaded.iter().map(|validator| validator.address).collect();
    let hrp = forger.crypto.network.hrp;
    super::forger::never_signed(forger.never_signed.as_deref(), &held, hrp)?;
    // So is a signing record that does not read, which would end the core once the relay is up.
    super::forger::check_record(dir, &forger.base.paths.data, network)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use heartwood_cli::config_forger;
    use heartwood_kernel::config::Role;
    use heartwood_primitives::{Address, Hrp};

    use super::*;
    use crate::app::testing::Tree;

    /// A core role of `name`, with the validator `held` in its forger's key file.
    fn core(name: &str, held: &str) -> (Tree, crate::config::RelayConfig) {
        let tree = Tree::new(name);
        let app: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(tree.config().join("app.json")).unwrap())
                .unwrap();
        let relay = app["relay"]["plugins"].as_array().unwrap().clone();
        let mut plugins = relay.clone();
        plugins.push(serde_json::json!({"package": "heartwood-forger"}));
        let forger = [serde_json::json!({"package": "heartwood-forger"})];
        let app = serde_json::json!({
            "relay": {"plugins": relay},
            "core": {"plugins": plugins},
            "forger": {"plugins": forger},
        });
        std::fs::write(tree.config().join("app.json"), app.to_string()).unwrap();
        let flags = config_forger::ValidatorFlags {
            address: Some(held.to_owned()),
            consensus_seed: Some("0b".repeat(32)),
            ..config_forger::ValidatorFlags::default()
        };
        config_forger::write(&tree.config(), &[flags], false).unwrap();
        let relay = tree.load_as(Role::Core);
        (tree, relay)
    }

    /// A `--never-signed` address that the core's key file does not hold is refused by the checks
    /// made before the relay and its API start, as the forger's own start refuses it.
    #[test]
    fn a_never_signed_address_the_core_does_not_hold_is_refused_before_the_relay_starts() {
        let held = Address::from_bytes([1; 32]).to_text(Hrp::Tice);
        let (_tree, mut relay) = core("core-never-signed", &held);
        check_forger(&relay, None).unwrap();
        relay.never_signed = Some(vec![held]);
        check_forger(&relay, None).unwrap();
        let other = Address::from_bytes([2; 32]).to_text(Hrp::Tice);
        relay.never_signed = Some(vec![other.clone()]);
        let refused = check_forger(&relay, None).unwrap_err().to_string();
        assert!(refused.contains(&other), "{refused}");
        assert!(refused.contains("does not hold"), "{refused}");
    }

    /// A signing record that does not read is refused by the checks made before the relay and its
    /// API start, and not by the core's forger once they are up.
    #[test]
    fn a_signing_record_that_does_not_read_is_refused_before_the_relay_starts() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let held = Address::from_bytes([1; 32]).to_text(Hrp::Tice);
        let (_tree, relay) = core("core-record", &held);
        let data = relay.forger().unwrap().base.paths.data.clone();
        for layout in ["signing-record-by-validator", "signing-record-by-key"] {
            let dir = data.join("forger").join(layout);
            let mut made = std::fs::DirBuilder::new();
            made.recursive(true).mode(0o700).create(&dir).unwrap();
            check_forger(&relay, None).unwrap();
            let file = dir.join(format!("{}.json", "00".repeat(32)));
            std::fs::write(&file, "{}").unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let refused = check_forger(&relay, None).unwrap_err().to_string();
        assert!(refused.contains("its mode is 644"), "{refused}");
    }
}
