//! `heartwood-core`: the `heartwood` binary's library, a relay's and a forger's process.
//!
//! - [`commands`]: the command tree, one module per family (`relay`, `forger`, `network`,
//!   `devnet`, the hidden `supervise`).
//! - [`config`]: both roles' configuration, read before anything starts; [`options`]: the
//!   components' options the relay reads itself.
//! - [`app`]: the relay's composition root ([`app::relay`]), the forger's ([`app::forger`]) and
//!   the core role's ([`app::core`]), with the node's wire ([`app::transport`]), its chain as the
//!   client reads it ([`app::chain`]), the services the server reads ([`app::services`]), the
//!   rounds ([`app::rounds`]), the network's files ([`app::network`]) and the precautions of a
//!   process that holds a seed ([`app::hardening`]).
//! - [`doctor_view`]: the node as `heartwood doctor` reads it, through the node's own loaders.
//! - [`lock`]: the process lock of each role.
//! - [`signals`]: the signals and the graceful shutdown.
//! - `harness` (feature `difftest`): the harness's digest and block files, its network-state
//!   record and its seed.
//!
//! Features: `devnet` (off by default; the devnet tooling builds with it) adds the `devnet` commands and a devnet node's addressing.
//! `difftest` adds the harness's flags of `relay run` (a digest line per state change, the applied
//! blocks' bytes, and one seed that skips the address rules) and its directory variable, test
//! seams that only the harness's builds enable; a release build never has them.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod app;
pub mod commands;
pub mod config;
pub mod doctor_view;
#[cfg(feature = "difftest")]
pub mod harness;
pub mod lock;
pub mod markers;
pub mod options;
pub mod seed_refresh;
mod selftest;
#[cfg(feature = "difftest")]
mod selftest_seams;
pub mod signals;
pub mod unlock;
pub mod update_fetch;

pub use self::selftest::install_abort_hook;

use std::process::ExitCode;

/// The version a Heartwood node reports: the plain crate version, the one the supervisor records
/// ([`heartwood_cli::supervisor::VERSION`]). The nodes of `v0.1.0-testnet.1` reported
/// `4.3.1-heartwood.<crate version>` ([`heartwood_kernel::utils::release`]).
pub const VERSION: &str = heartwood_cli::supervisor::VERSION;

/// The release this binary was built as (`v0.1.0-testnet.3`), stamped by the release build through
/// the `HEARTWOOD_RELEASE` variable; `None` for a binary built without it (by hand, or a release up
/// to `v0.1.0-testnet.2`). It is shown by `version --verbose` and read by `update`, and it never
/// reaches [`VERSION`], the peer hello or the version gate.
pub const RELEASE: Option<&str> = match option_env!("HEARTWOOD_RELEASE") {
    Some(stamp) if !stamp.is_empty() => Some(stamp),
    _ => None,
};

/// The exit status of a command's `result`: 0, or 1 with the error printed.
pub fn exit<E: std::fmt::Display>(result: Result<(), E>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(1)
        }
    }
}

/// An error that says what status the process exits with.
pub trait Exit {
    /// The exit status: 1 for an ordinary failure, 70 for a conservation violation.
    fn status(&self) -> u8;
}

/// The exit status of a role's `result`: 0, or the error's own status with the error printed.
pub fn exit_with_status<E: std::fmt::Display + Exit>(result: Result<(), E>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(error.status())
        }
    }
}

#[cfg(test)]
mod version_tests {
    use super::VERSION;
    use heartwood_p2p_wire::hello::MAX_VERSION_LEN;

    #[test]
    fn the_version_fits_the_hellos_version_field_and_is_printable_ascii() {
        assert!(
            (1..=MAX_VERSION_LEN).contains(&VERSION.len()),
            "{VERSION} is {} bytes; the hello holds 1 to {MAX_VERSION_LEN}",
            VERSION.len()
        );
        assert!(VERSION.bytes().all(|byte| (0x20..=0x7e).contains(&byte)));
    }
}
