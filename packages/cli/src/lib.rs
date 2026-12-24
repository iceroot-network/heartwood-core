//! `heartwood-cli`: the commands of Heartwood Core, without the node.
//!
//! The one `heartwood` binary (`heartwood-core`) parses its command tree with clap and calls this
//! crate for everything that is not a node process:
//!
//! - [`argv`]: the aliases of the command tree: the verb first (`start relay`, `stop all`, a bare
//!   `status`) and the colon spellings (`relay:start`), all rewritten to `relay start`.
//! - [`instance`]: an instance (token, network and role), its five directories, and its name
//!   `<token>-<network>-<role>`; explicit flags always win over `config.json`.
//! - [`supervisor`]: `heartwood supervise`, the built-in supervisor with pm2's restart rules, its
//!   lock, state file, service-manager record and output capture.
//! - [`instance_index`] and [`top`]: the index of started instances, and `top` over it.
//! - [`mod@env`], [`config`] and [`service`]: `env get|list|set|paths`, `config publish|forger` and
//!   `service install|uninstall` (systemd units, written only).
//! - [`process`] and [`process_table`]: the role commands `start`, `stop`, `restart`, `status` and
//!   `log`, and the process table that `status` prints; [`lifecycle`]: the plan and the order of
//!   several roles at once (`start all`, `stop all`, `restart all`) and the lines they print;
//!   [`systemctl`]: the same commands for a node a systemd unit runs, through `systemctl` and
//!   `journalctl`.
//! - [`key`]: `key new|encrypt|change-passphrase|inspect`, the encrypted key file's commands, over
//!   `heartwood-keystore` and a passphrase typed at the terminal or read from a private file.
//! - [`genesis`]: `genesis ceremony|request|attach|assemble|verify`, the commands of a distribution
//!   genesis ceremony (DRAFT profile).
//! - [`network`]: the file-writing side of `network generate`, with the devnet profile built in.
//! - [`doctor`]: `heartwood doctor`, read-only diagnostics of an instance, and its MCP server.
//! - [`open_files`]: a role's limit of open files, raised at its start, and what it needs.
//! - [`recovery`]: `pool clear` and `state clear`, the reference's markers, and the trust rule the
//!   relay applies to them at its start.
//! - `devnet` (feature `devnet`) and [`http`]: the local devnet library, mode B (one loopback
//!   address per node), and the loopback HTTP reads of a relay's API.
//! - [`seams`]: the instance, the traits between the parts (the process operations, the API reads
//!   and the chain generator) and the types they share; [`errors`]: the typed errors.
//!
//! The crate depends on the crypto crate and the kernel only, so it never links a node component.
//! Every child process is started with an explicit argv, never through a shell.
//!
//! Features: `devnet` (off by default) builds the devnet library; `test-child` builds the
//! supervisor tests' child binary, a test seam that a release build never has.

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

pub mod argv;
pub mod config;
pub mod config_forger;
#[cfg(feature = "devnet")]
pub mod devnet;
pub mod doctor;
pub mod env;
pub mod errors;
pub mod genesis;
pub mod host_lock;
pub mod http;
pub mod instance;
pub mod instance_index;
pub mod key;
mod key_prompt;
pub mod lifecycle;
pub mod network;
pub mod node_key;
pub mod open_files;
pub mod process;
pub mod process_table;
pub mod recovery;
pub mod seams;
pub mod service;
pub mod supervisor;
pub mod systemctl;
pub mod top;
pub mod update_run;

pub use crate::errors::{DevnetError, HttpError, InstanceError, NetworkError, ProcessError};
pub use crate::seams::{
    ApiBlock, ApiNodeStatus, ApiPeer, ChainGenerator, GenerateOptions, Generated,
    GeneratedValidator, Instance, NodeApi, ProcessOps, Profile, Role, StatusRow, SupervisedStatus,
};
