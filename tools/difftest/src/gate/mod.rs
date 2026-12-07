//! The gate record every gate command writes ([`record`]) and the command that writes it, `gate
//! record` ([`make_record`]), with a long run's ledger entry ([`ledger`]).
//!
//! The commands that read the records back (`gate ledger`, `gate baseline`, `gate coverage`,
//! `gate register`, `gate harden`) and the files they use (`baseline.rs`, `coverage.rs`,
//! `evidence.rs`, `harden.rs`, `needs.rs`, `register.rs`, `totals.rs`, and `documented.rs` for the
//! earlier harness's named differences) stay in the tree, unlisted, until the milestone that
//! rewrites them for the IceRoot formats brings each back.

mod build;
pub mod closure;
pub mod criteria;
pub mod error;
pub mod flags;
pub mod git;
pub mod ledger;
pub mod make_record;
pub mod names;
pub mod output;
pub mod record;
pub mod store;
pub mod time;

use error::{Error, Result};

pub use ledger::{LEDGER_FORMAT, LedgerEntry, LedgerKind};
pub use record::{Counts, GateRecord, GateResult, RECORD_FORMAT};

/// Run a gate command, `verb` with its arguments; whether it did what it was asked to. Only
/// `record` exists today.
pub fn run(verb: &str, args: &[String]) -> Result<bool> {
    match verb {
        "record" => make_record::run(args),
        other => Err(Error::Usage(format!(
            "unknown gate command {other}: record (the others return at a later milestone)"
        ))),
    }
}
