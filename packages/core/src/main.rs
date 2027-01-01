//! The `heartwood` binary: the command tree of [`heartwood_core::commands`], with the reference's
//! colon spellings (`relay:run`) rewritten first.

#![deny(clippy::print_stdout, clippy::print_stderr)]

use std::process::ExitCode;

fn main() -> ExitCode {
    // A panic outside the signature dispatch ends the process, as `panic = "abort"` did before
    // the release profile unwound; the roles install it again, last, after their logger.
    heartwood_core::install_abort_hook();
    let args = std::env::args_os().collect::<Vec<_>>();
    if let Some(status) = heartwood_core::commands::history_upgrade(&args) {
        return status;
    }
    match heartwood_core::commands::parse(args) {
        Ok(command) => heartwood_core::commands::run(command),
        Err(error) => {
            // clap writes its own help and error text, with its exit status.
            let status = u8::try_from(error.exit_code()).unwrap_or(2);
            heartwood_cli::output::keep(error.print());
            heartwood_cli::output::ended(ExitCode::from(status), 1)
        }
    }
}
