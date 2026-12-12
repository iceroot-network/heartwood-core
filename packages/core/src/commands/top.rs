//! `heartwood top`: the token's running instances across its networks, with `status`'s columns;
//! `--network` and `--role` narrow them, `--json` prints them as JSON. With none running it exits
//! 1, saying so (`[]` on standard output with `--json`).

use std::process::ExitCode;

use clap::Args;
use heartwood_cli::Role;

/// The flags of `top`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct Top {
    /// The token (default: heartwood, independent of config.json).
    #[arg(long)]
    pub token: Option<String>,
    /// Only the instances of this network.
    #[arg(long)]
    pub network: Option<String>,
    /// Only the instances of this role (relay, forger, core or indexer).
    #[arg(long, value_parser = |text: &str| text.parse::<Role>())]
    pub role: Option<Role>,
    /// The rows as JSON.
    #[arg(long)]
    pub json: bool,
}

/// Run `top`.
pub fn run(top: Top) -> ExitCode {
    let token = top
        .token
        .unwrap_or_else(|| heartwood_cli::instance::DEFAULT_TOKEN.to_owned());
    let root = heartwood_cli::instance_index::process_data_root(&token);
    let keep = |i: &heartwood_cli::Instance| {
        top.network.as_ref().is_none_or(|n| *n == i.network) && top.role.is_none_or(|r| r == i.role)
    };
    let rows = heartwood_cli::top::top_where(&token, &root, keep).map_err(|e| e.to_string());
    let table = rows.and_then(|rows| match (rows.is_empty(), top.json) {
        (true, true) => {
            print!("{}", heartwood_cli::process_table::render_json(&rows));
            Err(heartwood_cli::top::NONE_RUNNING.to_owned())
        }
        (true, false) => Err(heartwood_cli::top::NONE_RUNNING.to_owned()),
        (false, true) => Ok(heartwood_cli::process_table::render_json(&rows)),
        (false, false) => Ok(heartwood_cli::process_table::render(&rows)),
    });
    crate::exit(table.map(|text| print!("{text}")))
}
