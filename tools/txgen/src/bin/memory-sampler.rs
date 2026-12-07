//! `memory-sampler`: once a block, the resident memory and the store disk of the node processes a run
//! recorded, written as the file the soak's judge reads (see `heartwood_txgen::sampler`).
//!
//! ```text
//! memory-sampler --pids PIDS --out FILE --node 127.0.0.11:6003 --network devnet --address ADDRESS
//!                [--until-height H] [--stop-file FILE] [--interval-ms 1000]
//! memory-sampler --pids PIDS --out FILE --once --height 54          # one sample, nothing asked of a node
//! ```
//!
//! With `--node` the tip is read from the node's `/account/details` of `--address` (any account), and a
//! sample is taken for each new tip. The run ends at `--until-height`, when the `--stop-file` exists, or
//! when the node cannot be reached for `--max-failures` reads in a row. DEVNET ONLY.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use heartwood_txgen::api::{Http, account_state};
use heartwood_txgen::sampler::{preamble, read_targets, sample};
use heartwood_txgen::{Error, Result, fail};

#[derive(Debug, Parser)]
#[command(
    name = "memory-sampler",
    about = "Samples the resident memory and the store disk of a run's node processes, once a block (DEVNET ONLY)"
)]
struct Cli {
    /// The file of recorded processes: `name<TAB>pid[<TAB>store directory]` a line.
    #[arg(long)]
    pids: PathBuf,
    /// The file to write; rows are appended to one that exists.
    #[arg(long)]
    out: PathBuf,
    /// The API of a node to read the tip from.
    #[arg(long, requires_all = ["network", "address"], conflicts_with = "once")]
    node: Option<SocketAddr>,
    /// The network's name.
    #[arg(long)]
    network: Option<String>,
    /// Any account's address (Bech32m text): the answer for it carries the tip.
    #[arg(long)]
    address: Option<String>,
    /// Take one sample and end.
    #[arg(long, requires = "height")]
    once: bool,
    /// The height a `--once` sample is written under.
    #[arg(long)]
    height: Option<u32>,
    /// End when the tip reaches this height.
    #[arg(long)]
    until_height: Option<u32>,
    /// End when this file exists.
    #[arg(long)]
    stop_file: Option<PathBuf>,
    /// How long to wait between two reads of the tip.
    #[arg(long, default_value_t = 1000)]
    interval_ms: u64,
    /// End after this many reads of the tip fail in a row.
    #[arg(long, default_value_t = 30)]
    max_failures: u32,
    /// The `/proc` tree to read (a test's own).
    #[arg(long, default_value = "/proc")]
    proc: PathBuf,
}

fn append(out: &Path, text: &str) -> Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(out)
        .map_err(fail(&format!("opening {}", out.display())))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.flush())
        .map_err(fail(&format!("writing {}", out.display())))
}

fn take(cli: &Cli, height: u32) -> Result<usize> {
    let text =
        fs::read_to_string(&cli.pids).map_err(fail(&format!("reading {}", cli.pids.display())))?;
    let targets = read_targets(&text)?;
    let rows = sample(&cli.proc, &targets, height);
    let mut written = String::new();
    for row in &rows {
        written.push_str(&row.line());
        written.push('\n');
    }
    append(&cli.out, &written)?;
    Ok(rows.len())
}

fn run(cli: &Cli) -> Result<ExitCode> {
    if !cli.out.exists() {
        append(&cli.out, &preamble())?;
    }
    if cli.once {
        let height = cli
            .height
            .ok_or_else(|| Error("--once needs --height".to_owned()))?;
        let rows = take(cli, height)?;
        println!("memory-sampler\theight {height}\t{rows} rows");
        return Ok(ExitCode::SUCCESS);
    }
    let (Some(node), Some(network), Some(address)) = (cli.node, &cli.network, &cli.address) else {
        return Err(Error(
            "give --node with --network and --address, or --once".to_owned(),
        ));
    };
    let http = Http {
        node,
        timeout: Duration::from_secs(10),
    };
    let mut last: Option<u32> = None;
    let mut failures = 0_u32;
    let mut samples = 0_u64;
    loop {
        if cli.stop_file.as_ref().is_some_and(|f| f.exists()) {
            break;
        }
        match account_state(&http, network, address) {
            Ok(state) => {
                failures = 0;
                if last != Some(state.tip) {
                    last = Some(state.tip);
                    let rows = take(cli, state.tip)?;
                    samples += 1;
                    println!("memory-sampler\theight {}\t{rows} rows", state.tip);
                }
                if cli.until_height.is_some_and(|h| state.tip >= h) {
                    break;
                }
            }
            Err(error) => {
                failures += 1;
                eprintln!("memory-sampler: the tip was not read: {error}");
                if failures >= cli.max_failures {
                    println!("memory-sampler\tEND\t{samples} samples\tthe node was not reached");
                    return Ok(ExitCode::from(1));
                }
            }
        }
        std::thread::sleep(Duration::from_millis(cli.interval_ms));
    }
    println!("memory-sampler\tEND\t{samples} samples");
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run(&Cli::parse()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(1)
        }
    }
}
