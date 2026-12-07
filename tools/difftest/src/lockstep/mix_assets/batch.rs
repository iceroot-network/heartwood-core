//! The producer of the asset-mix chains of a corpus (`difftest lockstep batch --mix ac-N`,
//! `make lockstep-batch MIX=ac-N`): the chains of [`super::chains`] (the same generator, the same
//! judge) written as stored chains, so that a replay through the store can read them
//! (`difftest store crash`, `make crash-test`).
//!
//! A batch of `--count` chains with the seed `--seed` makes the chains `batch-<seed>-1` to
//! `batch-<seed>-<count>` in the directory `--out`. Chain `batch-<seed>-<n>` is the chain with index
//! `n - 1` of the milestone's run of [`super::chains`] for the numeric seed the text stands for
//! ([`seed_of`]). A chain's directory holds `genesis/<name>.json` and `chains/<name>.json` (the
//! form of the stored chains of `vectors/id`), `milestones.json`, the milestone file the chain runs under
//! (the asset switches of the milestone included), and `mix.json`, the counts per type the judge made. Nothing
//! else is written in `--out`, so a batch of one chain adds one directory.
//!
//! A chain the judge finds a difference on is not written and fails the batch. A chain below the
//! per-type minimums of the milestone's gate is written, with a `SHORT` line: the minimums are the
//! gate of `make l2-batch-ac`, which judges its own seeds, not a condition of a chain for a replay.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::json;
use sha2::{Digest, Sha256};

use super::chains::{self, ChainReport, Options};
use super::{MIN_APPLIED, MIN_REFUSED, types_up_to};
use crate::lockstep::fin_cmd::write_stored;
use crate::lockstep::slots::SlotRun;
use crate::n1::Res;
use crate::n1::mapping::SEATS;

/// The milestone file of a chain, in its directory.
pub const MILESTONES: &str = "milestones.json";

const USAGE: &str = "usage: difftest lockstep batch --mix ac-1|ac-2|ac-3|ac-4 --count N --seed S --out CORPUS [--rounds 5]";

/// What a batch was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batch {
    /// The milestone of the mix, 1 to 4.
    pub ac: u8,
    /// The number of chains.
    pub count: u64,
    /// The seed as it was given.
    pub seed: String,
    /// The directory the chains are written under.
    pub out: PathBuf,
}

/// The milestone a mix names (`ac-1` to `ac-4`).
pub fn mix_ac(mix: &str) -> Option<u8> {
    let digit = mix.strip_prefix("ac-")?;
    let ac: u8 = digit.parse().ok()?;
    (1..=4).contains(&ac).then_some(ac)
}

/// The numeric seed of the generator for the seed text of a batch: the number itself when the text is
/// one, otherwise the first eight bytes of the SHA-256 of the text (big-endian), so that `acc1` is
/// the same seed on every machine.
pub fn seed_of(text: &str) -> u64 {
    text.parse().unwrap_or_else(|_| {
        let digest = Sha256::digest(text.as_bytes());
        let mut bytes = [0_u8; 8];
        bytes.copy_from_slice(&digest[..8]);
        u64::from_be_bytes(bytes)
    })
}

/// The name of the chain `n` (from 1) of the batch with the seed text `seed`.
pub fn chain_name(seed: &str, n: u64) -> String {
    format!("batch-{seed}-{n}")
}

/// Write the chain `made` as the stored chain `name` under `out`: `out/<name>/genesis/<name>.json`,
/// `out/<name>/chains/<name>.json` and `out/<name>/mix.json`. Answers the chain's directory. A
/// directory that exists already is an error (a chain is never overwritten).
pub fn write_chain(
    mut made: SlotRun,
    report: &ChainReport,
    ac: u8,
    out: &Path,
    name: &str,
) -> Res<PathBuf> {
    let dir = out.join(name);
    if dir.exists() {
        return Err(format!(
            "{}: the chain directory exists already",
            dir.display()
        ));
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    made.name = name.to_owned();
    write_stored(&made, &dir)?;
    // The milestone file the engines loaded: the genesis file's `config` holds the finality values only.
    let entry = made.genesis.first_entry(SEATS, &made.milestone);
    let file = format!("{{\"milestones\":[{entry}]}}\n");
    let path = dir.join(MILESTONES);
    std::fs::write(&path, file).map_err(|e| format!("{}: {e}", path.display()))?;
    let counts: serde_json::Map<String, serde_json::Value> = types_up_to(ac)
        .into_iter()
        .map(|kind| {
            let count = report.tally.of(kind);
            (
                kind.to_owned(),
                json!({ "applied": count.applied, "refused": count.refused }),
            )
        })
        .collect();
    let mix = json!({
        "format": "heartwood-ac-mix-chain/1",
        "mix": format!("ac-{ac}"),
        "generated_as": report.name,
        "blocks": report.blocks,
        "paused": report.paused,
        "transactions_in_blocks": report.transactions,
        "differences": report.differences.len(),
        "shortfalls": report.shortfalls,
        "counts": counts,
    });
    let path = dir.join("mix.json");
    let mut text = serde_json::to_string_pretty(&mix).map_err(|e| e.to_string())?;
    text.push('\n');
    std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(dir)
}

/// Make the batch and write its chains: the number of chains written.
pub fn run(batch: &Batch) -> Res<u64> {
    let seed = seed_of(&batch.seed);
    let opts = Options {
        ac: batch.ac,
        seed,
        chains: batch.count,
    };
    println!(
        "lockstep batch: mix ac-{}, {} chains, seed {} (generator seed {seed}), out {}",
        batch.ac,
        batch.count,
        batch.seed,
        batch.out.display()
    );
    let mut written = 0;
    for index in 0..batch.count {
        let (report, made) = chains::one_chain_made(&opts, index)?;
        print!("{}", chains::render_chain(batch.ac, &report));
        let name = chain_name(&batch.seed, index + 1);
        if !report.differences.is_empty() {
            return Err(format!(
                "{name}: {} differences between the model and the node, the chain is not written",
                report.differences.len()
            ));
        }
        let dir = write_chain(made, &report, batch.ac, &batch.out, &name)?;
        println!(
            "lockstep batch: {name}: {} blocks written to {}",
            report.blocks,
            dir.display()
        );
        if !report.shortfalls.is_empty() {
            println!(
                "lockstep batch: {name}: SHORT of the per-type minimums ({MIN_APPLIED} applied, {MIN_REFUSED} refused of each of {} types; written all the same)",
                types_up_to(batch.ac).len()
            );
        }
        written += 1;
    }
    Ok(written)
}

/// `difftest lockstep batch|make ...`. Exit status 0 when every chain was written, 1 when a chain
/// could not be made or differed, 2 for a wrong command line and 3 for the oracle producer, which
/// this tree does not have (without `--mix`).
pub fn main(args: Vec<String>) -> ExitCode {
    let Some((verb, rest)) = args.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    if verb != "batch" {
        println!(
            "NOT RUNNABLE: lockstep {verb}: the producer that builds its transactions with the oracle is not in this tree; use `lockstep batch --mix ac-N`"
        );
        return ExitCode::from(3);
    }
    let (mut mix, mut count, mut seed, mut out, mut rounds) = (None, None, None, None, 5_u32);
    let mut args = rest.iter();
    while let Some(arg) = args.next() {
        let value = args.next();
        match (arg.as_str(), value) {
            ("--mix", Some(value)) => mix = Some(value.clone()),
            ("--count", Some(value)) => count = value.parse::<u64>().ok(),
            ("--seed", Some(value)) => seed = Some(value.clone()),
            ("--out", Some(value)) => out = Some(PathBuf::from(value)),
            ("--rounds", Some(value)) => rounds = value.parse().unwrap_or(0),
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let (Some(mix), Some(count), Some(seed), Some(out)) = (mix, count, seed, out) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let Some(ac) = mix_ac(&mix) else {
        eprintln!("lockstep batch: --mix {mix} is not ac-1, ac-2, ac-3 or ac-4");
        return ExitCode::from(2);
    };
    if count == 0 || seed.is_empty() || rounds != chains::ROUNDS {
        eprintln!(
            "lockstep batch: the asset mix makes chains of {} rounds, at least one of them\n{USAGE}",
            chains::ROUNDS
        );
        return ExitCode::from(2);
    }
    let waiting = super::plan(ac);
    for token in &waiting {
        println!("NOT RUNNABLE lockstep batch: token {token} is off");
    }
    if !waiting.is_empty() {
        return ExitCode::from(3);
    }
    match run(&Batch {
        ac,
        count,
        seed,
        out,
    }) {
        Ok(written) => {
            println!("lockstep batch: {written} chains written");
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("FAILED: lockstep batch: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mix_names_one_milestone_and_a_seed_text_one_number() {
        assert_eq!(mix_ac("ac-1"), Some(1));
        assert_eq!(mix_ac("ac-4"), Some(4));
        for bad in ["ac-0", "ac-5", "ac", "1", "AC-1", "ac-x", ""] {
            assert_eq!(mix_ac(bad), None, "{bad}");
        }
        assert_eq!(seed_of("17"), 17);
        assert_eq!(seed_of("acc1"), seed_of("acc1"));
        let seeds: std::collections::BTreeSet<u64> = ["acc1", "acc2", "acc3", "acc4"]
            .into_iter()
            .map(seed_of)
            .collect();
        assert_eq!(seeds.len(), 4);
        assert_eq!(chain_name("acc1", 1), "batch-acc1-1");
    }

    #[test]
    fn a_batch_without_a_mix_or_with_other_rounds_is_not_run() {
        let strings = |words: &[&str]| words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            format!("{:?}", main(strings(&["make"]))),
            format!("{:?}", ExitCode::from(3))
        );
        assert_eq!(
            format!(
                "{:?}",
                main(strings(&[
                    "batch", "--count", "1", "--seed", "a", "--out", "x"
                ]))
            ),
            format!("{:?}", ExitCode::from(2))
        );
        assert_eq!(
            format!(
                "{:?}",
                main(strings(&[
                    "batch", "--mix", "ac-1", "--count", "1", "--seed", "a", "--out", "x",
                    "--rounds", "6"
                ]))
            ),
            format!("{:?}", ExitCode::from(2))
        );
    }
}
