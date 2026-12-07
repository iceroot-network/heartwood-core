//! `difftest`: the command line of the harness.
//!
//! ```text
//! difftest id-vec [--gate G-VEC|all] [--class I01[,I02...]] [--dir vectors/id] [--strict]
//! difftest ac-vectors [--ac 1|2|3|4] [--class ac-fields[,ac-ids...]] [--dir DIR] [--strict]
//! difftest ac-replay-model --corpus DIR [--strict]
//! difftest ac-l1 --class assets|time_lock|htlc|swap [--seqs N] [--seed S] [--ops N]
//! difftest ac-l2 --ac 1|2|3|4 [--seed S] [--chains N]
//! difftest ac-n1 [--prev COMMIT] [--ac N] [--chains N] [--seed S] [--rounds R] [--work DIR] [--prev-bin FILE] [--provisional]
//! difftest ac-trace --traces FILE|DIR [--model escrow.qnt | --locks S:R:E,...] [--min N] [--jobs N]
//! difftest ac-twin [--plan FILE]...
//! difftest ac-l2h-900 [--plan FILE] [--chains N] [--cases N] [--seed S] [--jobs N]
//! difftest id-props [--cases N] [--seed S]
//! difftest id-model [--seqs N] [--seed S]
//! difftest live-id plan|run|judge|sync-measure|crash|drill|down ...   (built, not run; see live/id_cmd.rs)
//! difftest fin-lockstep run|batch|write ...   (headless chains by slot; see lockstep/fin_cmd.rs)
//! difftest finality compare run|batch|abstract|gate|proof ...   (the finality crate's tally, set-change worlds and proof rules against the reference; see lockstep/finality_cmd.rs)
//! difftest finality proof-real --dir RUN [--crypto DIR] [--out FILE]   (the proofs a relay served, judged in Rust and by the reference; see lockstep/proof_real.rs)
//! difftest n1-batch [--count N] [--seed S] [--file F]... [--dir D] [--out FILE]
//! difftest n1-check F...
//! difftest n1-id F...
//! difftest n1-draw --seed TAG --out FILE
//! difftest lockstep batch --mix ac-1|ac-2|ac-3|ac-4 --count N --seed S --out CORPUS   (asset-mix chains written as stored chains; see lockstep/mix_assets/batch.rs)
//! difftest store crash CORPUS/NAME --kills K [--seed S] [--runtime] [--work DIR] [--strict]   (the chain replayed through the store in a child killed K times; see store_crash.rs)
//! difftest gate record --target T --command C --exit N --started S --finished F --out DIR [...]
//! ```
//!
//! Runs the records of the specification vectors that the manifest assigns to the gate (every row
//! without `--gate`) against Heartwood's code and prints the counts per class. The exit status is 1
//! when a record fails (also when the named test of a judged row ran and failed, or timed out);
//! with `--strict` it is 1 also when any selected record is not a full pass (partial, not
//! implemented, or held back), which is the condition of a gate.
//!
//! A manifest row with `judged_in` names the test that judges its records. When the selection takes
//! such a row, the command runs that test (`cargo test` for the file) in the same invocation; the
//! records count as judged in it only if it passed and judged as many records as the row counts,
//! and the report shows them under their own name, apart from the passes. A test that ran and
//! failed, or that does not finish within 2400 s and is killed, makes its records failures (report
//! words FAILED and TIMED OUT); a test that did not run (it did not build, no test ran) is NOT RUN
//! and leaves the records not implemented.
//!
//! `ac-vectors` runs the candidate vectors of the asset layer (`vectors/ac`) the same way: `--ac n`
//! takes the records of the milestones 1 to n, and the exit status is 1 when a record fails, or with
//! `--strict` when any record of the selection is not a full pass (see `ac_vectors`).
//!
//! `ac-replay-model` reads the fuzz corpus of the asset decode targets under DIR (one directory per
//! target) with the production readers and with the model's decoder. The exit status is 1 when the
//! two answer a question differently, 2 when no question was asked (a replay of nothing is not a
//! pass), and with `--strict` 1 also when a target has no corpus or cannot be asked of the model.
//!
//! `ac-n1` is the asset stage's comparison with the previous release: this release's chains (no asset
//! operations; a fifth of them cross the activation) replayed by the previous release's replayer and by
//! this one, per-height digests compared (see `levels/nminus1_run.rs`). The commit of that release is
//! `--prev`, or the integrator's release file; with neither the command says NOT RUNNABLE for the token
//! `prev-release`. Its exit status is 1 whenever the run is not complete.

use std::path::PathBuf;
use std::process::ExitCode;

use heartwood_difftest::ac_vectors;
use heartwood_difftest::id_vectors::{self, Selection, Vectors};
use heartwood_difftest::{id_model, id_model_progress};

const USAGE: &str =
    "usage: difftest id-vec [--gate G-VEC|all] [--class I01[,I02...]] [--dir DIR] [--strict]";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("id-vec") => id_vec(args.collect()),
        Some("ac-vectors") => ac_vec(args.collect()),
        Some("ac-replay-model") => ac_replay_model(args.collect()),
        Some("ac-l1") => ac_l1(args.collect()),
        Some("ac-l2") => ac_l2(args.collect()),
        Some("ac-n1") => ac_n1(args.collect()),
        Some("ac-trace") => heartwood_difftest::ac_trace::main(args.collect()),
        Some("ac-twin") => heartwood_difftest::ac_trace_plan::twin_main(args.collect()),
        Some("ac-l2h-900") => heartwood_difftest::ac_trace_900::main(args.collect()),
        Some("ac-api") => heartwood_difftest::ac_api::main(args.collect()),
        Some("ac-live") => heartwood_difftest::live_id::ac_plan::main(args.collect()),
        Some("ac-stage") => heartwood_difftest::live_id::ac_ladder::main(args.collect()),
        Some("id-props") => id_props(args.collect()),
        Some("id-model") => id_model(args.collect()),
        Some("live-id") => heartwood_difftest::live_id::cmd::main(args.collect()),
        Some("fin-lockstep") => heartwood_difftest::lockstep::fin_cmd::main(args.collect()),
        Some("finality") => heartwood_difftest::lockstep::finality_cmd::main(args.collect()),
        Some(command @ ("n1-batch" | "n1-check" | "n1-id" | "n1-draw")) => {
            heartwood_difftest::n1::batch::main(command, args.collect())
        }
        Some("lockstep") => heartwood_difftest::lockstep::mix_assets::batch::main(args.collect()),
        Some("store") => heartwood_difftest::store_crash::main(args.collect()),
        Some("gate") => gate(args.collect()),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// `difftest gate record ...`: write one gate record (see `gate/make_record.rs`). The exit status
/// is 1 when the record was not written as asked and 2 when the command line is wrong.
fn gate(args: Vec<String>) -> ExitCode {
    let Some((verb, rest)) = args.split_first() else {
        eprintln!("usage: difftest gate record ARG...");
        return ExitCode::from(2);
    };
    match heartwood_difftest::gate::run(verb, rest) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("gate: {error}");
            ExitCode::from(2)
        }
    }
}

fn id_vec(args: Vec<String>) -> ExitCode {
    let mut selection = Selection::default();
    let mut dir = id_vectors::default_dir();
    let mut strict = false;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == "--strict" {
            strict = true;
            continue;
        }
        match (arg.as_str(), args.next()) {
            ("--gate", Some(value)) if !value.is_empty() => selection.gate = Some(value),
            ("--class", Some(value)) => {
                selection.classes = value.split(',').map(str::to_owned).collect();
            }
            ("--dir", Some(value)) => dir = PathBuf::from(value),
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    if std::fs::canonicalize(&dir).ok() != std::fs::canonicalize(id_vectors::default_dir()).ok() {
        eprintln!(
            "id-vec: note: the operations that read a stored chain, a genesis file or the signing fixture read them from the repository's vectors/id, not from {}",
            dir.display()
        );
    }
    let vectors = match Vectors::load(&dir) {
        Ok(vectors) => vectors,
        Err(message) => {
            eprintln!("id-vec: {message}");
            return ExitCode::from(2);
        }
    };
    let unknown = vectors.unknown_classes(&selection);
    if !unknown.is_empty() {
        eprintln!("id-vec: no such class: {}", unknown.join(", "));
        return ExitCode::from(2);
    }
    let report = id_vectors::run(&vectors, &selection);
    print!("{}", report.render());
    if report.totals().total() == 0 {
        eprintln!("id-vec: the selection took no record");
        return ExitCode::from(2);
    }
    if report.fails(strict) {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// `difftest ac-vectors`: the candidate vectors of the asset layer against the production code.
fn ac_vec(args: Vec<String>) -> ExitCode {
    const USAGE: &str = "usage: difftest ac-vectors [--ac 1|2|3|4] [--class C[,C...]] [--dir DIR] [--strict] (a gate run is --strict)";
    let mut selection = ac_vectors::Selection::default();
    let mut strict = false;
    let mut dir: Option<PathBuf> = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == "--strict" {
            strict = true;
            continue;
        }
        match (arg.as_str(), args.next()) {
            ("--ac", Some(value)) if matches!(value.as_str(), "1" | "2" | "3" | "4") => {
                selection.ac = value.parse().ok();
            }
            ("--class", Some(value)) => {
                selection.classes = value.split(',').map(str::to_owned).collect();
            }
            ("--dir", Some(value)) if !value.is_empty() => dir = Some(PathBuf::from(value)),
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let loaded = match &dir {
        Some(dir) => ac_vectors::Vectors::stored_in(dir),
        None => ac_vectors::Vectors::stored(),
    };
    let vectors = match loaded {
        Ok(vectors) => vectors,
        Err(message) => {
            eprintln!("ac-vectors: {message}");
            return ExitCode::from(2);
        }
    };
    if let Some(unknown) =
        (selection.classes.iter()).find(|class| !vectors.classes.iter().any(|c| &c.name == *class))
    {
        eprintln!("ac-vectors: no such class: {unknown}");
        return ExitCode::from(2);
    }
    let report = ac_vectors::run(&vectors, &selection);
    print!("{}", report.render());
    if report.fails(strict) {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// `difftest ac-l1`: random sequences of one class of asset operations, applied by the node and by
/// the model and compared. The exit status is 1 when a difference is found or the run is not
/// runnable (a class whose code is not built is never a pass), 2 for a wrong command line.
fn ac_l1(args: Vec<String>) -> ExitCode {
    use heartwood_difftest::ac_model::{self, Config, Plan};
    use heartwood_difftest::strategies::assets::Class;
    const USAGE: &str =
        "usage: difftest ac-l1 --class assets|time_lock|htlc|swap [--seqs N] [--seed S] [--ops N]";
    let (mut class, mut seqs, mut seed, mut ops) = (None, 10_000_u64, 1_u64, 64_usize);
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let value = args.next();
        match (arg.as_str(), value) {
            ("--class", Some(value)) => class = Class::parse(&value),
            ("--seqs", Some(value)) => seqs = value.parse().unwrap_or(0),
            ("--seed", Some(value)) => seed = value.parse().unwrap_or(0),
            ("--ops", Some(value)) => ops = value.parse().unwrap_or(0),
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let Some(class) = class.filter(|_| seqs > 0 && ops > 0) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let config = Config {
        class,
        seqs,
        seed,
        max_ops: ops,
    };
    match ac_model::plan(&config) {
        Plan::NotBuilt => {
            println!(
                "NOT RUNNABLE ac-l1 {}: the strategies of the class are not written",
                class.name()
            );
            ExitCode::FAILURE
        }
        Plan::Waiting(tokens) => {
            for token in tokens {
                println!("NOT RUNNABLE ac-l1 {}: token {token} is off", class.name());
            }
            ExitCode::FAILURE
        }
        Plan::Runnable => match ac_model::run(&config) {
            Ok(report) => {
                print!("{}", report.render(&config, 10_000));
                if report.passed() {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(error) => {
                eprintln!("ac-l1: {error}");
                ExitCode::FAILURE
            }
        },
    }
}

/// `difftest ac-l2`: the lockstep chains of the milestone judged against the model's asset digest.
/// The run waits for tokens that are off and says which; its exit status is 1 while it does or when a
/// chain differs or lacks a minimum, and 2 for a wrong command line. It never passes on nothing.
fn ac_l2(args: Vec<String>) -> ExitCode {
    use heartwood_difftest::lockstep::mix_assets;
    const USAGE: &str = "usage: difftest ac-l2 --ac 1|2|3|4 [--seed S] [--chains N]";
    let (mut ac, mut seed, mut chains) = (0_u8, 1_u64, 20_u64);
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let value = args.next();
        match (arg.as_str(), value) {
            ("--ac", Some(value)) => ac = value.parse().unwrap_or(0),
            ("--seed", Some(value)) => seed = value.parse().unwrap_or(0),
            ("--chains", Some(value)) => chains = value.parse().unwrap_or(0),
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    if !(1..=4).contains(&ac) || chains == 0 {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    println!(
        "ac-l2: milestone {ac}, {chains} chains, seed {seed}; every chain needs at least {} applied and {} refused of each of {} types",
        mix_assets::MIN_APPLIED,
        mix_assets::MIN_REFUSED,
        mix_assets::types_up_to(ac).len()
    );
    let waiting = mix_assets::plan(ac);
    for token in &waiting {
        println!("NOT RUNNABLE ac-l2: token {token} is off");
    }
    if !waiting.is_empty() {
        return ExitCode::FAILURE;
    }
    let options = mix_assets::chains::Options { ac, seed, chains };
    match mix_assets::chains::run(&options) {
        Ok(reports) => {
            let (text, passed) = mix_assets::chains::summary(ac, &reports);
            print!("{text}");
            if passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            println!("FAILED: ac-l2: {error}");
            ExitCode::FAILURE
        }
    }
}

/// `difftest ac-n1`: the comparison with the previous release. The commit of that release is named by
/// `--prev` or read from the integrator's release file; with neither the run is NOT RUNNABLE for that
/// token. The run needs the previous release's replayer (`--prev-bin`, built by `make nminus1`).
fn ac_n1(args: Vec<String>) -> ExitCode {
    use heartwood_difftest::ac_nminus1_run::{self, Options};
    const USAGE: &str = "usage: difftest ac-n1 [--prev COMMIT] [--ac 1|2|3|4] [--chains N] [--seed S] [--rounds R] [--work DIR] [--prev-bin FILE] [--provisional] [--resolve]";
    let (mut prev, mut provisional, mut unknown, mut resolve) = (None, false, false, false);
    let mut opts = Options {
        ac: 1,
        chains: 50,
        seed: "1".to_owned(),
        rounds: 5,
        work: PathBuf::from("ac-n1-work"),
        prev_bin: PathBuf::new(),
    };
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--prev" => prev = args.next(),
            "--provisional" => provisional = true,
            "--resolve" => resolve = true,
            "--ac" => opts.ac = args.next().and_then(|v| v.parse().ok()).unwrap_or(0),
            "--chains" => opts.chains = args.next().and_then(|v| v.parse().ok()).unwrap_or(0),
            "--seed" => opts.seed = args.next().unwrap_or_default(),
            "--rounds" => opts.rounds = args.next().and_then(|v| v.parse().ok()).unwrap_or(0),
            "--work" => opts.work = args.next().map(PathBuf::from).unwrap_or_default(),
            "--prev-bin" => opts.prev_bin = args.next().map(PathBuf::from).unwrap_or_default(),
            _ => unknown = true,
        }
    }
    if unknown || !(1..=4).contains(&opts.ac) || opts.chains == 0 || !(1..=5).contains(&opts.rounds)
    {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    let plan = match heartwood_difftest::ac_nminus1::plan(prev.as_deref(), provisional) {
        Ok(plan) => plan,
        Err(message) => {
            eprintln!("ac-n1: {message}");
            return ExitCode::from(2);
        }
    };
    if resolve {
        // For the make target: the commit alone on the standard output, the plan's words on the error output.
        eprint!("{}", plan.render());
        if !plan.runnable() {
            return ExitCode::FAILURE;
        }
        println!("{}", plan.prev);
        return ExitCode::SUCCESS;
    }
    print!("{}", plan.render());
    if !plan.runnable() {
        return ExitCode::FAILURE;
    }
    opts.seed = format!("n1-ac{}-{}", opts.ac, opts.seed);
    println!(
        "ac-n1: milestone {}, {} chains of {} rounds, seed {}, against {}",
        opts.ac, opts.chains, opts.rounds, opts.seed, plan.prev
    );
    let report = match ac_nminus1_run::run(&opts) {
        Ok(report) => report,
        Err(message) => {
            eprintln!("ac-n1: {message}");
            return ExitCode::FAILURE;
        }
    };
    print!("{}", report.render());
    if report.defects.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// `difftest ac-replay-model`: the fuzz corpus of the asset decode targets through both readers.
fn ac_replay_model(args: Vec<String>) -> ExitCode {
    use heartwood_difftest::model::{corpus, python};
    let (mut dir, mut strict) = (None, false);
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--strict" => strict = true,
            "--corpus" => dir = args.next().map(PathBuf::from),
            _ => {
                dir = None;
                break;
            }
        }
    }
    let Some(dir) = dir else {
        eprintln!("usage: difftest ac-replay-model --corpus DIR [--strict]");
        return ExitCode::from(2);
    };
    let replay = python::Model::start(&python::default_dir())
        .map_err(|error| error.to_string())
        .and_then(|mut model| {
            let replay = corpus::replay(&dir, &mut model);
            model.stop();
            replay
        });
    let replay = match replay {
        Ok(replay) => replay,
        Err(message) => {
            eprintln!("ac-replay-model: {message}");
            return ExitCode::from(2);
        }
    };
    print!("{}", replay.render());
    if !replay.differences.is_empty() {
        return ExitCode::FAILURE;
    }
    if !replay.agrees() {
        eprintln!("ac-replay-model: no corpus file under {}", dir.display());
        return ExitCode::from(2);
    }
    if strict && !replay.is_complete() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// `--NAME N --seed S` and nothing else; the defaults are the sizes of a quick check.
fn count_and_seed(args: Vec<String>, name: &str, default: u64) -> Option<(u64, u64)> {
    let (mut count, mut seed) = (default, 1u64);
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let value = args.next()?.parse::<u64>().ok()?;
        match arg.strip_prefix("--")? {
            "seed" => seed = value,
            other if other == name => count = value,
            _ => return None,
        }
    }
    Some((count, seed))
}

fn id_props(args: Vec<String>) -> ExitCode {
    let Some((cases, seed)) = count_and_seed(args, "cases", 500) else {
        eprintln!("usage: difftest id-props [--cases N] [--seed S]");
        return ExitCode::from(2);
    };
    let rows = match id_model::run_props(cases, seed) {
        Ok(rows) => rows,
        Err(message) => {
            eprintln!("id-props: {message}");
            return ExitCode::from(2);
        }
    };
    println!("id-props: {cases} cases per property, seed {seed}");
    let mut failed = false;
    for row in &rows {
        let verdicts: Vec<String> = row
            .verdicts
            .iter()
            .map(|(k, v)| format!("{k} {v}"))
            .collect();
        println!(
            "  {:>6} cases {:>4} differ  {}",
            row.cases, row.mismatches, row.name
        );
        println!("         verdicts: {}", verdicts.join(", "));
        if let Some(first) = &row.first {
            failed = true;
            println!("         first difference: {first}");
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn id_model(args: Vec<String>) -> ExitCode {
    let Some((seqs, seed)) = count_and_seed(args, "seqs", 50) else {
        eprintln!("usage: difftest id-model [--seqs N] [--seed S]");
        return ExitCode::from(2);
    };
    let mut progress = id_model_progress::Progress::stderr(seed, seqs);
    let report = match id_model::run_model_with(seqs, seed, Some(&mut progress)) {
        Ok(report) => report,
        Err(message) => {
            eprintln!("id-model: {message}");
            return ExitCode::from(2);
        }
    };
    println!("id-model: {seqs} sequences, seed {seed}");
    println!(
        "  {} blocks, {} steps drawn, {} transactions accepted by the model",
        report.blocks, report.steps, report.accepted
    );
    let refusals: Vec<String> = report
        .refusals
        .iter()
        .map(|(k, v)| format!("{k} {v}"))
        .collect();
    println!("  refusals by code: {}", refusals.join(", "));
    let kinds: Vec<String> = report
        .kinds
        .iter()
        .map(|(k, v)| format!("{k} x{v}"))
        .collect();
    println!("  accepted by operation (group.type): {}", kinds.join(", "));
    println!("  differences from the model: {}", report.mismatch_count);
    for text in &report.mismatches {
        println!("    {text}");
    }
    match id_model::state_half() {
        id_model::StateHalf::Pending(why) => {
            println!("  state machine half: pending ({why})");
        }
        id_model::StateHalf::Compared => {
            let state = &report.state;
            println!(
                "  state machine half: {} chains, {} blocks applied, {} blocks taken back, {} digests and {} refusals compared ({} not judged), {} differences",
                state.chains,
                state.blocks,
                state.reverts,
                state.digests,
                state.refusals,
                state.not_judged,
                state.mismatch_count
            );
            for text in &state.mismatches {
                println!("    {text}");
            }
        }
    }
    if report.mismatch_count == 0 && report.state.mismatch_count == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
