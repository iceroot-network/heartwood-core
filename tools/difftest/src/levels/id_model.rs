//! The reference model as an oracle for the rules of the ID stage: the properties of the rules
//! (`make id-props`) and the sequences of blocks (`make id-model`).
//!
//! The oracle is `id_model_server.py`, a process that runs `tools/idref` and answers one JSON line per
//! request. It reads no Rust and opens no socket; this module starts it, asks it, and kills it.
//!
//! - `run_props`: for each property, `cases` values drawn by the strategies of
//!   [`crate::id_values`] from a seed, each judged by the oracle and by the production code, which must
//!   give the same verdict (or the same value): the fee floor (checked `u128`), the stateless rules of
//!   a vote, the name rules, the forging order, the amount text reader.
//! - `run_model`: for each of `seqs` scenarios drawn by [`crate::id_sequences`], the oracle runs a
//!   small network (blocks forged and applied by the model, the state digest after each block, every
//!   refusal with its code) and returns the bytes of each accepted transaction and each block. The
//!   production codecs read those bytes: the block, its header and roots, each transaction, its id,
//!   length, signature count and fee floor must equal the model's. The digest of the state after each
//!   block is the model's; the production state machine's half is `StateReport`.
//!
//! The sequences are signed: the oracle asks this process, on its pipe, for each signature of a
//! fixed pool of keys ([`crate::id_model_state`]), so the blocks carry real signatures and the
//! production state machine applies them and its digests are compared with the model's. Nothing
//! here makes a tampered signature or a crafted frame.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use heartwood_crypto::blocks::{BodyEntry, decode_block, encode_header, summarise_body};
use heartwood_crypto::transactions::codec::{Transaction, TxRules, VoteLimits as TxVoteLimits};
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::{BodyLimits, Operation};
use heartwood_crypto::utils::bytes::Reader;
use heartwood_crypto::utils::fee_floor;
use heartwood_crypto::validation::names::{NameRules, check_name, check_syntax};
use heartwood_primitives::{Amount, hex};
use proptest::prelude::Strategy;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use serde_json::{Value, json};

use crate::id_model_progress::{Counts, Progress};
use crate::id_model_state::{self, KeyPool};
use crate::id_sequences::{self, Scenario};
use crate::id_values::{self, VoteCase, VoteLimits};

/// The longest the oracle may take to answer one request.
const ANSWER_LIMIT: Duration = Duration::from_secs(120);

/// The oracle process.
pub struct Oracle {
    /// Set when a call of the oracle could not be answered: its pipe is then out of step.
    broken: bool,
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<std::io::Result<String>>,
    next: u64,
}

impl Oracle {
    /// Start the oracle (`python3` on the path) and check its protocol version.
    pub fn start() -> Result<Oracle, String> {
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/src/levels/id_model_server.py");
        let mut child = Command::new("python3")
            .args(["-I", "-B", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("the oracle did not start: {e}"))?;
        let stdin = child.stdin.take().ok_or("the oracle has no stdin")?;
        let stdout = child.stdout.take().ok_or("the oracle has no stdout")?;
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let mut oracle = Oracle {
            broken: false,
            child,
            stdin,
            lines,
            next: 0,
        };
        let hello = oracle.ask("hello", json!({}))?;
        if hello["version"] != 1 {
            return Err(format!("the oracle speaks another protocol: {hello}"));
        }
        Ok(oracle)
    }

    /// Ask `op`; the answer's `ok` value. A request the oracle could not serve is an error.
    pub fn ask(&mut self, op: &str, args: Value) -> Result<Value, String> {
        self.ask_with(op, args, &mut |call, _| {
            Err(format!("the oracle called {call} during {op}"))
        })
    }

    /// Ask `op`; while it works the oracle may call back (a line with `call` and `args`), and
    /// `on_call` answers each call with the value the oracle reads on its next line.
    pub fn ask_with(
        &mut self,
        op: &str,
        args: Value,
        on_call: &mut dyn FnMut(&str, &Value) -> Result<Value, String>,
    ) -> Result<Value, String> {
        if self.broken {
            return Err("the oracle is out of step after a call it could not be answered".into());
        }
        self.next += 1;
        let id = self.next;
        let line = json!({"id": id, "op": op, "args": args}).to_string();
        writeln!(self.stdin, "{line}")
            .and_then(|()| self.stdin.flush())
            .map_err(|e| format!("the oracle does not read: {e}"))?;
        loop {
            let answer = self
                .lines
                .recv_timeout(ANSWER_LIMIT)
                .map_err(|e| format!("the oracle did not answer {op}: {e}"))?
                .map_err(|e| format!("the oracle's output: {e}"))?;
            let mut answer: Value =
                serde_json::from_str(&answer).map_err(|e| format!("the oracle's answer: {e}"))?;
            if answer["id"] != id {
                return Err(format!("the oracle answered another request: {answer}"));
            }
            if let Some(call) = answer.get("call").and_then(Value::as_str) {
                let reply = on_call(call, &answer["args"]).inspect_err(|_| self.broken = true)?;
                writeln!(self.stdin, "{reply}")
                    .and_then(|()| self.stdin.flush())
                    .map_err(|e| format!("the oracle does not read: {e}"))?;
                continue;
            }
            return match answer.get_mut("ok") {
                Some(ok) => Ok(ok.take()),
                None => Err(format!("{op}: {}", answer["error"])),
            };
        }
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        // the process is this module's own child: stop it by its handle
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The counts of one property.
#[derive(Debug, Clone, Default)]
pub struct Row {
    /// The property's name.
    pub name: &'static str,
    /// The cases judged.
    pub cases: u64,
    /// The cases on which the oracle and the code differ.
    pub mismatches: u64,
    /// How often each verdict came up (the oracle's), to show that refusals are exercised.
    pub verdicts: BTreeMap<String, u64>,
    /// The first difference, with its input.
    pub first: Option<String>,
}

impl Row {
    pub(crate) fn new(name: &'static str) -> Row {
        Row {
            name,
            ..Row::default()
        }
    }

    /// Count one case under the verdict `class` and compare the oracle's word with the code's.
    pub(crate) fn judge(
        &mut self,
        input: &dyn Fn() -> String,
        class: &str,
        oracle: &str,
        code: &str,
    ) {
        self.cases = self.cases.saturating_add(1);
        let count = self.verdicts.entry(class.to_string()).or_default();
        *count = count.saturating_add(1);
        if oracle != code {
            self.mismatches = self.mismatches.saturating_add(1);
            if self.first.is_none() {
                self.first = Some(format!("{}: oracle {oracle}, code {code}", input()));
            }
        }
    }
}

/// A runner that draws from `strategy` reproducibly: the same seed and stream give the same values.
pub(crate) fn runner(seed: u64, stream: u8) -> TestRunner {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    bytes[8] = stream;
    TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &bytes),
    )
}

pub(crate) fn draw<S: Strategy>(strategy: &S, runner: &mut TestRunner) -> Result<S::Value, String> {
    strategy
        .new_tree(runner)
        .map(|tree| tree.current())
        .map_err(|e| format!("a strategy gave no value: {e}"))
}

/// The verdict word of an oracle answer: its refusal code, `ok`, or the value it computed.
fn word(answer: &Value) -> String {
    for key in ["refusal", "verdict", "fee", "value"] {
        if let Some(text) = answer.get(key).and_then(Value::as_str) {
            return text.to_string();
        }
    }
    answer.to_string()
}

/// Run every property for `cases` cases each, from `seed`.
pub fn run_props(cases: u64, seed: u64) -> Result<Vec<Row>, String> {
    let mut oracle = Oracle::start()?;
    Ok(vec![
        fee_floor_property(&mut oracle, cases, seed)?,
        vote_property(&mut oracle, cases, seed)?,
        name_property(&mut oracle, cases, seed)?,
        order_property(&mut oracle, cases, seed)?,
        amount_property(&mut oracle, cases, seed)?,
        crate::id_weights::weight_property(&mut oracle, cases, seed)?,
    ])
}

fn fee_floor_property(oracle: &mut Oracle, cases: u64, seed: u64) -> Result<Row, String> {
    let mut row = Row::new("fee floor equals the model's, overflow refused");
    let mut runner = runner(seed, 1);
    let strategy = id_values::fee_cases();
    for _ in 0..cases {
        let case = draw(&strategy, &mut runner)?;
        let expected = word(&oracle.ask("fee_floor", case.args())?);
        let got = match fee_floor::fee_floor(
            case.length,
            case.signatures,
            case.allowance,
            case.addon,
            case.min_fee,
        ) {
            Ok(fee) => fee.to_string(),
            Err(error) => error.code().to_string(),
        };
        let class = if expected.bytes().all(|b| b.is_ascii_digit()) {
            "value"
        } else {
            &expected
        };
        row.judge(&|| format!("{case:?}"), class, &expected, &got);
    }
    Ok(row)
}

fn vote_property(oracle: &mut Oracle, cases: u64, seed: u64) -> Result<Row, String> {
    let mut row = Row::new("vote body verdicts equal the model's");
    let mut runner = runner(seed, 2);
    let strategy = id_values::vote_cases();
    let fresh = BodyLimits::fresh();
    let limits = VoteLimits {
        min_entries: fresh.vote_min_entries,
        max_entries: fresh.vote_max_entries,
        max_bp: fresh.vote_max_basis_points,
        max_content: fresh.vote_max_content_bytes,
    };
    for _ in 0..cases {
        let case: VoteCase = draw(&strategy, &mut runner)?;
        let expected = word(&oracle.ask("vote_body", case.args(&limits))?);
        let body = case.body();
        let got = match Operation::read(OperationKind::Vote, &mut Reader::new(&body), 0, &fresh) {
            Ok(_) => "ok".to_string(),
            Err(error) => error.code().to_string(),
        };
        row.judge(
            &|| format!("body {}", hex::encode(&body)),
            &expected,
            &expected,
            &got,
        );
    }
    Ok(row)
}

fn name_property(oracle: &mut Oracle, cases: u64, seed: u64) -> Result<Row, String> {
    let mut row = Row::new("name verdicts equal the model's, in and outside the genesis block");
    let mut runner = runner(seed, 3);
    let strategy = (id_values::registration_names(), proptest::bool::ANY);
    let rules = NameRules::for_version(1).map_err(|e| format!("the name rules: {e}"))?;
    for _ in 0..cases {
        let (name, genesis) = draw(&strategy, &mut runner)?;
        let expected = word(&oracle.ask(
            "name_syntax",
            json!({"name": hex::encode(&name), "genesis": genesis}),
        )?);
        let got = match check_syntax(&name).and_then(|text| check_name(text, &rules, genesis)) {
            Ok(()) => "ok".to_string(),
            Err(error) => error.code().to_string(),
        };
        row.judge(
            &|| format!("name {} genesis {genesis}", hex::encode(&name)),
            &expected,
            &expected,
            &got,
        );
    }
    // A property that never meets a reserved or banned name cannot see a wrong rule for them.
    if cases >= 300 {
        for refusal in ["name_reserved", "name_banned"] {
            let seen = row.verdicts.get(refusal).copied().unwrap_or(0);
            if seen < cases / 100 {
                return Err(format!(
                    "the name property drew {refusal} only {seen} times in {cases} cases"
                ));
            }
        }
    }
    Ok(row)
}

fn order_property(oracle: &mut Oracle, cases: u64, seed: u64) -> Result<Row, String> {
    let mut row = Row::new("forging order equals the model's");
    let mut runner = runner(seed, 4);
    let strategy = id_values::order_cases();
    for _ in 0..cases {
        let (seats, round) = draw(&strategy, &mut runner)?;
        let answer = oracle.ask("forging_order", json!({"n": seats, "round": round}))?;
        let expected = answer["order"].to_string();
        let got = match heartwood_state::dpos::shuffle_indices(round, seats) {
            Ok(shuffle) => json!(shuffle.order).to_string(),
            Err(error) => format!("{error}"),
        };
        let class = if seats == 1 {
            "one seat"
        } else {
            "permutation"
        };
        row.judge(
            &|| format!("seats {seats} round {round}"),
            class,
            &expected,
            &got,
        );
    }
    Ok(row)
}

fn amount_property(oracle: &mut Oracle, cases: u64, seed: u64) -> Result<Row, String> {
    let mut row = Row::new("amount text reader equals the model's");
    let mut runner = runner(seed, 5);
    let strategy = id_values::amount_texts();
    for _ in 0..cases {
        let text = draw(&strategy, &mut runner)?;
        let expected = word(&oracle.ask("amount_text", json!({"text": text}))?);
        let got = match Amount::parse(&text) {
            Ok(amount) => amount.to_string(),
            Err(error) => error.code().to_string(),
        };
        let class = if expected.bytes().all(|b| b.is_ascii_digit()) {
            "value"
        } else {
            &expected
        };
        row.judge(&|| format!("text {text:?}"), class, &expected, &got);
    }
    Ok(row)
}

/// What the production state machine's half of the sequences is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateHalf {
    /// Whole blocks cannot be applied: the state machine says why.
    Pending(String),
    /// The state machine applies blocks; each scenario's blocks are applied with it and its
    /// digests compared with the model's (see [`crate::id_model_state`]).
    Compared,
}

/// Whether the production state machine can judge whole blocks.
pub fn state_half() -> StateHalf {
    match heartwood_state::State::new().check() {
        Ok(()) => StateHalf::Compared,
        Err(error) => StateHalf::Pending(error.to_string()),
    }
}

/// What the production state machine's half found.
#[derive(Debug, Clone, Default)]
pub struct StateReport {
    /// The scenarios whose genesis block production applied.
    pub chains: u64,
    /// The blocks production applied (the genesis block not counted).
    pub blocks: u64,
    /// The digests compared with the model's (the genesis block's and each block's).
    pub digests: u64,
    /// The refusals of the model that production was asked to judge.
    pub refusals: u64,
    /// The refusals of the model that no transaction stands for (a full block), not judged.
    pub not_judged: u64,
    /// The blocks taken back, each followed by a comparison with the model's state at that height.
    pub reverts: u64,
    /// The scenario being judged, to name a difference.
    pub sequence: u64,
    /// The differences found, the first few.
    pub mismatches: Vec<String>,
    /// The number of differences found.
    pub mismatch_count: u64,
}

impl StateReport {
    /// Count a difference.
    pub fn miss(&mut self, text: String) {
        self.mismatch_count = self.mismatch_count.saturating_add(1);
        if self.mismatches.len() < 10 {
            self.mismatches
                .push(format!("sequence {}: {text}", self.sequence));
        }
    }
}

/// The result of [`run_model`].
#[derive(Debug, Clone, Default)]
pub struct ModelReport {
    /// The scenarios run.
    pub sequences: u64,
    /// The blocks the model applied.
    pub blocks: u64,
    /// The steps drawn.
    pub steps: u64,
    /// The transactions the model accepted into blocks.
    pub accepted: u64,
    /// The refusals by code.
    pub refusals: BTreeMap<String, u64>,
    /// The accepted transactions by operation (`group.type`), to show that every kind is reached.
    pub kinds: BTreeMap<String, u64>,
    /// The differences found, the first few.
    pub mismatches: Vec<String>,
    /// The number of differences found.
    pub mismatch_count: u64,
    /// The production state machine's half.
    pub state: StateReport,
}

impl ModelReport {
    fn miss(&mut self, text: String) {
        self.mismatch_count = self.mismatch_count.saturating_add(1);
        if self.mismatches.len() < 10 {
            self.mismatches.push(text);
        }
    }
}

fn bytes_of(value: &Value) -> Result<Vec<u8>, String> {
    hex::decode(value.as_str().ok_or("a hex string was expected")?)
        .map_err(|_| "a hex string was expected".to_string())
}

fn number_of(value: &Value) -> Result<u128, String> {
    match value {
        Value::String(text) => text.parse().map_err(|_| format!("a number: {text}")),
        other => other
            .as_u64()
            .map(u128::from)
            .ok_or_else(|| format!("a number: {other}")),
    }
}

/// Run `seqs` scenarios from `seed`: the model applies them, the production codecs read what it
/// wrote, and the production state machine applies the same blocks and is compared with the model.
pub fn run_model(seqs: u64, seed: u64) -> Result<ModelReport, String> {
    run_model_with(seqs, seed, None)
}

/// [`run_model`], reporting its progress as it goes when `progress` is given.
pub fn run_model_with(
    seqs: u64,
    seed: u64,
    mut progress: Option<&mut Progress>,
) -> Result<ModelReport, String> {
    let mut oracle = Oracle::start()?;
    let mut pool = KeyPool::new();
    id_model_state::send_pool(&mut oracle)?;
    let mut report = ModelReport::default();
    let mut runner = runner(seed, 6);
    let strategy = id_sequences::scenarios();
    for index in 0..seqs {
        let scenario = draw(&strategy, &mut runner)?;
        report.sequences = report.sequences.saturating_add(1);
        report.steps = report
            .steps
            .saturating_add(u64::try_from(scenario.steps()).unwrap_or(u64::MAX));
        let answer = id_model_state::ask_sequence(&mut oracle, &mut pool, scenario.args())?;
        if let Err(text) = check_sequence(&scenario, &answer, &mut report) {
            report.miss(format!("sequence {index}: {text}"));
        }
        report.state.sequence = index;
        if let Err(text) = id_model_state::check_state(&answer, &mut report.state) {
            report.state.miss(text);
        }
        if let Some(progress) = progress.as_deref_mut() {
            progress.observe(&counts_of(&report));
        }
    }
    if let Some(progress) = progress {
        progress.finish(&counts_of(&report));
    }
    Ok(report)
}

/// What `report` says about the run so far, for the progress lines.
fn counts_of(report: &ModelReport) -> Counts {
    Counts {
        sequences: report.sequences,
        differences: report
            .mismatch_count
            .saturating_add(report.state.mismatch_count),
        blocks: report.blocks,
        transactions: report.accepted,
    }
}

fn check_sequence(
    _scenario: &Scenario,
    answer: &Value,
    report: &mut ModelReport,
) -> Result<(), String> {
    if answer["replay_equal"] != true {
        report.miss("the model replayed from its genesis gives another chain digest".into());
    }
    let allowance = u64::try_from(number_of(&answer["allowance"])?).map_err(|e| e.to_string())?;
    let min_fee = number_of(&answer["min_fee"])?;
    let as_usize = |key: &str| -> Result<usize, String> {
        usize::try_from(number_of(&answer["votes"][key])?).map_err(|e| e.to_string())
    };
    // the scenario's milestone lets a vote name as few validators as the network has
    let rules = TxRules {
        votes: TxVoteLimits {
            min_entries: as_usize("min")?,
            max_entries: as_usize("max")?,
            max_basis_points: u16::try_from(as_usize("max_bp")?).map_err(|e| e.to_string())?,
            max_content_bytes: as_usize("max_content")?,
        },
        ..TxRules::default()
    };
    for block in answer["blocks"].as_array().ok_or("no blocks")? {
        report.blocks = report.blocks.saturating_add(1);
        let height = block["height"].as_u64().unwrap_or(0);
        let label = |what: &str| format!("block {height}: {what}");
        // the model's own books: hosted = issued - burned
        if number_of(&block["hosted"])?
            != number_of(&block["issued"])?.saturating_sub(number_of(&block["burned_total"])?)
        {
            report.miss(label("hosted is not issued minus burned"));
        }
        for refusal in block["refused"].as_array().ok_or("no refusals")? {
            let code = refusal["code"].as_str().unwrap_or("?").to_string();
            let count = report.refusals.entry(code).or_default();
            *count = count.saturating_add(1);
        }
        check_block(block, allowance, min_fee, &rules, report, &label)?;
    }
    Ok(())
}

fn check_block(
    block: &Value,
    allowance: u64,
    min_fee: u128,
    rules: &TxRules,
    report: &mut ModelReport,
    label: &dyn Fn(&str) -> String,
) -> Result<(), String> {
    let wire = bytes_of(&block["block"])?;
    let decoded = match decode_block(&wire, |version, _| version == 1, false) {
        Ok(decoded) => decoded,
        Err(error) => {
            report.miss(label(&format!(
                "the block does not decode: {}",
                error.code()
            )));
            return Ok(());
        }
    };
    if decoded.id.as_bytes().as_slice() != bytes_of(&block["block_id"])?.as_slice() {
        report.miss(label("the block id differs"));
    }
    match encode_header(&decoded.header) {
        Ok(header) if header == bytes_of(&block["header"])? => {}
        _ => report.miss(label("the header does not encode to the model's bytes")),
    }
    let txs = block["txs"].as_array().ok_or("no transactions")?;
    if decoded.transactions.len() != txs.len() {
        report.miss(label("the number of transactions differs"));
        return Ok(());
    }
    let mut entries = Vec::new();
    let mut parsed = Vec::new();
    for (bytes, model) in decoded.transactions.iter().zip(txs) {
        report.accepted = report.accepted.saturating_add(1);
        let kind = format!("{}.{}", model["kind"][0], model["kind"][1]);
        let count = report.kinds.entry(kind).or_default();
        *count = count.saturating_add(1);
        if *bytes != bytes_of(&model["t"])?.as_slice() {
            report.miss(label("a transaction's bytes differ from the model's"));
            continue;
        }
        let tx = match Transaction::<Operation>::decode(bytes, rules) {
            Ok(tx) => tx,
            Err(error) => {
                report.miss(label(&format!(
                    "a transaction does not decode: {}",
                    error.code()
                )));
                continue;
            }
        };
        if tx.id().0.as_slice() != bytes_of(&model["id"])?.as_slice() {
            report.miss(label("a transaction id differs"));
        }
        if u128::try_from(tx.len()).ok() != Some(number_of(&model["length"])?) {
            report.miss(label("a transaction length differs"));
        }
        let signatures = heartwood_transactions::handlers::transaction::signature_count(&tx);
        if u128::try_from(signatures).ok() != Some(number_of(&model["signatures"])?) {
            report.miss(label("a signature count differs"));
        }
        let kind = tx.unsigned().operation.kind();
        let floor = match fee_floor::addon_key(kind) {
            None => Ok(0),
            Some(_) => fee_floor::fee_floor(
                u64::try_from(tx.len()).unwrap_or(u64::MAX),
                u64::try_from(signatures).unwrap_or(u64::MAX),
                allowance,
                number_of(&model["addon"])?,
                min_fee,
            ),
        };
        if floor.ok() != Some(number_of(&model["floor"])?) {
            report.miss(label("a fee floor differs"));
        }
        if tx.unsigned().fee < number_of(&model["floor"])? {
            report.miss(label("a transaction pays less than the floor"));
        }
        parsed.push((tx.id().0, *bytes, tx.witness_bytes().to_vec()));
    }
    for (id, bytes, witness) in &parsed {
        entries.push(BodyEntry {
            id: *id,
            transaction: bytes,
            witness,
        });
    }
    if parsed.len() == txs.len() {
        match summarise_body(&entries) {
            Ok(summary) => {
                if summary.payload_root != decoded.header.payload_root
                    || summary.witness_root != decoded.header.witness_root
                    || summary.payload_length != decoded.header.payload_length
                {
                    report.miss(label(
                        "the roots or the payload length differ from the header's",
                    ));
                }
            }
            Err(error) => report.miss(label(&format!("the body summary: {error}"))),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_difference_is_counted_and_the_first_is_kept() {
        let mut row = Row::new("x");
        row.judge(&|| "a".into(), "ok", "ok", "ok");
        row.judge(&|| "b".into(), "bad_name", "bad_name", "ok");
        row.judge(&|| "c".into(), "ok", "ok", "bad_name");
        assert_eq!((row.cases, row.mismatches), (3, 2));
        assert_eq!(row.first.as_deref(), Some("b: oracle bad_name, code ok"));
    }

    #[test]
    fn the_same_seed_draws_the_same_values() {
        let strategy = id_values::fee_cases();
        let (mut a, mut b) = (runner(5, 1), runner(5, 1));
        for _ in 0..20 {
            let (x, y) = (
                draw(&strategy, &mut a).unwrap(),
                draw(&strategy, &mut b).unwrap(),
            );
            assert_eq!(format!("{x:?}"), format!("{y:?}"));
        }
        let other = draw(&strategy, &mut runner(6, 1)).unwrap();
        let first = draw(&strategy, &mut runner(5, 1)).unwrap();
        // two seeds give two streams (a clash of the first draws would be a coincidence of one in millions)
        assert_ne!(format!("{other:?}"), format!("{first:?}"));
    }
}
