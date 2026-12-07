//! The differential level of the asset stage (L1-D, `make l1-ac`): random sequences applied by
//! the node's rules and by the reference model, compared after each operation.
//!
//! A sequence draws its transactions with [`crate::strategies::assets`] as descriptions. The
//! model builds each one (keys and signatures from the key pool on its pipe, see
//! [`crate::model::key_pool`]), applies it as a one-transaction block, and answers; the bytes it
//! built go to the production decoder and the production `apply_transaction` through
//! `assets_apply::apply_in`, on a ledger built from the same setup steps, and the state is kept
//! from one transaction to the next. After each transaction the verdict (the code of a refusal
//! included), the five sections of the digest, the balances the transaction moved and the ids it
//! opened, closed or created must be equal. A difference is a defect in one of the two, or a gap
//! in the specification, and is reported with the sequence's seed and index.
//!
//! The level needs production code that is not built when the harness is first written: the keys
//! (`key-pool`), the asset state, the rules, the section hashes of a ledger and the settlement of
//! a block. `plan` names the tokens a class waits for; a run that waits for any of them is NOT
//! RUNNABLE and asks neither side anything.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::rc::Rc;
use std::time::{Duration, Instant};

use heartwood_primitives::hex;
use serde_json::{Value, json};

use crate::ac_vectors::have;
use crate::model::key_pool::KeyPool;
use crate::model::python::{Model, ModelError, default_dir};
use crate::strategies::assets::{Class, Draw, Gen};
use crate::subjects::assets_apply::{apply_in, digest_of, rules_of};
use crate::subjects::assets_world::{Keys, Step, World};
use crate::subjects::{Outcome, SubjectError, Verdict, failed};

/// The keys the pool gives a run: at most this many labels per sequence.
pub(crate) const POOL_SIZE: usize = 4_096;

/// What a run is asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The class of operations.
    pub class: Class,
    /// The number of sequences.
    pub seqs: u64,
    /// The seed.
    pub seed: u64,
    /// The most operations of a sequence.
    pub max_ops: usize,
}

/// The tokens a class of sequences needs, besides the key pool every class needs.
pub fn needs(class: Class) -> Vec<&'static str> {
    let mut tokens = vec![
        "key-pool",
        "state-assets",
        "rules-assets",
        "ledger-sections",
        "settlement",
    ];
    let more: &[&str] = match class {
        Class::Assets => &[],
        Class::TimeLock => &["escrow-state", "rules-timelock"],
        Class::Htlc => &["escrow-state", "rules-timelock", "rules-htlc"],
        Class::Swap => &["authorization", "rules-swap"],
    };
    tokens.extend_from_slice(more);
    tokens
}

/// What a run waits for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// Runs: nothing it needs is off.
    Runnable,
    /// The strategies of the class are not written.
    NotBuilt,
    /// The tokens that are off.
    Waiting(Vec<&'static str>),
}

/// What a run of `config` waits for.
pub fn plan(config: &Config) -> Plan {
    if !config.class.built() {
        return Plan::NotBuilt;
    }
    let waiting: Vec<&'static str> = (needs(config.class).into_iter())
        .filter(|token| !have::on(token))
        .collect();
    if waiting.is_empty() {
        Plan::Runnable
    } else {
        Plan::Waiting(waiting)
    }
}

/// The result of a run.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// Sequences run.
    pub sequences: u64,
    /// Transactions compared.
    pub compared: u64,
    /// Draws the model could not build (dropped, not compared).
    pub unbuildable: u64,
    /// Accepted and refused, by kind, as the model judged them.
    pub by_kind: BTreeMap<String, (u64, u64)>,
    /// How often each refusal code came up.
    pub codes: BTreeMap<String, u64>,
    /// The differences, in the order found (the first few are kept).
    pub differences: Vec<String>,
    /// How many differences there were in all.
    pub difference_count: u64,
    /// How long the run took.
    pub elapsed: Duration,
}

/// The differences kept in a report.
const KEPT: usize = 10;

impl Report {
    fn differ(&mut self, text: String) {
        self.difference_count += 1;
        if self.differences.len() < KEPT {
            self.differences.push(text);
        }
    }

    /// Whether the run ended with no difference and compared something.
    pub fn passed(&self) -> bool {
        self.difference_count == 0 && self.compared > 0
    }

    /// The report as text, with the time a full run of `full` sequences would take.
    pub fn render(&self, config: &Config, full: u64) -> String {
        let mut out = format!(
            "ac-l1 {}: {} sequences, {} transactions compared, {} dropped (the model could not build them), {} differences\n",
            config.class.name(),
            self.sequences,
            self.compared,
            self.unbuildable,
            self.difference_count
        );
        for (kind, (accepted, refused)) in &self.by_kind {
            let _ = writeln!(
                out,
                "  {kind:<24} accepted {accepted:>7}  refused {refused:>7}"
            );
        }
        for kind in config.class.kinds() {
            if !self.by_kind.contains_key(*kind) {
                let _ = writeln!(out, "  {kind:<24} never drawn: the run shows nothing of it");
            }
        }
        for (code, count) in &self.codes {
            let _ = writeln!(out, "  refusal {code:<32} {count:>7}");
        }
        for text in &self.differences {
            let _ = writeln!(out, "DIFFERENCE {text}");
        }
        if self.sequences > 0 && self.sequences < full {
            let projected = self.elapsed.as_secs_f64() / self.sequences as f64 * full as f64;
            let _ = writeln!(
                out,
                "measured {:.1} s for {} sequences: {:.0} s projected for {}",
                self.elapsed.as_secs_f64(),
                self.sequences,
                projected,
                full
            );
        }
        out
    }
}

/// The answers of a model and of the node to one transaction, compared member by member: the
/// result (the verdict and the code of a refusal), the digest with its five sections and the
/// combined hash, and for an accepted transaction its id, fee, balance changes and the ids it
/// opened, closed and created. Returns what differs, one text each.
pub fn compare(model: &Value, node: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut check = |name: &str, left: &Value, right: &Value| {
        if left != right {
            let cut = |v: &Value| v.to_string().chars().take(160).collect::<String>();
            out.push(format!("{name}: model {}, node {}", cut(left), cut(right)));
        }
    };
    check("result", &model["result"], &node["result"]);
    for section in ["supply", "accounts", "key_index", "assets", "escrow"] {
        check(
            &format!("digest section {section}"),
            &model["digest"]["sections"][section],
            &node["digest"]["sections"][section],
        );
    }
    check(
        "digest combined",
        &model["digest"]["combined"],
        &node["digest"]["combined"],
    );
    if model["result"]["ok"] == true || node["result"]["ok"] == true {
        for member in [
            "txid",
            "fee",
            "balance_changes",
            "escrow_opened",
            "escrow_closed",
            "assets_created",
        ] {
            check(member, &model[member], &node[member]);
        }
    }
    out
}

/// The keys of the pool by label: the pool index the model took for each label, learned from its
/// own key calls while it applied the setup's steps.
struct PoolKeys {
    pool: Rc<KeyPool>,
    index_of: BTreeMap<String, usize>,
}

impl Keys for PoolKeys {
    fn key(&self, label: &str) -> Outcome<heartwood_primitives::AnyPublicKey> {
        let index = (self.index_of.get(label))
            .ok_or_else(|| failed(format!("the model never took a key for {label}")))?;
        self.pool
            .key(*index)
            .map_err(|e| failed(format!("the pool's key of {label}: {e}")))
    }
}

/// Ask the model one request, answering its key and signature calls from `pool`; the indices of
/// the keys it asks for are pushed onto `asked`.
pub(crate) fn ask(
    model: &mut Model,
    pool: &KeyPool,
    request: &Value,
    asked: &mut Vec<usize>,
) -> Result<Value, SubjectError> {
    let index_of = |args: &Value, member: &str| {
        (args[member].as_u64().and_then(|n| usize::try_from(n).ok()))
            .ok_or_else(|| format!("a call with no {member}"))
    };
    let mut on_call = |call: &str, args: &Value| -> Result<Value, String> {
        match call {
            "key" => {
                let index = index_of(args, "index")?;
                asked.push(index);
                Ok(json!({ "key": hex::encode(pool.key(index)?.as_bytes()) }))
            }
            "sign" => {
                let index = index_of(args, "key")?;
                let message = hex::decode(args["message"].as_str().unwrap_or_default())
                    .map_err(|_| "the message is not hexadecimal".to_owned())?;
                Ok(json!({ "sig": hex::encode(pool.sign(index, &message)?.as_bytes()) }))
            }
            other => Err(format!("the model called {other}")),
        }
    };
    model.ask_with(request, &mut on_call).map_err(|e| match e {
        ModelError::Fault(text) => failed(format!("the model reports a fault: {text}")),
        ModelError::Harness(text) => failed(text),
    })
}

/// One sequence: the report is updated, a fault of the run is an error.
fn sequence(
    model: &mut Model,
    pool: &Rc<KeyPool>,
    config: &Config,
    index: u64,
    report: &mut Report,
) -> Outcome<()> {
    let mut g = Gen::new(config.seed, config.class, index);
    let mut asked = Vec::new();
    ask(model, pool, &json!({ "op": "reset" }), &mut asked)?;
    ask(
        model,
        pool,
        &json!({ "op": "pool", "size": POOL_SIZE }),
        &mut asked,
    )?;
    // The steps go to the model one at a time: the key it takes during a step is the key of that
    // step's account, and the node's world takes the same key.
    let steps = g.setup();
    let mut index_of = BTreeMap::new();
    let mut digest = Value::Null;
    for step in &steps {
        asked.clear();
        let answer = ask(
            model,
            pool,
            &json!({ "op": "setup", "steps": [step] }),
            &mut asked,
        )?;
        let account = (step.as_object())
            .and_then(|map| map.values().next())
            .and_then(|body| body["account"].as_str())
            .unwrap_or_default();
        let label = format!("account/{account}");
        if let (Some(first), None) = (asked.first(), index_of.get(&label)) {
            index_of.insert(label, *first);
        }
        digest = answer["digest"].clone();
    }
    let keys = PoolKeys {
        pool: Rc::clone(pool),
        index_of,
    };
    let rules = rules_of(None)?;
    let mut world = World::new(&keys)?;
    for step in &steps {
        if let Step::Block(_) = world.step(step)? {
            return Err(failed("a block in the setup of a sequence"));
        }
    }
    for difference in compare(
        &json!({ "digest": digest }),
        &json!({ "digest": digest_of(&world)? }),
    ) {
        report.differ(format!(
            "sequence {index} (seed {}), setup: {difference}",
            config.seed
        ));
    }
    for position in 0..config.max_ops {
        let Some(draw) = g.draw() else { break };
        let request = json!({
            "op": "apply",
            "transaction": draw.description,
            "context": draw.context,
        });
        let answer = ask(model, pool, &request, &mut asked)?;
        let Some(raw) = (answer["tx_hex"].as_str()).and_then(|text| hex::decode(text).ok()) else {
            // The model refused to build the description: nothing for the node to judge.
            report.unbuildable += 1;
            continue;
        };
        let node = match apply_in(&mut world, &rules, &draw.context, &raw, None, false)? {
            Verdict::Output(value) | Verdict::Partial { value, .. } => value,
            Verdict::Refused(code) => json!({ "result": { "error": code } }),
        };
        record(report, &draw, &answer);
        for difference in compare(&answer, &node) {
            report.differ(format!(
                "sequence {index} (seed {}), transaction {position} ({}): {difference}",
                config.seed, draw.kind
            ));
        }
        g.observe(&draw, &answer);
        report.compared += 1;
    }
    ask(model, pool, &json!({ "op": "invariant" }), &mut asked)?;
    report.sequences += 1;
    Ok(())
}

fn record(report: &mut Report, draw: &Draw, answer: &Value) {
    let entry = report.by_kind.entry(draw.kind.to_owned()).or_default();
    if answer["result"]["ok"] == true {
        entry.0 += 1;
    } else {
        entry.1 += 1;
        if let Some(code) = answer["result"]["error"].as_str() {
            *report.codes.entry(code.to_owned()).or_default() += 1;
        }
    }
}

/// One sequence on the model alone: the draws are built, applied and recorded, nothing is asked
/// of the node. The dry run of the strategies against the model's own answers.
fn model_sequence(
    model: &mut Model,
    pool: &KeyPool,
    config: &Config,
    index: u64,
    report: &mut Report,
) -> Outcome<()> {
    let mut g = Gen::new(config.seed, config.class, index);
    let mut asked = Vec::new();
    ask(model, pool, &json!({ "op": "reset" }), &mut asked)?;
    ask(
        model,
        pool,
        &json!({ "op": "pool", "size": POOL_SIZE }),
        &mut asked,
    )?;
    for step in g.setup() {
        ask(
            model,
            pool,
            &json!({ "op": "setup", "steps": [step] }),
            &mut asked,
        )?;
    }
    for _ in 0..config.max_ops {
        let Some(draw) = g.draw() else { break };
        let request = json!({
            "op": "apply",
            "transaction": draw.description,
            "context": draw.context,
        });
        let answer = ask(model, pool, &request, &mut asked)?;
        if answer["tx_hex"].as_str().is_none() {
            report.unbuildable += 1;
            continue;
        }
        record(report, &draw, &answer);
        g.observe(&draw, &answer);
        report.compared += 1;
    }
    ask(model, pool, &json!({ "op": "invariant" }), &mut asked)?;
    report.sequences += 1;
    Ok(())
}

/// The strategies against the model alone: `config.seqs` sequences, no node. It shows which kinds
/// the draws reach, how many the model accepts and refuses, and that the model can build what is
/// drawn; it compares nothing, so it is not a pass of the level.
pub fn dry_run(config: &Config) -> Result<Report, String> {
    let started = Instant::now();
    let mut model = Model::start(&default_dir()).map_err(|e| e.to_string())?;
    let pool = KeyPool::new(POOL_SIZE);
    let mut report = Report::default();
    let mut ended = Ok(());
    for index in 0..config.seqs {
        if let Err(error) = model_sequence(&mut model, &pool, config, index, &mut report) {
            ended = Err(format!("sequence {index}: {error:?}"));
            break;
        }
    }
    model.stop();
    report.elapsed = started.elapsed();
    ended.map(|()| report)
}

/// Run the sequences of `config`: the model started, every sequence on a fresh world of both
/// sides. A fault of the run (the model's, the pool's, a transaction the node's rules gave no
/// verdict with a code for) ends it with an error: it is never a pass.
pub fn run(config: &Config) -> Result<Report, String> {
    let started = Instant::now();
    let mut model = Model::start(&default_dir()).map_err(|e| e.to_string())?;
    let pool = Rc::new(KeyPool::new(POOL_SIZE));
    let mut report = Report::default();
    let mut ended = Ok(());
    for index in 0..config.seqs {
        if let Err(error) = sequence(&mut model, &pool, config, index, &mut report) {
            ended = Err(format!("sequence {index}: {error:?}"));
            break;
        }
    }
    model.stop();
    report.elapsed = started.elapsed();
    ended.map(|()| report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(ok: bool, section: &str) -> Value {
        json!({
            "result": if ok { json!({ "ok": true }) } else { json!({ "error": "bad_nonce" }) },
            "digest": { "combined": "cc", "sections": {
                "supply": "s", "accounts": "a", "key_index": "k", "assets": section, "escrow": "e" } },
            "txid": "t", "fee": "1", "balance_changes": {}, "escrow_opened": [],
            "escrow_closed": [], "assets_created": [],
        })
    }

    #[test]
    fn equal_answers_do_not_differ_and_each_member_that_differs_is_named() {
        assert!(compare(&answer(true, "x"), &answer(true, "x")).is_empty());
        let verdict = compare(&answer(true, "x"), &answer(false, "x"));
        assert!(
            verdict.iter().any(|d| d.starts_with("result:")),
            "{verdict:?}"
        );
        let section = compare(&answer(true, "x"), &answer(true, "y"));
        assert_eq!(section.len(), 1, "{section:?}");
        assert!(
            section[0].starts_with("digest section assets"),
            "{section:?}"
        );
        let mut other = answer(true, "x");
        other["balance_changes"] = json!({ "a0": { "ab": "+1" } });
        assert!(compare(&answer(true, "x"), &other)[0].starts_with("balance_changes"));
    }

    #[test]
    fn a_refused_transaction_is_compared_on_its_code_and_digest_alone() {
        let mut node = answer(false, "x");
        node["txid"] = json!("other");
        assert!(compare(&answer(false, "x"), &node).is_empty());
        let mut node = answer(false, "x");
        node["result"] = json!({ "error": "insufficient_balance" });
        assert_eq!(compare(&answer(false, "x"), &node).len(), 1);
    }

    #[test]
    fn every_class_runs_once_its_code_is_built_and_names_what_each_class_needs() {
        let config = |class| Config {
            class,
            seqs: 1,
            seed: 1,
            max_ops: 4,
        };
        // The keys, the state, the settlement and the rules of the four milestones are built.
        for class in Class::ALL {
            assert_eq!(plan(&config(class)), Plan::Runnable, "{}", class.name());
        }
        // What a class needs of the node, by name, whether or not it is on.
        let assets = needs(Class::Assets);
        for token in [
            "key-pool",
            "state-assets",
            "rules-assets",
            "ledger-sections",
            "settlement",
        ] {
            assert!(assets.contains(&token), "{token}");
        }
        assert!(!assets.contains(&"rules-htlc"));
        assert!(needs(Class::Htlc).contains(&"rules-htlc"));
        assert!(needs(Class::Swap).contains(&"rules-swap"));
    }

    #[test]
    fn the_report_names_the_kinds_never_drawn_and_projects_the_time_of_a_full_run() {
        let config = Config {
            class: Class::Assets,
            seqs: 100,
            seed: 7,
            max_ops: 64,
        };
        let mut report = Report {
            sequences: 100,
            compared: 400,
            elapsed: Duration::from_secs(10),
            ..Report::default()
        };
        report.by_kind.insert("asset_create".into(), (30, 10));
        let text = report.render(&config, 10_000);
        assert!(text.contains("asset_create"), "{text}");
        assert!(
            text.contains("transfer                 never drawn"),
            "{text}"
        );
        assert!(text.contains("1000 s projected for 10000"), "{text}");
        assert!(report.passed());
        report.differ("x".into());
        assert!(!report.passed());
    }
}
