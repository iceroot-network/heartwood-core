//! The candidate vectors of the asset layer (`vectors/ac`, format `heartwood-vectors/2`, written
//! by `tools/seedbed-model`): the files, the manifest, the table of operations and the runner.
//!
//! `manifest.json` lists seven class files with their SHA-256, record count, minimum count and the
//! records of each operation, the setups file, and the SHA-256 of `docs/spec/assets.md`. [`Vectors::load`]
//! checks all of it before any record is read, so a file that changed, a class under its minimum or
//! a specification the vectors were not generated from ends the run.
//!
//! The table [`ROWS`] names every `(class, operation)` of the manifest with the milestone that
//! delivers its code. The runner answers a record with the subject of its operation
//! ([`crate::subjects::assets`]) and compares the answer with the record's output. A record ends in
//! one of these ways:
//!
//! - **pass**, **partial** (equal except for named members the answer leaves out), **fail**;
//! - **not implemented**: the operation's subject is not written;
//! - **not runnable**: a piece of production code, or of the stored sets, that the record needs is
//!   not there, named by its token ([`have`]); the record is given to no code;
//! - **held back**: the record's signature is a stand-in the node cannot judge by design (the
//!   README's "records a node-side runner skips"); it is never run and is counted apart;
//! - **judged in** test files of `heartwood-crypto` that ran and passed in this invocation and
//!   compared exactly the records counted ([`judged`]); failing when such a test failed, and not
//!   implemented when it did not run;
//! - **later**: the record belongs to a milestone after the one selected (`AC=n`);
//! - **outside**: the record has no entry point in the node (the documents and files the wallets and
//!   the SDK read); it is counted, printed NOT RUNNABLE with its token and is no part of a node gate.
//!
//! Only a pass is a pass. A strict run fails unless the failing, partial, not implemented and
//! not runnable records of the selected milestones are all zero.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::subjects::assets::{self, Ctx};
use crate::subjects::assets_apply;
use crate::subjects::{SubjectError, Verdict};

pub mod have;
pub mod judged;
pub mod signed;

use crate::id_vectors::judged::{CargoTest, TestCommand};

/// The format string the manifest and every meta line carry.
pub const FORMAT: &str = "heartwood-vectors/2";

/// The directory of the stored vectors, from the crate's own place in the tree.
pub fn default_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/ac")
}

/// The specification the vectors are generated from, in the tree the crate is built from.
pub fn default_spec() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/spec/assets.md")
}

/// The milestone that delivers the code a record needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Milestone {
    /// A milestone of the node: 1 (assets), 2 (time locks), 3 (hash locks) or 4 (swaps).
    Ac(u8),
    /// No node code reads the record: the SDK's readers judge it.
    Sdk,
}

/// How the milestone of a row's records is found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivered {
    /// Every record of the row belongs to this milestone.
    At(Milestone),
    /// By the kinds of the transactions the record and its setup hold ([`kinds_of`]).
    ByKind,
}

/// One row of the table of operations.
#[derive(Debug, Clone, Copy)]
pub struct Row {
    /// The vector class.
    pub class: &'static str,
    /// The operation.
    pub op: &'static str,
    /// The milestone of the row's records.
    pub delivered: Delivered,
}

const fn at(class: &'static str, op: &'static str, milestone: u8) -> Row {
    Row {
        class,
        op,
        delivered: Delivered::At(Milestone::Ac(milestone)),
    }
}

const fn by_kind(class: &'static str, op: &'static str) -> Row {
    Row {
        class,
        op,
        delivered: Delivered::ByKind,
    }
}

const fn sdk(class: &'static str, op: &'static str) -> Row {
    Row {
        class,
        op,
        delivered: Delivered::At(Milestone::Sdk),
    }
}

/// Every `(class, operation)` of the manifest. The codecs, fields, ids, fee units and loader keys
/// are built for all four milestones, so their rows belong to the first; a rule record belongs to
/// the latest milestone among the kinds it and its setup hold.
pub const ROWS: &[Row] = &[
    at("ac-fields", "fee.addon_bytes", 1),
    at("ac-fields", "field.amount_text", 1),
    at("ac-fields", "field.decimals", 1),
    at("ac-fields", "field.distribution_count", 1),
    at("ac-fields", "field.distribution_entry", 1),
    at("ac-fields", "field.entry_minimum", 1),
    at("ac-fields", "field.exit_amount", 1),
    at("ac-fields", "field.flag", 1),
    at("ac-fields", "field.name", 1),
    at("ac-fields", "field.role", 1),
    at("ac-fields", "field.supply", 1),
    at("ac-fields", "field.symbol", 1),
    at("ac-fields", "field.unlock_slot", 1),
    at("ac-fields", "field.unlock_time", 1),
    at("ac-fields", "field.uri", 1),
    at("ac-fields", "milestone.check", 1),
    at("ac-fields", "milestone.params_at", 1),
    at("ac-bodies", "body.decode", 1),
    at("ac-bodies", "body.encode", 1),
    at("ac-bodies", "exit.read", 1),
    at("ac-bodies", "tx.decode", 1),
    at("ac-ids", "hash_lock", 1),
    at("ac-ids", "id.asset", 1),
    at("ac-ids", "id.entry", 1),
    at("ac-ids", "id.htlc", 1),
    at("ac-ids", "id.offer", 1),
    at("ac-ids", "id.offer_change", 1),
    at("ac-ids", "id.tx", 1),
    at("ac-ids", "id.tx_fee_change", 1),
    at("ac-ids", "sm.offer", 1),
    at("ac-ids", "tags.registry", 1),
    at("ac-ids", "tags.signing_prefix", 1),
    at("ac-fees", "fee.allowance", 1),
    at("ac-fees", "fee.floor", 1),
    at("ac-fees", "fee.surcharge", 1),
    at("ac-fees", "fee.swap", 4),
    at("ac-fees", "fee.tx", 1),
    at("ac-fees", "fee.units", 1),
    by_kind("ac-rules", "apply"),
    by_kind("ac-rules", "replay"),
    by_kind("ac-swap", "apply"),
    by_kind("ac-swap", "replay"),
    sdk("ac-swap", "offer.file"),
    sdk("ac-swap", "offer.file_parse"),
    sdk("ac-docs", "list.badge"),
    sdk("ac-docs", "list.check"),
    sdk("ac-docs", "metadata.check"),
    sdk("ac-docs", "metadata.fetch"),
];

/// The row of `(class, op)`.
pub fn row(class: &str, op: &str) -> Option<&'static Row> {
    ROWS.iter().find(|row| row.class == class && row.op == op)
}

/// The milestone that delivers the rule of a transaction kind, by the name the vectors give it.
pub fn milestone_of_kind(kind: &str) -> Option<u8> {
    Some(match kind {
        "asset_create"
        | "asset_metadata_update"
        | "authority_propose"
        | "authority_accept"
        | "authority_cancel"
        | "authority_renounce"
        | "asset_exit"
        | "transfer"
        | "burn" => 1,
        "time_lock_transfer" | "time_lock_claim" => 2,
        "htlc_lock" | "htlc_claim" | "htlc_refund" => 3,
        "swap" => 4,
        _ => return None,
    })
}

/// One class file of the manifest.
#[derive(Debug, Clone)]
pub struct Class {
    /// The class name.
    pub name: String,
    /// The least number of records the class may hold.
    pub minimum: usize,
    /// The records of each operation, as the manifest counts them.
    pub operations: BTreeMap<String, usize>,
    /// The records in file order (the meta line left out).
    pub records: Vec<Value>,
}

/// A vector directory: the classes in the manifest's order and the setups by id.
#[derive(Debug)]
pub struct Vectors {
    /// The class files.
    pub classes: Vec<Class>,
    /// The setups of the rule records, by id.
    pub setups: BTreeMap<String, Value>,
    /// The signed twins of the rule records, when the tree holds them ([`signed`]).
    pub signed: Option<signed::Signed>,
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

pub(crate) fn count(value: &Value, key: &str) -> Result<usize, String> {
    value[key]
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| format!("no count {key}"))
}

/// The lines of a file after its meta line, which must name `class` and count them.
pub(crate) fn lines_of(name: &str, class: &str, bytes: Vec<u8>) -> Result<Vec<Value>, String> {
    let text = String::from_utf8(bytes).map_err(|_| format!("{name}: not UTF-8"))?;
    let mut lines = text.lines().enumerate();
    let (_, first) = lines.next().ok_or_else(|| format!("{name}: empty"))?;
    let meta: Value = serde_json::from_str(first).map_err(|e| format!("{name}:1: {e}"))?;
    let mut records = Vec::new();
    for (n, line) in lines {
        let record: Value =
            serde_json::from_str(line).map_err(|e| format!("{name}:{}: {e}", n + 1))?;
        if record["op"] == "meta" {
            return Err(format!("{name}:{}: a meta line after the first", n + 1));
        }
        records.push(record);
    }
    if meta["op"] != "meta"
        || meta["class"] != class
        || meta["format"] != FORMAT
        || count(&meta, "records").ok() != Some(records.len())
    {
        return Err(format!("{name}: the meta line disagrees with the file"));
    }
    Ok(records)
}

impl Vectors {
    /// Read `dir` and check it against its manifest and against the specification at `spec`: the
    /// SHA-256 and record count of every file, each class at or above its minimum, the records of
    /// each operation, the total, and the SHA-256 of the specification.
    pub fn load(dir: &Path, spec: &Path) -> Result<Vectors, String> {
        let read = |path: &Path| fs::read(path).map_err(|e| format!("{}: {e}", path.display()));
        let manifest_path = dir.join("manifest.json");
        let manifest: Value = serde_json::from_slice(&read(&manifest_path)?)
            .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
        if manifest["format"] != FORMAT {
            return Err(format!("{}: the format is not {FORMAT}", dir.display()));
        }
        if manifest["spec_sha256"].as_str() != Some(&sha256_hex(&read(spec)?)) {
            return Err(format!(
                "{}: the vectors were not generated from this specification (spec_sha256 differs)",
                spec.display()
            ));
        }
        let checked = |entry: &Value, class: &str| -> Result<Vec<Value>, String> {
            let name = entry["file"].as_str().ok_or("a file entry has no name")?;
            if name.contains('/') || name.contains("..") {
                return Err(format!("{name}: a file name outside the vector directory"));
            }
            let bytes = read(&dir.join(name))?;
            if entry["sha256"].as_str() != Some(&sha256_hex(&bytes)) {
                return Err(format!("{name}: the SHA-256 differs from the manifest's"));
            }
            let records = lines_of(name, class, bytes)?;
            if count(entry, "records")? != records.len() {
                return Err(format!(
                    "{name}: the record count differs from the manifest's"
                ));
            }
            Ok(records)
        };
        let mut classes = Vec::new();
        for entry in manifest["files"]
            .as_array()
            .ok_or("the manifest lists no files")?
        {
            let name = entry["class"].as_str().ok_or("a file entry has no class")?;
            let records = checked(entry, name)?;
            let minimum = count(entry, "minimum")?;
            if records.len() < minimum {
                return Err(format!(
                    "{name}: {} records, under the minimum {minimum}",
                    records.len()
                ));
            }
            let mut operations = BTreeMap::new();
            for (op, n) in entry["operations"]
                .as_object()
                .ok_or_else(|| format!("{name}: no operations"))?
            {
                let n = n.as_u64().and_then(|n| usize::try_from(n).ok());
                operations.insert(
                    op.clone(),
                    n.ok_or_else(|| format!("{name} {op}: no count"))?,
                );
            }
            let mut found: BTreeMap<String, usize> = BTreeMap::new();
            for record in &records {
                if record["class"] != name {
                    return Err(format!("{name}: a record of another class"));
                }
                let op = record["op"]
                    .as_str()
                    .ok_or_else(|| format!("{name}: no op"))?;
                *found.entry(op.to_owned()).or_default() += 1;
            }
            if found != operations {
                return Err(format!(
                    "{name}: the records of its operations differ from the manifest's"
                ));
            }
            classes.push(Class {
                name: name.to_owned(),
                minimum,
                operations,
                records,
            });
        }
        let total: usize = classes.iter().map(|class| class.records.len()).sum();
        if count(&manifest, "total_records")? != total {
            return Err(format!("the manifest's total is not {total}"));
        }
        let mut setups = BTreeMap::new();
        for setup in checked(&manifest["setups"], "ac-setups")? {
            let id = setup["id"].as_str().ok_or("a setup has no id")?.to_owned();
            if setups.insert(id.clone(), setup).is_some() {
                return Err(format!("{id}: two setups"));
            }
        }
        // A vector file the manifest does not list is a file nobody checked.
        let listed: BTreeSet<&str> = manifest["files"]
            .as_array()
            .into_iter()
            .flatten()
            .chain([&manifest["setups"]])
            .filter_map(|entry| entry["file"].as_str())
            .collect();
        for entry in fs::read_dir(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .flatten()
        {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".jsonl") && !listed.contains(name.as_str()) {
                return Err(format!("{name}: a vector file the manifest does not list"));
            }
        }
        Ok(Vectors {
            classes,
            setups,
            signed: None,
        })
    }

    /// The stored vectors of the tree, checked against the tree's specification, with the signed
    /// twins of the rule records when the tree holds them, checked against the stored records.
    pub fn stored() -> Result<Vectors, String> {
        let mut vectors = Vectors::load(&default_dir(), &default_spec())?;
        if let Some(signed) = signed::Signed::stored()? {
            signed.check(&vectors)?;
            vectors.signed = Some(signed);
        }
        Ok(vectors)
    }

    /// The vectors of the directory `dir`, checked against the tree's specification. The signed
    /// twins are those of the tree, so they are read only when `dir` is the tree's own set; another
    /// set is judged without them.
    pub fn stored_in(dir: &Path) -> Result<Vectors, String> {
        if fs::canonicalize(dir).ok() == fs::canonicalize(default_dir()).ok() {
            return Vectors::stored();
        }
        Vectors::load(dir, &default_spec())
    }

    /// The records of every class, each with its class name.
    pub fn records(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.classes.iter().flat_map(|class| {
            class
                .records
                .iter()
                .map(move |record| (class.name.as_str(), record))
        })
    }
}

/// The transaction descriptions of a rule record: the one of an `apply`, those of every block of a
/// `replay`. Read only for the kind and for the marker of a stand-in signature.
pub fn descriptions(record: &Value) -> Vec<&Value> {
    let input = &record["input"];
    match input.get("transaction") {
        Some(one) => vec![one],
        None => input["blocks"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|block| block["txs"].as_array().into_iter().flatten())
            .collect(),
    }
}

/// The kinds of the transactions a rule record needs applied: its own and those of every block of
/// its setup. Empty for a record of another operation.
pub fn kinds_of<'a>(record: &'a Value, setups: &'a BTreeMap<String, Value>) -> BTreeSet<&'a str> {
    let own = descriptions(record);
    let setup = record["input"]["setup"]
        .as_str()
        .and_then(|id| setups.get(id));
    let of_setup = setup
        .and_then(|setup| setup["steps"].as_array())
        .into_iter()
        .flatten()
        .flat_map(|step| step["block"]["txs"].as_array().into_iter().flatten());
    own.into_iter()
        .chain(of_setup)
        .filter_map(|tx| tx["kind"].as_str())
        .collect()
}

/// The milestone of a record: its row's, or for a rule record the latest among its kinds. `None`
/// when the record has no row or names a kind the table does not know.
pub fn milestone(
    class: &str,
    record: &Value,
    setups: &BTreeMap<String, Value>,
) -> Option<Milestone> {
    match row(class, record["op"].as_str()?)?.delivered {
        Delivered::At(milestone) => Some(milestone),
        Delivered::ByKind => {
            let kinds = kinds_of(record, setups);
            let mut latest = None;
            for kind in kinds {
                latest = latest.max(Some(milestone_of_kind(kind)?));
            }
            latest.map(Milestone::Ac)
        }
    }
}

/// Why a rule record is never given to the node, if it is one of the stand-in signature records:
/// a description that says `valid: false` (a signature over another message), or the refusal
/// `offer_invalid_signature`. The second rule reads the record's output, to classify only.
pub fn standin_reason(record: &Value) -> Option<&'static str> {
    let wrong = |signers: &Value| {
        signers
            .as_array()
            .is_some_and(|list| list.iter().any(|entry| entry["valid"] == false))
    };
    if descriptions(record)
        .iter()
        .any(|tx| wrong(&tx["signers"]) || wrong(&tx["body"]["offer"]["signers"]))
    {
        return Some("a signature over another message (valid: false): a manual security test");
    }
    (record["output"]["result"]["error"] == "offer_invalid_signature").then_some(
        "the refusal offer_invalid_signature needs wrong or missing real signatures: a manual security test",
    )
}

/// Why a record is never run although its code exists: no production value can carry its input.
/// One kind today: an offer whose changed field is a version other than 1, which the offer type
/// does not hold (the decoder's refusal of such a version is a `body.decode` record).
pub fn no_value_reason(record: &Value) -> Option<&'static str> {
    (record["op"] == "id.offer_change" && record["input"]["field"] == "version")
        .then_some("an offer with a version other than 1 is no value of the offer type")
}

/// Whether the input names the kind `transfer` or `burn`, the two operations of the identity layer
/// whose asset rule the asset release changes.
pub fn of_identity_kind(input: &Value) -> bool {
    matches!(input["kind"].as_str(), Some("transfer" | "burn"))
}

/// Whether the input's transaction bytes are a `TRANSFER` or a `BURN` of an asset other than ROOT:
/// the type pair after the format byte, then the first 32 bytes of the body after the nonce, the
/// sender, the fee and the memo.
pub fn moves_another_asset(input: &Value) -> bool {
    let Some(bytes) = input["hex"]
        .as_str()
        .and_then(|text| heartwood_primitives::hex::decode(text).ok())
    else {
        return false;
    };
    let (Some(pair), Some(memo)) = (bytes.get(1..7), bytes.get(7 + 8 + 32 + 16)) else {
        return false;
    };
    let transfer_or_burn = pair == [1, 0, 0, 0, 6, 0] || pair == [2, 0, 0, 0, 0, 0];
    let body = 7 + 8 + 32 + 16 + 1 + usize::from(*memo);
    transfer_or_burn
        && bytes
            .get(body..body + 32)
            .is_some_and(|asset| asset != [0; 32])
}

/// Whether a block or an `apply` context names a finalized height at or above its own height. No
/// chain produces such a context; a record with one is run only through the context-injection
/// entry point.
pub fn injected(context: &Value) -> bool {
    match (
        context["finalized_height"].as_u64(),
        context["height"].as_u64(),
    ) {
        (Some(finalized), Some(height)) => finalized >= height,
        _ => false,
    }
}

/// Which records a run takes.
#[derive(Debug, Clone, Default)]
pub struct Selection {
    /// The milestone being gated (`AC=n`): the records of milestones 1 to n. `None` takes all four.
    pub ac: Option<u8>,
    /// Only these classes; empty takes every class.
    pub classes: Vec<String>,
}

/// How one record ended.
#[derive(Debug, Clone, PartialEq)]
pub enum Ended {
    /// The answer equals the record's output.
    Pass,
    /// Equal except for the members the answer leaves out.
    Partial(&'static str),
    /// The answer differs, or the harness could not ask.
    Fail(String),
    /// The operation's subject is not written.
    NotImplemented,
    /// The tokens the record needs that are off; the record was given to no code.
    NotRunnable(Vec<&'static str>),
    /// Held back by design: never run.
    HeldBack(&'static str),
    /// Judged in test files that ran and passed in this run.
    JudgedIn,
    /// Judged in a test file that ran and failed, or timed out, in this run.
    TestFailed,
    /// A milestone after the selected one.
    Later,
    /// No entry point in the node; the tokens name what would read the record.
    Outside(Vec<&'static str>),
}

/// The counts of one class.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counts {
    /// Records that pass.
    pub pass: usize,
    /// Records that pass in part.
    pub partial: usize,
    /// Records that fail.
    pub fail: usize,
    /// Records whose subject is not written.
    pub not_implemented: usize,
    /// Records that need a token that is off.
    pub not_runnable: usize,
    /// Records held back by design.
    pub held_back: usize,
    /// Records judged in test files that ran and passed in this run (not passes).
    pub judged_in: usize,
    /// Records of a later milestone than the selected one.
    pub later: usize,
    /// Records without an entry point in the node.
    pub outside: usize,
}

impl Counts {
    /// The records the run took.
    pub fn total(&self) -> usize {
        self.pass
            + self.partial
            + self.fail
            + self.not_implemented
            + self.not_runnable
            + self.held_back
            + self.judged_in
            + self.later
            + self.outside
    }

    fn add(&mut self, ended: &Ended) {
        match ended {
            Ended::Pass => self.pass += 1,
            Ended::Partial(reason) if *reason == assets_apply::DECODER_REFUSAL => {
                self.held_back += 1
            }
            Ended::Partial(_) => self.partial += 1,
            Ended::Fail(_) | Ended::TestFailed => self.fail += 1,
            Ended::JudgedIn => self.judged_in += 1,
            Ended::NotImplemented => self.not_implemented += 1,
            Ended::NotRunnable(_) => self.not_runnable += 1,
            Ended::HeldBack(_) => self.held_back += 1,
            Ended::Later => self.later += 1,
            Ended::Outside(_) => self.outside += 1,
        }
    }
}

/// The result of a run.
#[derive(Debug, Default)]
pub struct Report {
    /// The counts per class, in the manifest's order.
    pub classes: Vec<(String, Counts)>,
    /// The counts per `(class, op)`.
    pub ops: BTreeMap<(String, String), Counts>,
    /// Why records pass in part or are held back, with the number of records.
    pub reasons: BTreeMap<(&'static str, &'static str), usize>,
    /// One text per failing record.
    pub failures: Vec<String>,
    /// The records that wait for each token that is off (a record counts under each one it needs),
    /// those outside the node gate included.
    pub waiting: BTreeMap<&'static str, usize>,
    /// The runs of the test files that judge records: one line per file, and one per operation
    /// that is not judged in them after all.
    pub judged: Vec<String>,
    /// The `apply` records with an injected context among the records taken.
    pub injected: usize,
    /// The rule records that passed, each judged through its signed twin.
    pub twins: usize,
    /// The accepted `apply` records that passed: for each, the block was taken back and the state
    /// had the setup's stored digest again.
    pub reverted: usize,
}

impl Report {
    /// The counts of every class together.
    pub fn totals(&self) -> Counts {
        let mut all = Counts::default();
        for (_, c) in &self.classes {
            all.pass += c.pass;
            all.partial += c.partial;
            all.fail += c.fail;
            all.not_implemented += c.not_implemented;
            all.not_runnable += c.not_runnable;
            all.held_back += c.held_back;
            all.judged_in += c.judged_in;
            all.later += c.later;
            all.outside += c.outside;
        }
        all
    }

    /// Whether every record of the selected milestones took part and passed: the condition of a
    /// gate. The records held back by design and those outside the node are counted, not judged.
    pub fn is_complete(&self) -> bool {
        let t = self.totals();
        t.fail + t.partial + t.not_implemented + t.not_runnable == 0 && t.pass + t.judged_in > 0
    }

    /// Whether the command exits 1: a record failed, or `strict` is set and the run is not complete.
    pub fn fails(&self, strict: bool) -> bool {
        self.totals().fail > 0 || (strict && !self.is_complete())
    }

    /// The report as text.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{:<10}{:>7}{:>9}{:>6}{:>17}{:>14}{:>11}{:>11}{:>7}{:>9}{:>7}",
            "class",
            "pass",
            "partial",
            "fail",
            "not implemented",
            "not runnable",
            "held back",
            "judged in",
            "later",
            "outside",
            "total"
        );
        let line = |out: &mut String, name: &str, c: &Counts| {
            let _ = writeln!(
                out,
                "{name:<10}{:>7}{:>9}{:>6}{:>17}{:>14}{:>11}{:>11}{:>7}{:>9}{:>7}",
                c.pass,
                c.partial,
                c.fail,
                c.not_implemented,
                c.not_runnable,
                c.held_back,
                c.judged_in,
                c.later,
                c.outside,
                c.total()
            );
        };
        for (class, counts) in &self.classes {
            line(&mut out, class, counts);
        }
        let t = self.totals();
        line(&mut out, "all", &t);
        for ((class, op), counts) in &self.ops {
            if counts.not_implemented > 0 {
                let _ = writeln!(
                    out,
                    "not implemented {class} {op}: {} records",
                    counts.not_implemented
                );
            }
            if counts.not_runnable > 0 {
                let _ = writeln!(
                    out,
                    "NOT RUNNABLE {class} {op}: {} records",
                    counts.not_runnable
                );
            }
            if counts.outside > 0 {
                let _ = writeln!(
                    out,
                    "NOT RUNNABLE {class} {op}: {} records (no entry point in the node; outside the node gate)",
                    counts.outside
                );
            }
        }
        for (token, n) in &self.waiting {
            let _ = writeln!(out, "token {token} is off: {n} records wait for it");
        }
        for ((what, reason), n) in &self.reasons {
            let _ = writeln!(out, "{what}: {n} records: {reason}");
        }
        let _ = writeln!(
            out,
            "injected context: {} (run through the injection entry point only)",
            self.injected
        );
        let _ = writeln!(
            out,
            "judged through their signed twins: {} rule records; revert equals the setup's stored digest: {} accepted records",
            self.twins, self.reverted
        );
        for line in &self.judged {
            let _ = writeln!(out, "{line}");
        }
        for failure in &self.failures {
            let _ = writeln!(out, "FAIL {failure}");
        }
        let _ = writeln!(
            out,
            "{} of {} records pass in full; {} are judged in test files that passed in this run (counted apart from the passes); {}",
            t.pass,
            t.total(),
            t.judged_in,
            if self.is_complete() {
                "the selection is complete"
            } else {
                "the selection is NOT complete"
            }
        );
        out
    }
}

/// The left-out members removed from a copy of the record's output.
fn without(mut value: Value, pointers: &[&str]) -> Value {
    for pointer in pointers {
        if let Some((parent, key)) = pointer.rsplit_once('/')
            && let Some(Value::Object(map)) = value.pointer_mut(parent)
        {
            map.remove(key);
        }
    }
    value
}

/// Where two answers first differ, as a JSON pointer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Where(String);

impl Where {
    fn value_of(&self, value: &Value) -> Value {
        value.pointer(&self.0).cloned().unwrap_or(Value::Null)
    }
}

impl std::fmt::Display for Where {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "differs at {}",
            if self.0.is_empty() { "/" } else { &self.0 }
        )
    }
}

/// The pointer to the first member, in key order, at which `actual` and `wanted` differ.
fn first_difference(actual: &Value, wanted: &Value, path: String) -> Where {
    if let (Value::Object(a), Value::Object(w)) = (actual, wanted) {
        let mut keys: Vec<&String> = a.keys().chain(w.keys()).collect();
        keys.sort();
        keys.dedup();
        for key in keys {
            let (left, right) = (a.get(key), w.get(key));
            if left != right {
                let next = format!("{path}/{key}");
                return match (left, right) {
                    (Some(l), Some(r)) => first_difference(l, r, next),
                    _ => Where(next),
                };
            }
        }
    }
    Where(path)
}

/// How a record ended, from the subject's verdict and the record's output. A refusal is written
/// `{ "error": code }` in these vectors.
pub fn judge(verdict: Result<Verdict, SubjectError>, expected: &Value) -> Ended {
    let differs = |actual: &Value, wanted: &Value| {
        let cut = |v: &Value| v.to_string().chars().take(300).collect::<String>();
        let at = first_difference(actual, wanted, String::new());
        Ended::Fail(format!(
            "{at}: expected {}, got {}",
            cut(&at.value_of(wanted)),
            cut(&at.value_of(actual))
        ))
    };
    match verdict {
        Ok(Verdict::Output(actual)) if actual == *expected => Ended::Pass,
        Ok(Verdict::Output(actual)) => differs(&actual, expected),
        Ok(Verdict::Refused(code)) => {
            let actual = serde_json::json!({ "error": code });
            if actual == *expected {
                Ended::Pass
            } else {
                differs(&actual, expected)
            }
        }
        Ok(Verdict::Partial {
            value,
            left_out,
            reason,
        }) => {
            if let Some(missing) = left_out.iter().find(|p| expected.pointer(p).is_none()) {
                return Ended::Fail(format!(
                    "the left-out member {missing} is not in the record's output"
                ));
            }
            let wanted = without(expected.clone(), left_out);
            if value == wanted {
                Ended::Partial(reason)
            } else {
                differs(&value, &wanted)
            }
        }
        Err(SubjectError::NotImplemented) => Ended::NotImplemented,
        Err(SubjectError::HeldBack(reason)) => Ended::HeldBack(reason),
        Err(SubjectError::Failed(message)) => Ended::Fail(message),
    }
}

/// What the first pass decides for a record.
enum Stage {
    /// The record ended without any code being asked.
    Done(Ended),
    /// Test files judge the record; the operation names its entry.
    Judged(&'static str),
    /// The record's subject answers it.
    Subject,
}

fn stage(vectors: &Vectors, selection: &Selection, class: &str, record: &Value) -> Stage {
    let Some(milestone) = milestone(class, record, &vectors.setups) else {
        return Stage::Done(Ended::Fail(
            "no row, or a kind without a milestone".to_owned(),
        ));
    };
    let missing = have::missing(class, record, &vectors.setups);
    match milestone {
        Milestone::Sdk => return Stage::Done(Ended::Outside(missing)),
        Milestone::Ac(n) if selection.ac.is_some_and(|ac| n > ac) => {
            return Stage::Done(Ended::Later);
        }
        Milestone::Ac(_) => {}
    }
    if let Some(reason) = standin_reason(record).or_else(|| no_value_reason(record)) {
        return Stage::Done(Ended::HeldBack(reason));
    }
    if !missing.is_empty() {
        return Stage::Done(Ended::NotRunnable(missing));
    }
    let entry = record["op"].as_str().and_then(judged::entry);
    match entry {
        Some(entry) if (entry.covers)(&record["input"]) => Stage::Judged(entry.op),
        _ => Stage::Subject,
    }
}

/// The answer of the record's subject, judged.
fn ask(vectors: &Vectors, class: &str, record: &Value) -> Ended {
    let op = record["op"].as_str().unwrap_or_default();
    // A rule record is judged through its signed twin: the twin's input, stored bytes and output.
    // The stand-in record itself is given to no code.
    let twin = match (op, &vectors.signed) {
        ("apply" | "replay", Some(signed)) => {
            let id = record["id"].as_str().unwrap_or_default();
            match signed.records.get(id) {
                Some((_, twin)) => twin,
                None => return Ended::Fail("the record has no signed twin".to_owned()),
            }
        }
        _ => record,
    };
    let ctx = Ctx {
        class,
        op,
        input: &twin["input"],
        expected: &twin["output"],
        setups: &vectors.setups,
        signed: vectors.signed.as_ref(),
    };
    let verdict = match assets::find(op) {
        Some(run) => run(&ctx),
        None => Err(SubjectError::NotImplemented),
    };
    judge(verdict, &twin["output"])
}

/// Run the selected records of `vectors` against Heartwood's code. The test files that judge some
/// of the operations are run here, in this invocation, by `cargo test`.
pub fn run(vectors: &Vectors, selection: &Selection) -> Report {
    run_with(vectors, selection, &CargoTest)
}

/// [`run`] with the command that runs the judging tests; the tests give a fake one.
pub fn run_with(vectors: &Vectors, selection: &Selection, command: &dyn TestCommand) -> Report {
    let taken = || {
        (vectors.classes.iter())
            .filter(|class| selection.classes.is_empty() || selection.classes.contains(&class.name))
    };
    let mut stages = Vec::new();
    let mut asked = BTreeSet::new();
    for class in taken() {
        for record in &class.records {
            let stage = stage(vectors, selection, &class.name, record);
            if let Stage::Judged(op) = stage {
                asked.insert(op);
            }
            stages.push(stage);
        }
    }
    let runs = judged::run(vectors, &asked, command);
    let mut report = Report {
        judged: runs.lines.clone(),
        ..Report::default()
    };
    for (op, state) in &runs.ops {
        match state {
            judged::State::Passed => {}
            judged::State::Failed(why) => report.failures.push(format!("{op} judged in {why}")),
            judged::State::Open(why) => report
                .judged
                .push(format!("{op}: not judged in its tests: {why}")),
        }
    }
    let mut stages = stages.into_iter();
    for class in taken() {
        let mut counts = Counts::default();
        for record in &class.records {
            let ended = match stages.next() {
                Some(Stage::Done(ended)) => ended,
                Some(Stage::Judged(op)) => match runs.ops.get(op) {
                    Some(judged::State::Passed) => Ended::JudgedIn,
                    Some(judged::State::Failed(_)) => Ended::TestFailed,
                    Some(judged::State::Open(_)) | None => Ended::NotImplemented,
                },
                Some(Stage::Subject) => ask(vectors, &class.name, record),
                None => Ended::Fail("the two passes disagree".to_owned()),
            };
            let op = record["op"].as_str().unwrap_or_default().to_owned();
            counts.add(&ended);
            report
                .ops
                .entry((class.name.clone(), op.clone()))
                .or_default()
                .add(&ended);
            if op == "apply" && injected(&record["input"]["context"]) {
                report.injected += 1;
            }
            if matches!(ended, Ended::Pass) && matches!(op.as_str(), "apply" | "replay") {
                report.twins += 1;
                if record["output"]["result"]["ok"] == true {
                    report.reverted += 1;
                }
            }
            match ended {
                Ended::Partial(reason) if reason == assets_apply::DECODER_REFUSAL => {
                    *report.reasons.entry(("held back", reason)).or_default() += 1;
                }
                Ended::Partial(reason) => {
                    *report.reasons.entry(("partial", reason)).or_default() += 1;
                }
                Ended::HeldBack(reason) => {
                    *report.reasons.entry(("held back", reason)).or_default() += 1;
                }
                Ended::Fail(message) => report.failures.push(format!(
                    "{} {op}: {message}",
                    record["id"].as_str().unwrap_or(&class.name)
                )),
                Ended::NotRunnable(tokens) | Ended::Outside(tokens) => {
                    for token in tokens {
                        *report.waiting.entry(token).or_default() += 1;
                    }
                }
                Ended::Pass
                | Ended::NotImplemented
                | Ended::JudgedIn
                | Ended::TestFailed
                | Ended::Later => {}
            }
        }
        report.classes.push((class.name.clone(), counts));
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_is_compared_in_the_form_of_these_vectors() {
        let expected = serde_json::json!({ "error": "bad_value" });
        assert_eq!(
            judge(Ok(Verdict::Refused("bad_value".into())), &expected),
            Ended::Pass
        );
        assert!(matches!(
            judge(Ok(Verdict::Refused("other".into())), &expected),
            Ended::Fail(_)
        ));
        assert_eq!(
            judge(Err(SubjectError::NotImplemented), &expected),
            Ended::NotImplemented
        );
    }

    #[test]
    fn an_output_that_differs_from_the_record_fails_and_an_equal_one_passes() {
        let expected = serde_json::json!({ "result": { "ok": true }, "digest": "aa" });
        let other = serde_json::json!({ "result": { "ok": true }, "digest": "bb" });
        assert_eq!(
            judge(Ok(Verdict::Output(expected.clone())), &expected),
            Ended::Pass
        );
        assert!(matches!(
            judge(Ok(Verdict::Output(other)), &expected),
            Ended::Fail(_)
        ));
    }

    #[test]
    fn a_decoder_refusal_that_leaves_out_the_unsigned_bytes_counts_as_held_back_not_partial() {
        let mut counts = Counts::default();
        counts.add(&Ended::Partial(assets_apply::DECODER_REFUSAL));
        counts.add(&Ended::Partial("b is not built"));
        assert_eq!((counts.held_back, counts.partial), (1, 1));
        // The comparison of the rest is still made: a partial answer that differs fails.
        let expected =
            serde_json::json!({ "result": { "error": "bad_value" }, "unsigned_hex": "00" });
        let partial = |code: &str| Verdict::Partial {
            value: serde_json::json!({ "result": { "error": code } }),
            left_out: &["/unsigned_hex"],
            reason: assets_apply::DECODER_REFUSAL,
        };
        assert_eq!(
            judge(Ok(partial("bad_value")), &expected),
            Ended::Partial(assets_apply::DECODER_REFUSAL)
        );
        assert!(matches!(
            judge(Ok(partial("other")), &expected),
            Ended::Fail(_)
        ));
    }

    #[test]
    fn a_partial_answer_is_not_a_pass_and_a_missing_member_fails() {
        let expected = serde_json::json!({"a": 1, "b": 2});
        let partial = |left_out| Verdict::Partial {
            value: serde_json::json!({"a": 1}),
            left_out,
            reason: "b is not built",
        };
        assert_eq!(
            judge(Ok(partial(&["/b"])), &expected),
            Ended::Partial("b is not built")
        );
        assert!(matches!(
            judge(Ok(partial(&["/c"])), &expected),
            Ended::Fail(_)
        ));
    }

    #[test]
    fn a_context_is_injected_exactly_when_its_finalized_height_reaches_its_height() {
        let context = |f: u64, h: u64| serde_json::json!({"finalized_height": f, "height": h});
        assert!(injected(&context(20, 20)) && injected(&context(202, 20)));
        assert!(!injected(&context(19, 20)));
    }

    #[test]
    fn a_strict_run_fails_on_what_is_not_a_pass_and_not_on_what_is_counted_apart() {
        let report = |counts: Counts| Report {
            classes: vec![("ac-ids".to_owned(), counts)],
            ..Report::default()
        };
        let apart = Counts {
            pass: 1,
            held_back: 2,
            later: 3,
            outside: 4,
            ..Counts::default()
        };
        assert!(!report(apart.clone()).fails(true));
        for open in [
            Counts {
                not_implemented: 1,
                ..apart.clone()
            },
            Counts {
                not_runnable: 1,
                ..apart.clone()
            },
        ] {
            assert!(report(open.clone()).fails(true) && !report(open).fails(false));
        }
        let failing = Counts { fail: 1, ..apart };
        assert!(report(failing).fails(false));
        // A run that took nothing to judge is not complete.
        assert!(report(Counts::default()).fails(true));
    }
}
