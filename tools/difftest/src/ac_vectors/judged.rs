//! The operations of the asset vectors whose records a test of `heartwood-crypto` already compares
//! one by one.
//!
//! The runner does not answer such a record a second time. It runs the named test files in the
//! same invocation (`cargo test`, the command of [`crate::id_vectors::judged`]) and counts the
//! records as judged in them only when every file of the operation ran and passed and the count
//! lines the files printed add up to the records the operation's entry covers. A test that ran and
//! failed, or timed out, makes the records failures; a test that did not run, or a count that
//! differs, leaves them not implemented.
//!
//! An entry covers the records its `covers` takes, from the record's input alone. The records of an
//! operation that the tests leave out wait for a token or are held back, and the tests of
//! `tests/ac_vectors_decode.rs` assert that no record falls between the two.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::{Vectors, of_identity_kind};
use crate::id_vectors::judged::{TestCommand, Unfit, read_output, target};

/// One operation judged in test files.
#[derive(Debug, Clone, Copy)]
pub struct Judged {
    /// The operation.
    pub op: &'static str,
    /// The test files that compare its records; together they compare every covered record once.
    pub files: &'static [&'static str],
    /// Whether the files compare the record with this input.
    pub covers: fn(&Value) -> bool,
}

const VECTORS: &str = "packages/crypto/tests/ac_vectors.rs";
const BODIES: &str = "packages/crypto/tests/ac_bodies.rs";
const TIME_LOCKS: &str = "packages/crypto/tests/ac_time_locks.rs";
const HASH_LOCKS: &str = "packages/crypto/tests/ac_hash_locks.rs";
const SWAP_BODIES: &str = "packages/crypto/tests/ac_swap_bodies.rs";
const FEES: &str = "packages/crypto/tests/ac_fees.rs";
const LOADER: &str = "packages/crypto/tests/ac_loader.rs";
const TRANSACTIONS: &str = "packages/crypto/tests/ac_transactions.rs";

fn every(_: &Value) -> bool {
    true
}

/// Every kind but `transfer` and `burn`, whose bodies and floors the subjects of the harness answer.
fn asset_kind(input: &Value) -> bool {
    !of_identity_kind(input)
}

/// A changed offer that is still an offer: a version other than 1 is none the offer type holds.
fn still_an_offer(input: &Value) -> bool {
    input["field"] != "version"
}

const fn all(op: &'static str, files: &'static [&'static str]) -> Judged {
    Judged {
        op,
        files,
        covers: every,
    }
}

/// The operations judged in test files. An operation that is not here is answered by its subject.
pub const JUDGED: &[Judged] = &[
    all("field.decimals", &[VECTORS]),
    all("field.distribution_count", &[VECTORS]),
    all("field.distribution_entry", &[VECTORS]),
    all("field.exit_amount", &[VECTORS]),
    all("field.flag", &[VECTORS]),
    all("field.name", &[VECTORS]),
    all("field.role", &[VECTORS]),
    all("field.supply", &[VECTORS]),
    all("field.symbol", &[VECTORS]),
    all("field.uri", &[VECTORS]),
    all("id.asset", &[VECTORS]),
    all("field.unlock_slot", &[TIME_LOCKS]),
    all("id.entry", &[TIME_LOCKS]),
    all("id.htlc", &[HASH_LOCKS]),
    all("hash_lock", &[HASH_LOCKS]),
    all("id.offer", &[SWAP_BODIES]),
    Judged {
        op: "id.offer_change",
        files: &[SWAP_BODIES],
        covers: still_an_offer,
    },
    Judged {
        op: "body.encode",
        files: &[BODIES, TIME_LOCKS, HASH_LOCKS, SWAP_BODIES],
        covers: asset_kind,
    },
    Judged {
        op: "body.decode",
        files: &[BODIES, TIME_LOCKS, HASH_LOCKS, SWAP_BODIES],
        covers: asset_kind,
    },
    all("fee.addon_bytes", &[FEES]),
    all("fee.allowance", &[FEES]),
    all("fee.floor", &[FEES]),
    all("fee.surcharge", &[FEES]),
    all("fee.units", &[FEES]),
    Judged {
        op: "fee.tx",
        files: &[FEES],
        covers: asset_kind,
    },
    all("field.entry_minimum", &[LOADER]),
    all("milestone.check", &[LOADER]),
    all("milestone.params_at", &[LOADER]),
    all("exit.read", &[TRANSACTIONS]),
    all("tx.decode", &[TRANSACTIONS]),
    all("id.tx", &[TRANSACTIONS]),
    all("id.tx_fee_change", &[TRANSACTIONS]),
];

/// The entry of `op`, if test files judge it.
pub fn entry(op: &str) -> Option<&'static Judged> {
    JUDGED.iter().find(|judged| judged.op == op)
}

/// Whether test files judge the record with this operation and input.
pub fn covers(op: &str, input: &Value) -> bool {
    entry(op).is_some_and(|judged| (judged.covers)(input))
}

/// How the test files of one operation ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// Every file ran and passed in this run, and together they judged the covered records.
    Passed,
    /// A file ran and failed, or timed out: the records are failing.
    Failed(String),
    /// A file did not run, or the counts differ: the records stay not implemented.
    Open(String),
}

/// The runs of the test files and what they mean for each operation.
#[derive(Debug, Default)]
pub struct Runs {
    /// One report line per file that ran.
    pub lines: Vec<String>,
    /// The state of each operation asked for.
    pub ops: BTreeMap<&'static str, State>,
}

/// Run the test files of the operations `ops`, each file once, and decide each operation. The
/// records an operation's entry covers are counted over the whole of `vectors`, as the tests read
/// the whole files.
pub fn run(vectors: &Vectors, ops: &BTreeSet<&'static str>, command: &dyn TestCommand) -> Runs {
    let mut runs = Runs::default();
    let mut files: BTreeMap<&'static str, Result<BTreeMap<String, Vec<usize>>, Unfit>> =
        BTreeMap::new();
    for judged in JUDGED.iter().filter(|judged| ops.contains(judged.op)) {
        for path in judged.files {
            if files.contains_key(path) {
                continue;
            }
            let facts = target(path)
                .ok_or_else(|| Unfit::NotRun("not a test file of a package".to_owned()))
                .and_then(|(package, test)| command.run(&package, &test).map_err(Unfit::NotRun))
                .and_then(|out| read_output(&out));
            runs.lines.push(match &facts {
                Ok(facts) => format!(
                    "judged in {path}: test passed in this run ({} passed)",
                    facts.tests_passed
                ),
                Err(Unfit::NotRun(why)) => format!("judged in {path}: NOT RUN ({why})"),
                Err(Unfit::Failed(why)) => {
                    format!("judged in {path}: FAILED ({why}); the records count as failing")
                }
                Err(unfit) => format!("judged in {path}: TIMED OUT ({})", unfit.reason()),
            });
            files.insert(path, facts.map(|facts| facts.judged));
        }
        let covered = (vectors.records())
            .filter(|(_, record)| record["op"] == judged.op && (judged.covers)(&record["input"]))
            .count();
        let mut printed = 0;
        let mut state = State::Passed;
        for path in judged.files {
            match &files[path] {
                Ok(lines) => printed += lines.get(judged.op).map_or(0, |n| n.iter().sum()),
                Err(unfit) if unfit.is_failure() => {
                    state = State::Failed(format!("{path}: {}", unfit.reason()));
                    break;
                }
                Err(unfit) => state = State::Open(format!("{path}: {}", unfit.reason())),
            }
        }
        if state == State::Passed && printed != covered {
            state = State::Open(format!(
                "NOT COVERED: the tests judged {printed} records, the set holds {covered}"
            ));
        }
        runs.ops.insert(judged.op, state);
    }
    runs
}
