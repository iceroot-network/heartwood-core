//! Helpers shared by the integration tests: the golden vector files in `tests/vectors/` and the
//! devnet configuration they were generated under.
//!
//! A vector file is JSONL: a meta record first, then one record per case,
//! `{"op", "network", "height", "name"?, "input", "output"}`, or the same with `"error": {"class",
//! "message"}` in place of `"output"`. The files are compiled into the tests with `include_str!`,
//! so a missing file fails the build.

#![allow(dead_code)]

use std::sync::LazyLock;

use heartwood_crypto::utils::js;
use heartwood_kernel::RoundShape;
use heartwood_primitives::hash::sha256;
use heartwood_primitives::hex;
use serde_json::Value;

/// One case of a vector file.
#[derive(Debug, Clone)]
pub struct Record {
    /// 1-based line number in the file.
    pub line: usize,
    /// The oracle operation.
    pub op: String,
    /// The rule height the reference was set to.
    pub height: u64,
    /// The case label, if any.
    pub name: Option<String>,
    /// The operation's input.
    pub input: Value,
    /// The reference's output, or the class of the error it raised.
    pub expected: Result<Value, String>,
}

impl Record {
    /// `class:line op "name"`, for assertion messages.
    pub fn label(&self, class: &str) -> String {
        format!("{class}:{} {} {:?}", self.line, self.op, self.name)
    }
}

/// A parsed vector file.
#[derive(Debug, Clone)]
pub struct VectorFile {
    /// The vector class.
    pub class: String,
    /// The meta record.
    pub meta: Value,
    /// The cases, in file order.
    pub records: Vec<Record>,
}

impl VectorFile {
    /// Parse the text of the vector file of `class`. Panics, naming the line, on a malformed file.
    pub fn parse(class: &str, text: &str) -> VectorFile {
        let mut lines = text.lines().enumerate();
        let (_, first) = lines.next().expect("a meta record");
        let meta: Value = serde_json::from_str(first).expect("the meta record is JSON");
        assert_eq!(
            meta["op"], "meta",
            "{class}: the first record is not the meta record"
        );
        assert_eq!(
            meta["class"], class,
            "{class}: meta record of another class"
        );
        let records: Vec<Record> = lines
            .map(|(index, line)| {
                let value: Value = serde_json::from_str(line)
                    .unwrap_or_else(|e| panic!("{class}:{}: not JSON: {e}", index + 1));
                let expected = match (value.get("output"), value.get("error")) {
                    (Some(output), None) => Ok(output.clone()),
                    (None, Some(error)) => {
                        Err(error["class"].as_str().expect("a class").to_owned())
                    }
                    _ => panic!("{class}:{}: neither output nor error", index + 1),
                };
                Record {
                    line: index + 1,
                    op: value["op"].as_str().expect("op").to_owned(),
                    height: value["height"].as_u64().expect("height"),
                    name: value.get("name").and_then(Value::as_str).map(str::to_owned),
                    input: value["input"].clone(),
                    expected,
                }
            })
            .collect();
        assert_eq!(meta["records"].as_u64(), Some(records.len() as u64));
        VectorFile {
            class: class.to_owned(),
            meta,
            records,
        }
    }
}

/// Load `tests/vectors/<class>.jsonl` (compiled in) as a [`VectorFile`].
#[allow(unused_macros)]
macro_rules! vector_file {
    ($class:literal) => {
        common::VectorFile::parse(
            $class,
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/vectors/",
                $class,
                ".jsonl"
            )),
        )
    };
}

/// What the round and slot rules read of the milestone file a record runs under: the round
/// length, the block time and the epoch. The vector files were made by the earlier reference, whose
/// milestone files are arrays of nested objects with values that the current loader's ranges
/// refuse (a round of 2^53 - 1 blocks); the rules take the numbers through [`RoundShape`], so the
/// records are read here and not loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shape {
    /// The key `activeDelegates` of the entry at height 1: the name in the stored milestone file of
    /// the vector records, kept.
    pub active_validators: u64,
    /// `blockTime` of the entry at height 1.
    pub block_time: u64,
    /// `epoch` of the entry at height 1.
    pub epoch: String,
}

impl RoundShape for Shape {
    fn active_validators(&self) -> u64 {
        self.active_validators
    }

    fn block_time(&self) -> u64 {
        self.block_time
    }
}

/// The shape of the milestone file text `text`, from its entry at height 1.
fn shape(text: &str) -> Shape {
    let entries: Vec<Value> = serde_json::from_str(text).expect("a milestone file");
    let first = entries
        .iter()
        .find(|entry| entry["height"] == 1)
        .expect("an entry at height 1");
    let number = |key: &str| {
        js::safe_integer(&first[key])
            .and_then(|n| u64::try_from(n).ok())
            .expect("a safe integer")
    };
    Shape {
        // The name of the stored record's field, kept.
        active_validators: number("activeDelegates"),
        block_time: number("blockTime"),
        epoch: first["epoch"].as_str().expect("an epoch").to_owned(),
    }
}

/// The devnet configuration of the vector files: the milestone file of the chain definition that
/// the earlier reference ran under (`tests/vectors/devnet-milestones.json`).
pub struct Devnet {
    /// The milestones' shape.
    pub milestones: Shape,
    /// SHA-256 of the milestone file, in hex.
    pub milestones_sha256: String,
}

pub static DEVNET: LazyLock<Devnet> = LazyLock::new(|| {
    let text = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/devnet-milestones.json"
    ));
    Devnet {
        milestones: shape(text),
        milestones_sha256: hex::encode(&sha256(text.as_bytes())),
    }
});

/// Check that `file` was generated under the devnet milestones of [`DEVNET`].
pub fn check_devnet(file: &VectorFile) {
    assert_eq!(
        file.meta["network"]["milestonesSha256"].as_str(),
        Some(DEVNET.milestones_sha256.as_str()),
        "{}: generated under other devnet milestones",
        file.class
    );
}

/// The milestones a record runs under: its own milestone file, or the devnet's.
pub fn milestones(record: &Record) -> Shape {
    match record.input.get("milestones") {
        None => DEVNET.milestones.clone(),
        Some(text) => shape(text.as_str().expect("milestones text")),
    }
}

/// Whether two JSON values are equal, numbers compared as the doubles `JSON.parse` reads.
pub fn same_json(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => js::number_value(x) == js::number_value(y),
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(x, y)| same_json(x, y))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y)
                    .all(|((kx, vx), (ky, vy))| kx == ky && same_json(vx, vy))
        }
        _ => a == b,
    }
}
