//! Heartwood's answers to the operations of the specification vectors.
//!
//! `vectors/id/manifest.json` assigns every `(class, op)` to a production subject. This module
//! keeps one table of operations: the modules `id_codec`, `id_rules`, `id_wire`, `id_genesis` and
//! `id_indexer` each list the operations of their subjects, and the entries whose code does not
//! exist yet are `not_built`. The work that writes an operation replaces its entry with the
//! function that answers it; the tests below keep the table and the manifest in step.
//!
//! A subject sees the record's input; it never copies the expected output into its answer. The
//! byte decoders also read the records whose bytes were cut, extended or malformed on purpose: a
//! decoder judges the format only, and no record that needs a tampered signature or proof is run.

/// The route corpus of the node API: its files and the judge of an answer.
pub mod api_v2;
/// A stored chain served to the routes of the node API.
pub mod api_v2_served;
pub mod assets;
pub mod assets_apply;
mod assets_codec;
pub mod assets_replay;
pub mod assets_world;
/// The hash time-locked handlers under the contexts of the escrow model (`levels/trace.rs`).
pub mod escrow_trace;
mod id_block_apply;
mod id_blocks;
mod id_codec;
mod id_config;
mod id_fees;
mod id_genesis;
mod id_genesis_build;
mod id_indexer;
mod id_primitives;
mod id_rules;
mod id_transactions;
mod id_tx_fields;
mod id_wire;

use heartwood_primitives::hex;
use serde_json::Value;

/// One record as a subject sees it.
#[derive(Debug, Clone, Copy)]
pub struct Case<'a> {
    /// The vector class.
    pub class: &'a str,
    /// The operation.
    pub op: &'a str,
    /// The record's input.
    pub input: &'a Value,
    /// The record's output; read only to classify the record (see the module text).
    pub expected: &'a Value,
    /// The record's note.
    pub note: &'a str,
}

/// Heartwood's answer to a record.
#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    /// An output, to be equal to the record's.
    Output(Value),
    /// A refusal with the specification's code.
    Refused(String),
    /// An output that leaves out fields of the record's output (JSON pointers); equal otherwise.
    Partial {
        /// What Heartwood produced.
        value: Value,
        /// The pointers into the record's output that `value` does not carry.
        left_out: &'static [&'static str],
        /// Why they are left out.
        reason: &'static str,
    },
}

/// Why a record has no verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubjectError {
    /// Heartwood has no code for the operation yet.
    NotImplemented,
    /// The record needs bytes cut, appended or patched on purpose; the reason says which.
    HeldBack(&'static str),
    /// The record's input is not what the operation reads: a fault of the harness or the vectors.
    Failed(String),
}

/// What a subject returns.
pub type Outcome<T> = Result<T, SubjectError>;

/// A subject: the function that answers one operation.
pub type Run = fn(&Case<'_>) -> Outcome<Verdict>;

/// Every operation of the harness with its function, from all the modules.
pub fn all_ops() -> impl Iterator<Item = &'static (&'static str, Run)> {
    id_codec::OPS
        .iter()
        .chain(id_rules::OPS)
        .chain(id_wire::OPS)
        .chain(id_genesis::OPS)
        .chain(id_indexer::OPS)
}

/// The function that answers `op`, if the operation is in the table.
pub fn find(op: &str) -> Option<Run> {
    all_ops().find(|(name, _)| *name == op).map(|(_, run)| *run)
}

/// The answer of an operation whose subject is not written yet.
pub(crate) fn not_built(_: &Case<'_>) -> Outcome<Verdict> {
    Err(SubjectError::NotImplemented)
}

pub(crate) fn failed(message: impl Into<String>) -> SubjectError {
    SubjectError::Failed(message.into())
}

pub(crate) fn refused(code: impl Into<String>) -> Outcome<Verdict> {
    Ok(Verdict::Refused(code.into()))
}

pub(crate) fn output(value: Value) -> Outcome<Verdict> {
    Ok(Verdict::Output(value))
}

/// The text field `key` of `value`.
pub(crate) fn text<'a>(value: &'a Value, key: &str) -> Outcome<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| failed(format!("no text field {key}")))
}

/// The bytes of the hexadecimal text field `key`.
pub(crate) fn bytes(value: &Value, key: &str) -> Outcome<Vec<u8>> {
    hex::decode(text(value, key)?).map_err(|_| failed(format!("{key} is not hexadecimal")))
}

/// The 32 bytes of the hexadecimal text field `key`.
pub(crate) fn array32(value: &Value, key: &str) -> Outcome<[u8; 32]> {
    <[u8; 32]>::try_from(bytes(value, key)?.as_slice())
        .map_err(|_| failed(format!("{key} is not 32 bytes")))
}

/// A decimal string as the vectors write it: digits only, no sign and no leading zero.
fn canonical_decimal(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

/// A list of one-byte versions: a JSON array of numbers.
pub(crate) fn version_list(value: &Value) -> Outcome<Vec<u8>> {
    value
        .as_array()
        .ok_or_else(|| failed("no list of versions"))?
        .iter()
        .map(|v| {
            v.as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .ok_or_else(|| failed("a version"))
        })
        .collect()
}

/// The unsigned number at `key`: a JSON number, or a decimal string (the vectors write 64-bit and
/// 128-bit values as strings).
pub(crate) fn number(value: &Value, key: &str) -> Outcome<u64> {
    match value.get(key) {
        Some(Value::String(s)) if canonical_decimal(s) => s
            .parse()
            .map_err(|_| failed(format!("{key} is not a number"))),
        Some(Value::String(_)) => Err(failed(format!("{key} is not a canonical decimal"))),
        Some(other) => other
            .as_u64()
            .ok_or_else(|| failed(format!("{key} is not a number"))),
        None => Err(failed(format!("no field {key}"))),
    }
}

/// The 128-bit decimal string at `key`.
pub(crate) fn wide(value: &Value, key: &str) -> Outcome<u128> {
    Some(text(value, key)?)
        .filter(|s| canonical_decimal(s))
        .ok_or_else(|| failed(format!("{key} is not a canonical decimal")))?
        .parse()
        .map_err(|_| failed(format!("{key} is not a decimal number")))
}

/// The `u32` at `key`.
pub(crate) fn small(value: &Value, key: &str) -> Outcome<u32> {
    u32::try_from(number(value, key)?).map_err(|_| failed(format!("{key} is above 32 bits")))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn manifest_operations() -> BTreeSet<String> {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/id/manifest.json");
        let text = std::fs::read_to_string(&path).expect("the vector manifest is readable");
        let manifest: Value = serde_json::from_str(&text).expect("the vector manifest is JSON");
        manifest["operations"]
            .as_array()
            .expect("the manifest lists its operations")
            .iter()
            .map(|entry| {
                entry["op"]
                    .as_str()
                    .expect("an operation has a name")
                    .to_owned()
            })
            .collect()
    }

    #[test]
    fn every_operation_is_listed_once() {
        let mut names: Vec<&str> = all_ops().map(|(op, _)| *op).collect();
        let count = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), count);
    }

    #[test]
    fn every_operation_of_the_specification_vectors_has_an_entry() {
        let listed: BTreeSet<&str> = all_ops().map(|(op, _)| *op).collect();
        let missing: Vec<String> = manifest_operations()
            .into_iter()
            .filter(|op| !listed.contains(op.as_str()))
            .collect();
        assert!(missing.is_empty(), "no entry for {missing:?}");
    }

    #[test]
    fn every_entry_names_an_operation_of_the_manifest() {
        let manifest = manifest_operations();
        for (op, _) in all_ops() {
            assert!(manifest.contains(*op), "{op} is not in the vector manifest");
        }
    }

    #[test]
    fn every_judged_in_path_of_the_manifest_is_an_existing_file_and_a_listed_operation() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let text = std::fs::read_to_string(root.join("vectors/id/manifest.json"))
            .expect("the vector manifest is readable");
        let manifest: Value = serde_json::from_str(&text).expect("the vector manifest is JSON");
        let mut judged = 0;
        for entry in manifest["operations"].as_array().expect("operations") {
            let Some(path) = entry.get("judged_in") else {
                continue;
            };
            let path = path.as_str().expect("a judged_in path is text");
            let op = entry["op"].as_str().expect("an operation has a name");
            assert!(
                root.join(path).is_file(),
                "{op} is judged in {path}, which is not a file"
            );
            assert!(find(op).is_some(), "{op} has no entry in the table");
            judged += 1;
        }
        // A change of this number comes to the chief of staff: see `judged::OPERATIONS`.
        assert_eq!(judged, 4, "the operations judged outside the table");
    }

    #[test]
    fn a_stub_reports_no_implementation() {
        let input = serde_json::json!({});
        let case = Case {
            class: "I02",
            op: "none",
            input: &input,
            expected: &input,
            note: "",
        };
        assert_eq!(not_built(&case), Err(SubjectError::NotImplemented));
    }
}
