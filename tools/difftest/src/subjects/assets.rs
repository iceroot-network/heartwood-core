//! Heartwood's answers to the operations of the asset layer's candidate vectors (`vectors/ac`).
//!
//! One entry per operation of `vectors/ac/manifest.json`. An entry whose subject is not written
//! answers "not implemented"; the work that writes a subject replaces the entry with the function
//! that answers it. The records that a test of `heartwood-crypto` already compares one by one are
//! judged in that test (`ac_vectors::judged`) and never reach their entry here; the records of
//! such an operation that the test leaves out wait for a token, and get a subject with it. The tests of `tests/ac_vectors_table.rs` keep the table and the manifest in
//! step.
//!
//! A subject sees the record's input and the setups. It reads the record's output for two things
//! only: to classify the record, and to take the stored transaction bytes of a rule record
//! (`tx_hex`), which the generator writes there and which are given to the production decoder
//! unedited. It never copies an expected answer into its own.

use std::collections::BTreeMap;

use serde_json::Value;

use super::{Outcome, SubjectError, Verdict, assets_apply, assets_codec, assets_replay};
use crate::ac_vectors::signed::Signed;

/// One record as an asset subject sees it.
#[derive(Debug, Clone, Copy)]
pub struct Ctx<'a> {
    /// The vector class.
    pub class: &'a str,
    /// The operation.
    pub op: &'a str,
    /// The record's input.
    pub input: &'a Value,
    /// The record's output (see the module text for what may be read of it).
    pub expected: &'a Value,
    /// The setups of the rule records, by id.
    pub setups: &'a BTreeMap<String, Value>,
    /// The signed twins of the rule records, when the tree holds them.
    pub signed: Option<&'a Signed>,
}

/// An asset subject: the function that answers one operation.
pub type Run = fn(&Ctx<'_>) -> Outcome<Verdict>;

/// The answer of an operation whose subject is not written yet.
fn not_built(_: &Ctx<'_>) -> Outcome<Verdict> {
    Err(SubjectError::NotImplemented)
}

/// The operations of the asset vectors, by the name the manifest gives them.
pub const OPS: &[(&str, Run)] = &[
    // ac-fields
    ("fee.addon_bytes", not_built),
    ("field.amount_text", assets_codec::amount_text),
    ("field.decimals", not_built),
    ("field.distribution_count", not_built),
    ("field.distribution_entry", not_built),
    ("field.entry_minimum", not_built),
    ("field.exit_amount", not_built),
    ("field.flag", not_built),
    ("field.name", not_built),
    ("field.role", not_built),
    ("field.supply", not_built),
    ("field.symbol", not_built),
    ("field.unlock_slot", not_built),
    ("field.unlock_time", assets_codec::unlock_time),
    ("field.uri", not_built),
    ("milestone.check", not_built),
    ("milestone.params_at", not_built),
    // ac-bodies
    ("body.decode", assets_codec::identity_body_decode),
    ("body.encode", assets_codec::identity_body_encode),
    ("exit.read", not_built),
    ("tx.decode", not_built),
    // ac-ids
    ("hash_lock", not_built),
    ("id.asset", not_built),
    ("id.entry", not_built),
    ("id.htlc", not_built),
    ("id.offer", not_built),
    ("id.offer_change", not_built),
    ("id.tx", not_built),
    ("id.tx_fee_change", not_built),
    ("sm.offer", assets_codec::offer_message),
    ("tags.registry", assets_codec::tags_registry),
    ("tags.signing_prefix", assets_codec::tags_signing_prefix),
    // ac-fees
    ("fee.allowance", not_built),
    ("fee.floor", not_built),
    ("fee.surcharge", not_built),
    ("fee.swap", assets_codec::swap_length),
    ("fee.tx", assets_codec::identity_fee_tx),
    ("fee.units", not_built),
    // ac-rules, ac-swap
    ("apply", assets_apply::apply),
    ("replay", assets_replay::replay),
    ("offer.file", not_built),
    ("offer.file_parse", not_built),
    // ac-docs
    ("list.badge", not_built),
    ("list.check", not_built),
    ("metadata.check", not_built),
    ("metadata.fetch", not_built),
];

/// The function that answers `op`, if the operation is in the table.
pub fn find(op: &str) -> Option<Run> {
    OPS.iter()
        .find(|(name, _)| *name == op)
        .map(|(_, run)| *run)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stub_reports_no_implementation() {
        let (input, setups) = (Value::Null, BTreeMap::new());
        let ctx = Ctx {
            class: "ac-ids",
            op: "none",
            input: &input,
            expected: &input,
            setups: &setups,
            signed: None,
        };
        assert_eq!(not_built(&ctx), Err(SubjectError::NotImplemented));
        assert!(find("none").is_none() && find("apply").is_some());
    }
}
