//! Stubs for the operations of the specification vectors on the indexer: the received table and the measurements.
//!
//! Each operation that `vectors/id/manifest.json` assigns to the indexer crate has an entry in the
//! table below that reports that Heartwood has no implementation of it yet, as an unregistered
//! operation does. The work that writes an operation replaces its entry with the function that
//! answers it; the test of `subjects` keeps the table and the manifest in step.

use super::{Run, not_built};

/// The operations of this module, by the name the manifest gives them. The comment of each entry
/// names the vector classes that use it and the code that will answer it.
pub(super) const OPS: &[(&str, Run)] = &[
    // The four entries below are judged by a named test of the indexer instead of this table: I19
    // by `packages/indexer/tests/measure_vectors.rs` and I20 `received_rows` by
    // `packages/indexer/tests/received_vectors.rs`. The manifest names the file in `judged_in`; the
    // table has no entry that runs them here.
    // I19: indexer (declarations)
    ("declaration_memo", not_built),
    // I19: indexer (reliability)
    ("reliability", not_built),
    // I19: indexer (reward-sharing terms)
    ("terms_effective", not_built),
    // I20: indexer (received table)
    ("received_rows", not_built),
];
