//! The version differential of stage ID: the same scenario run on the previous release and on
//! this one, mapped to a common form and compared (plan section 6.5).
//!
//! - [`mapping`]: the names, amounts and heights that tie the two chains together.
//! - [`scenario`]: the scenario file, written once in the roles of the scenario, and its checks.
//! - [`generate`]: scenarios drawn from a seed (valid ones only).
//! - [`oracle`]: the previous release, served by `tools/oracle-n1` (a host process, no container).
//! - [`pq`]: the request the previous release's wrapper takes, built from a scenario.
//! - [`ids`]: this release's identities and the transactions of a scenario's intents, signed.
//! - [`bridge`]: the rules model of `tools/idref` as the engine of the ID chain, over JSON lines.
//! - [`projection`]: both chains in one form.
//! - [`precision`]: the vote split of the previous release and of this one, and the residual that
//!   the larger precision makes (plan 6.5, "Precision-aware vote projection").
//! - [`compare`]: the comparison of section 6.5 and what it reports.
//! - [`sanctioned`]: the SANCTIONED (ID) entries: a predicate each and the class it is hit by.
//! - [`batch`]: many scenario pairs in one run (`difftest n1-batch`).
//!
//! The ID lockstep producer that builds the ID chain is [`crate::lockstep::id`].

pub mod batch;
pub mod bridge;
pub mod compare;
pub mod generate;
pub mod ids;
pub mod mapping;
pub mod oracle;
pub mod pq;
pub mod precision;
pub mod projection;
pub mod rng;
pub mod sanctioned;
pub mod scenario;

/// The result type of the differential: a message that names what went wrong and where.
pub type Res<T> = Result<T, String>;
