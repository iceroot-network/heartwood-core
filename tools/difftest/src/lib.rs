//! `heartwood-difftest`: the test harness of Heartwood Core.
//!
//! Today it holds one level, the specification vectors of the IceRoot formats (`vectors/id`,
//! written by `tools/idref` from `docs/spec`). The other modules of the earlier harness stay in
//! the tree, unlisted, until the milestone that rewrites them for the new formats brings each back
//! (the crates they read are excluded from the workspace until then; see `make excluded`).
//!
//! - [`id_vectors`]: the vector files and their manifest, the partition of the operations by gate,
//!   and the runner that answers every record with Heartwood's code and counts the results per
//!   class.
//! - [`ac_vectors`]: the candidate vectors of the asset layer (`vectors/ac`, written by
//!   `tools/seedbed-model`): the files against their manifest, the table of operations by milestone
//!   and the runner.
//! - [`activation`]: the block at which a milestone entry takes effect and the values in force for
//!   each block of a chain, asked of the node's round rules; never compared by height.
//! - [`model`]: the reference model of the asset layer (`tools/seedbed-model`) as a subject over
//!   JSON lines, started and stopped by the harness, and the replay of the asset decode targets'
//!   fuzz corpus through its decoder.
//! - [`ac_model`] and [`strategies`]: the differential level of the asset stage (`make l1-ac`):
//!   random sequences of the asset operations applied by the node's rules and by the model, with
//!   the keys of a pool whose secrets the harness holds ([`model::key_pool`]).
//! - [`id_model`], [`id_values`] and [`id_sequences`]: the reference model as an oracle for the
//!   properties of the rules and for sequences of blocks, with the strategies that draw their inputs.
//! - [`gate`]: `difftest gate record`, which writes the gate record of a command (and a long run's
//!   ledger entry) for `tools/gate-record.sh`. The commands that read records back stay unlisted.
//! - [`subjects`]: Heartwood's answers to the operations of the manifest. An operation whose code
//!   does not exist yet answers "not implemented", and a record that needs bytes cut, appended or
//!   patched on purpose answers "not run", so that neither is counted as a pass.

#![warn(missing_docs)]

#[path = "levels/ac_api.rs"]
pub mod ac_api;
#[path = "levels/nminus1.rs"]
pub mod ac_nminus1;
#[path = "levels/nminus1_run.rs"]
pub mod ac_nminus1_run;
#[path = "levels/ac_supply.rs"]
pub mod ac_supply;
// The replayer of the previous release's side of N-1 is one file that is built there as a binary; this release's
// harness reads it as a module, so both sides run the same source. The file names the crate by its own name.
extern crate self as heartwood_difftest;
#[path = "../overlay/ac_n1_replay.rs"]
#[allow(dead_code)]
pub mod ac_n1_replay;
// The same for the pool's verdicts of N-1: one source, built as a binary in the previous release's checkout.
#[path = "../overlay/ac_n1_pool.rs"]
#[allow(dead_code)]
pub mod ac_n1_pool;
pub mod ac_vectors;
#[path = "levels/activation.rs"]
pub mod activation;
#[cfg(feature = "migration-drill")]
pub mod drill;
pub mod explore;
pub mod gate;
pub mod id_vectors;
/// The live runs of the ID devnet: built, not run.
#[path = "live/id.rs"]
pub mod live_id;
/// The reference model of the asset layer as a subject, and the corpus replay through it.
pub mod model {
    pub mod corpus;
    pub mod key_pool;
    pub mod python;
    pub mod verify_call;
}
/// The strategies of the asset operations' sequences.
pub mod strategies {
    pub mod assets;
}
/// The differential level of the asset stage: sequences applied by the node and by the model.
#[path = "levels/ac_model.rs"]
pub mod ac_model;
pub mod n1;
/// The scenario files of the ID live runs.
#[path = "scenario/id.rs"]
pub mod scenario_id;
/// A scratch directory for the tests that run a tree of their own.
pub mod scratch;
/// The kill test of the store: a stored chain replayed through the store in a child killed at seeded points.
pub mod store_crash;
pub mod subjects;

/// The reference model as an oracle: the properties of the rules and the sequences of blocks.
#[path = "levels/id_model.rs"]
pub mod id_model;
/// Progress lines of a long `id-model` run, and the report of a run that was stopped.
#[path = "levels/id_model_progress.rs"]
pub mod id_model_progress;
/// The production state machine's half of the sequences: signed scenarios applied and compared.
#[path = "levels/id_model_state.rs"]
pub mod id_model_state;

/// A production chain built from a model configuration: the genesis block and the blocks applied by
/// the state machine, with the digests of each height.
#[path = "levels/id_model_world.rs"]
pub mod id_model_world;
/// The strategies of the sequences of operations.
#[path = "strategies/id_sequences.rs"]
pub mod id_sequences;
/// The strategies of the values of the properties.
#[path = "strategies/id_values.rs"]
pub mod id_values;
/// The vote weights of a snapshot against the model, drawn around the 5 percent threshold.
#[path = "levels/id_weights.rs"]
mod id_weights;
/// The producers that build chains. Only the ID producer is part of this crate today; the earlier
/// producer's files stay in `src/lockstep/` until the milestone that rewrites them.
pub mod lockstep {
    pub mod dump;
    pub mod entry_keys;
    pub mod fin_cmd;
    pub mod fin_scenario;
    pub mod finality_cmd;
    pub mod gate_world;
    pub mod header_rules;
    pub mod id;
    pub mod mix_assets;
    pub mod proof_compare;
    pub mod proof_real;
    pub mod recovery_world;
    pub mod rust_led;
    pub mod slots;
    pub mod stall_compare;
    pub mod tree;
    pub mod twotip_state;
}

// ac-trace: the escrow model's traces, the 900-bound chains and the twins of the pause and fork drills.
/// The model's traces replayed through the production handlers (`make ac-trace`).
#[path = "levels/trace.rs"]
pub mod ac_trace;
/// The hash time-locked class at the 900-block bound: chains of five rounds and abstract chains.
#[path = "levels/trace_900.rs"]
pub mod ac_trace_900;
/// The plans of the pause and fork twins and of the 900-bound chains, read and run at the state level.
#[path = "levels/trace_plan.rs"]
pub mod ac_trace_plan;
