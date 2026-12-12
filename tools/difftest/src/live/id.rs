//! The live runs of the ID devnet: `id-a` (2 rounds) and `id-b` (3 rounds), the scenarios
//! S-ID-L01 to S-ID-L14 (without L08) and S-ID-L16, the crash test, the conservation drill and the
//! block download timing test.
//!
//! BUILT, NOT RUN. No devnet is brought up from this code in the build: the one ID devnet and the
//! complete battery come after all of ID is built, on the word to run them. The pure parts (the run
//! geometry, the anchored log readers, the digest comparison, the checks over observed chains, the
//! planning of kills, the judgement of a drill) are unit-tested; the parts that start processes
//! and open sockets are written against traits and tested with in-memory stand-ins.
//!
//! - [`rules`](crate::live_id::rules): rounds, slots, the forging order and the reward tiers.
//! - [`run`](crate::live_id::run): the runs, their scenarios and rounds, and the run directory.
//! - [`logs`](crate::live_id::logs): the log markers, each read from the start of a message (anchored).
//! - [`api`](crate::live_id::api): the node API as a run reads it.
//! - [`flood`](crate::live_id::flood): the flood arm of S-ID-L17, with [`flood_resources`](crate::live_id::flood_resources)
//!   (the nodes' memory, descriptors, threads and CPU through a run) and [`flood_figures`](crate::live_id::flood_figures)
//!   (the missed slots and forge counts of each arm).
//! - [`digest`](crate::live_id::digest): the node's digest lines (CSD-2 per height) and their comparison across nodes.

#[path = "ac_checks.rs"]
pub mod ac_checks;
#[path = "ac_corpus.rs"]
pub mod ac_corpus;
#[path = "ac_exec.rs"]
pub mod ac_exec;
#[path = "ac_plan.rs"]
pub mod ac_plan;
#[path = "ac_reads.rs"]
pub mod ac_reads;
#[path = "ac_run.rs"]
pub mod ac_run;
// ac-stage: the stage runs of the asset release (append-only block).
#[path = "ac_gen1.rs"]
pub mod ac_gen1;
#[path = "ac_ladder.rs"]
pub mod ac_ladder;
#[path = "ac_soak.rs"]
pub mod ac_soak;
#[path = "ac_stage_exec.rs"]
pub mod ac_stage_exec;
#[path = "ac_upg.rs"]
pub mod ac_upg;
#[path = "id_api.rs"]
pub mod api;
#[path = "id_checks.rs"]
pub mod checks;
#[path = "id_cmd.rs"]
pub mod cmd;
#[path = "id_crash.rs"]
pub mod crash;
#[path = "id_digest.rs"]
pub mod digest;
#[path = "id_dist.rs"]
pub mod dist;
#[path = "id_drill.rs"]
pub mod drill;
#[path = "id_driver.rs"]
pub mod driver;
#[path = "id_exec.rs"]
pub mod exec;
pub mod flood;
#[path = "flood_figures.rs"]
pub mod flood_figures;
#[path = "flood_resources.rs"]
pub mod flood_resources;
pub mod flood_source;
#[path = "id_genesis.rs"]
pub mod genesis;
#[path = "id_logs.rs"]
pub mod logs;
#[path = "id_record.rs"]
pub mod record;
#[path = "id_rules.rs"]
pub mod rules;
#[path = "id_run.rs"]
pub mod run;
#[path = "id_scenarios.rs"]
pub mod scenarios;
pub mod sentry;
#[path = "id_setup.rs"]
pub mod setup;
#[path = "id_sync.rs"]
pub mod sync;
