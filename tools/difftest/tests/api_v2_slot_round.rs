//! The rows of `/round/validators` on the stored chain by slot (`api-corpus-v2/slots-round.jsonl`):
//! the answer by slot carries `consensus_key_id`, `vote_weight` and `ranking_rank` for each seat.
//!
//! NOT REGISTERED in `Cargo.toml` (the harness has `autotests = false`): the routes of the group that
//! writes those fields (the API of the first activation, branch `fin15`) are not in this tree. When
//! that branch is merged, add
//!
//! ```text
//! [[test]]
//! name = "api_v2_slot_round"
//! path = "tests/api_v2_slot_round.rs"
//! ```
//!
//! and run `cargo test -p heartwood-difftest --test api_v2_slot_round`.

use heartwood_difftest::subjects::api_v2::{fin_dir, run_corpus};

#[tokio::test(flavor = "current_thread")]
async fn the_round_routes_of_the_slots_chain_answer_as_the_reference_does() {
    let (count, differences) = run_corpus("slots-round", "slots", &fin_dir()).await;
    assert!(count >= 4, "slots-round: only {count} cases");
    assert!(
        differences.is_empty(),
        "slots-round: {} of {count} cases differ from the reference:\n{}",
        differences.len(),
        differences.join("\n")
    );
}
