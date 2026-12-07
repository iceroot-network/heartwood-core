//! The state-level replay refuses a context no chain can produce.
//!
//! Twenty-nine `apply` records name a finalized height at or above their height. They are judged
//! through the context-injection entry point alone. Given to the replay entry point as a block,
//! such a context is refused as a fault before anything is built or applied: the input here is the
//! context of a stored record, given to the wrong entry point, and the refusal is the test.

use std::collections::BTreeMap;

use heartwood_difftest::ac_vectors::{Vectors, injected};
use heartwood_difftest::subjects::SubjectError;
use heartwood_difftest::subjects::assets_replay::replay_blocks;
use heartwood_difftest::subjects::assets_world::StandIn;
use serde_json::json;

#[test]
fn a_block_with_an_injected_context_is_refused_before_anything_is_built_or_applied() {
    let vectors = Vectors::stored().expect("the stored vectors load");
    let mut refused = 0;
    for (_, record) in vectors.records() {
        let context = &record["input"]["context"];
        if record["op"] != "apply" || !injected(context) {
            continue;
        }
        let mut block = context.clone();
        block["txs"] = json!([record["input"]["transaction"]]);
        let input = json!({ "setup": record["input"]["setup"], "blocks": [block] });
        let stored =
            json!({ "blocks": [{ "results": [{ "tx_hex": record["output"]["tx_hex"] }] }] });
        // No setup is given: an entry point that built the state first would fail on that.
        let answer = replay_blocks(&input, &stored, &BTreeMap::new(), &StandIn);
        match answer {
            Err(SubjectError::Failed(message)) => {
                assert!(message.contains("injection entry point"), "{message}");
            }
            other => panic!("{}: {other:?}", record["id"]),
        }
        refused += 1;
    }
    assert_eq!(refused, 29);
}
