//! The judge of the genesis refusals of AC-GEN1: a genesis with a group-3 body, on a chain built from
//! the distribution profile with every asset feature from height 1.
//!
//! No run calls it. The executor marks the step `genesis-refusal` of `recipes/ac-stage/ac-gen1.json`
//! as not shown live, because the tests of the builder and of the processor cover these refusals. The
//! judge starts nothing and reads no node.

use super::ac_ladder::Finding;

/// The judge of the genesis refusals: a genesis built with a group-3 body is refused by the
/// builder, and the same block by the processor.
pub fn judge_genesis_refusals(builder_refused: bool, processor_refused: bool) -> Vec<Finding> {
    vec![
        Finding::new(
            "gen1-genesis-builder",
            builder_refused,
            "a genesis with a group-3 body is refused by the builder".to_owned(),
        ),
        Finding::new(
            "gen1-genesis-processor",
            processor_refused,
            "the same block is refused by the processor".to_owned(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::super::ac_ladder::all_held;
    use super::*;

    #[test]
    fn a_judge_with_nothing_to_judge_is_no_pass() {
        assert!(!all_held(&[]));
        assert!(all_held(&judge_genesis_refusals(true, true)));
        assert!(!all_held(&judge_genesis_refusals(true, false)));
    }
}
