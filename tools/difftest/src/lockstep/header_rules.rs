//! The header rules of the finality fields as the Rust side judges them on a lockstep chain: the
//! following state machine hands every header the leader wrote to the block processor's own rule
//! functions (`heartwood_blockchain::processor::{header_fields, finality_rules}`), over its own state
//! before the block and over the chain it has followed, in the order of `blocks.md` row 5a: rule 1,
//! rule 4, then rules 2 and 3.
//!
//! Where the fields are lifted (`finality.fieldsFrom`) rules 1 and 4 refuse; where finality is also
//! enforced (`finality.rulesFrom`) rules 2 and 3 refuse; on a chain that lifts the fields without
//! enforcing them rules 2 and 3 are judged and a break is reported as counted. The leader writes
//! honest headers, so on a lockstep chain every break is a difference between the two sides and stops
//! the run. Before the lift the decoder has already judged rule 0.

use heartwood_blockchain::processor::finality_rules::{
    ChainBlock, check_rules, latest_within_reach,
};
use heartwood_blockchain::processor::header_fields::{check_fields, expected_set_hash_at};
use heartwood_crypto::Params;
use heartwood_crypto::blocks::BlockHeader;
use heartwood_state::finality::recovery::Crossing;
use heartwood_state::machine::State;
use heartwood_state::slot_rounds::RoundRules;

use crate::n1::Res;

/// Where the rules stand for a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Phase {
    /// The fields are lifted: rules 1 and 4 refuse.
    pub lifted: bool,
    /// Finality is enforced: rules 2 and 3 refuse (otherwise they are counted).
    pub enforced: bool,
}

/// Judge `header`, the block after the tip of `state`, with the processor's rule functions.
/// `blocks` holds the id and the producer of every block of the chain the block extends, from height 1;
/// `chain` is the chain id and the genesis block's id; `crossing` the ids of that chain at the anchors
/// of the recovery records due at the block's round start, so that at a block whose round start applies
/// a record the set hash is the record's and rule 2 expects the record's anchor. `Ok` when no rule is
/// broken; otherwise the rule and its code.
pub fn judge(
    state: &State,
    (rules, crossing): (&RoundRules, &Crossing),
    params: &Params,
    chain: (u64, &[u8; 32]),
    blocks: &[ChainBlock],
    phase: Phase,
    header: &BlockHeader,
) -> Res<()> {
    if !phase.lifted {
        return Ok(());
    }
    let expected = expected_set_hash_at(state, (rules, crossing), params, chain, header)
        .map_err(|e| format!("the set hash of the block's round: {e}"))?;
    check_fields(true, header, &expected)
        .map_err(|code| format!("the processor's rule 1 or 4 refuses the header: {code}"))?;
    let tally = state
        .tally()
        .ok_or("the fields are lifted and the state keeps no tally")?;
    let number = rules
        .round_of_block(
            header.height,
            header.timestamp / u32::from(params.block_time.ok_or("blockTime is unset")?),
        )
        .map_err(|e| format!("the block's round: {e}"))?;
    let expected_mhp = state
        .expected_prevoted_at(rules, crossing, number, params)
        .map_err(|e| format!("the expected prevoted height: {e}"))?
        .ok_or("the fields are lifted and the state keeps no tally")?;
    let reader = |height: u32| -> Result<Option<ChainBlock>, String> {
        Ok(usize::try_from(height)
            .ok()
            .and_then(|h| h.checked_sub(1))
            .and_then(|i| blocks.get(i))
            .copied())
    };
    let mut unread = None;
    let verdict = check_rules(
        (
            header.max_height_previously_forged,
            header.max_height_prevoted,
        ),
        expected_mhp,
        || {
            latest_within_reach(
                &header.producer,
                header.height,
                tally.params().reach,
                &reader,
            )
            .unwrap_or_else(|error| {
                unread = Some(error);
                None
            })
        },
    );
    if let Some(error) = unread {
        return Err(format!("rule 3 cannot read the chain: {error}"));
    }
    verdict.map_err(|code| {
        format!(
            "the processor's rule 2 or 3 {} the header: {code}",
            if phase.enforced { "refuses" } else { "counts" }
        )
    })
}
