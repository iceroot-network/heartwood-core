//! Header rules 2 and 3 of the finality fields (`docs/finality.md` section 5, "Validity rules"),
//! enforced on a network whose milestone values set `finality.rulesFrom`
//! ([`heartwood_crypto::Milestones::enforces_finality_rules_at`]: from the lift, every block above
//! the genesis block).
//!
//! 2. `MHP` equals the expected prevoted height of the parent chain: the value the tally of the
//!    state at the block's parent gives ([`heartwood_finality::Tally::expected_max_height_prevoted`]).
//! 3. `MHPF` is at least the height of the producer's latest block on the chain the block extends,
//!    if that block lies within the reach `W` of the block's height. The latest block is read from
//!    the chain itself ([`ChainReader`]), never from the tally's record of the validator's own
//!    blocks, which starts again when the validator re-enters the seated set.
//!
//! `blocks.md` row 5a judges them after rules 1 and 4 ([`super::header_fields`]): rule 1, then 4,
//! then 2, then 3; the first failing rule names the refusal. A refusal of rule 2 or rule 3 is the
//! supplier's fault only when the block witness verifies under the producer's consensus key for the
//! round, which is checked on the refusal path (`fault_by_witness`); otherwise the block is a bad
//! object ([`ProcessError::BadObject`]), with the same code.
//!
//! On a chain that lifts the fields without the key nothing here is judged: the shadow recorder
//! counts the headers that would break the rules (`crate::shadow`) and the processor reads every
//! header exactly as before.

use heartwood_crypto::blocks::{BlockHeader, GENESIS_HEIGHT};
use heartwood_finality::Tally;
use heartwood_state::block_witness::WitnessVerdict;

use super::ProcessError;

/// The refusal of rule 2: the header's `MHP` is not the expected prevoted height of the parent
/// chain.
pub const MAX_HEIGHT_PREVOTED_UNEXPECTED: &str = "max_height_prevoted_unexpected";
/// The refusal of rule 3: the header's `MHPF` is below the height of the producer's latest block on
/// the chain it extends, within the reach.
pub const PREVIOUS_FORGED_HEIGHT_BELOW_LATEST: &str = "previous_forged_height_below_latest";

/// A block of the chain a block extends, as the processor reads it: its id (which a round start
/// with a recovery record compares with the record's anchor) and its producer's account (which
/// rule 3 reads).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainBlock {
    /// The block's id.
    pub id: [u8; 32],
    /// The account of the block's producer.
    pub producer: [u8; 32],
}

impl From<heartwood_database::ProducerRow> for ChainBlock {
    fn from(row: heartwood_database::ProducerRow) -> ChainBlock {
        ChainBlock {
            id: row.id,
            producer: row.producer,
        }
    }
}

/// The chain a block extends, as rule 3 and a round start with a recovery record read it: the
/// block at a height at or below the parent's, `Ok(None)` where the chain holds no block, and an
/// error where it cannot be read. The node reads its store; a builder of blocks reads the blocks
/// it holds.
pub type ChainReader<'a> = &'a dyn Fn(u32) -> Result<Option<ChainBlock>, String>;

/// Rule 2 on plain values: `max_height_prevoted` is `expected`.
pub fn check_prevoted(max_height_prevoted: u32, expected: u32) -> Result<(), &'static str> {
    if max_height_prevoted == expected {
        Ok(())
    } else {
        Err(MAX_HEIGHT_PREVOTED_UNEXPECTED)
    }
}

/// Rule 3 on plain values: `max_height_previously_forged` is at least `latest`, the height of the
/// producer's latest block on the chain within the reach (`None`: none there).
pub fn check_floor(
    max_height_previously_forged: u32,
    latest: Option<u32>,
) -> Result<(), &'static str> {
    match latest {
        Some(latest) if max_height_previously_forged < latest => {
            Err(PREVIOUS_FORGED_HEIGHT_BELOW_LATEST)
        }
        _ => Ok(()),
    }
}

/// Rule 2, then rule 3, on plain values; the first failing rule names the refusal. `latest` is
/// asked only when rule 2 passes.
pub fn check_rules(
    (max_height_previously_forged, max_height_prevoted): (u32, u32),
    expected: u32,
    latest: impl FnOnce() -> Option<u32>,
) -> Result<(), &'static str> {
    check_prevoted(max_height_prevoted, expected)?;
    check_floor(max_height_previously_forged, latest())
}

/// The height of `producer`'s latest block on `chain` below `height` that lies within the reach
/// `reach` of it (at or above `height - reach`, and above 0), `None` when it made none there. The
/// walk goes down from the parent and stops at the first block of the producer; a height the chain
/// does not answer is an error of the node: the chain the block extends holds every height below
/// it.
pub fn latest_within_reach(
    producer: &[u8; 32],
    height: u32,
    reach: u32,
    chain: ChainReader<'_>,
) -> Result<Option<u32>, String> {
    let lowest = height.saturating_sub(reach).max(GENESIS_HEIGHT);
    for at in (lowest..height).rev() {
        match chain(at)? {
            Some(block) if block.producer == *producer => return Ok(Some(at)),
            Some(_) => {}
            None => {
                return Err(format!(
                    "the chain holds no block at height {at}, below the block at height {height}"
                ));
            }
        }
    }
    Ok(None)
}

/// Rules 2 and 3 for `header`, the block after the tip of the state whose tally is `tally`, on a
/// network that enforces finality, with `chain` the chain the block extends. Rule 2 compares with
/// `expected`, the expected prevoted height for the block ([`heartwood_state::State::
/// expected_prevoted_at`]: the tally's, or the anchor height at a block whose round start applies
/// a recovery record). A refusal is the block's; a missing tally, a missing reader and a chain that
/// cannot be read are the node's errors, never the block's. The chain is read only when rule 2
/// passes.
pub(crate) fn judge_enforced(
    header: &BlockHeader,
    (tally, expected): (Option<&Tally>, Option<u32>),
    chain: Option<ChainReader<'_>>,
) -> Result<(), ProcessError> {
    let (Some(tally), Some(expected)) = (tally, expected) else {
        return Err(ProcessError::Internal(
            "a network that enforces finality keeps a tally".to_owned(),
        ));
    };
    let mut failed = None;
    let fields = (
        header.max_height_previously_forged,
        header.max_height_prevoted,
    );
    let verdict = check_rules(fields, expected, || {
        let Some(chain) = chain else {
            failed = Some(
                "the processor holds no reader of the chain the block extends, which header rule 3 reads"
                    .to_owned(),
            );
            return None;
        };
        latest_within_reach(&header.producer, header.height, tally.params().reach, chain)
            .unwrap_or_else(|error| {
                failed = Some(error);
                None
            })
    });
    if let Some(error) = failed {
        return Err(ProcessError::Internal(error));
    }
    verdict.map_err(ProcessError::Block)
}

/// Whether `code` is the refusal of rule 2 or rule 3.
pub fn is_enforced_rule(code: &str) -> bool {
    code == MAX_HEIGHT_PREVOTED_UNEXPECTED || code == PREVIOUS_FORGED_HEIGHT_BELOW_LATEST
}

/// The fault of a refusal (`blocks.md`, after the table): a refusal of rule 2 or rule 3 is the
/// block's ([`ProcessError::Block`], the supplier's fault) when `witness` verifies, a bad object
/// with the same code ([`ProcessError::BadObject`]) when it does not, and not judged when the
/// verifier is unavailable. `witness` runs only for those two refusals; every other error is
/// returned as it is.
pub(crate) fn fault_by_witness(
    error: ProcessError,
    witness: impl FnOnce() -> WitnessVerdict,
) -> ProcessError {
    match error {
        ProcessError::Block(code) if is_enforced_rule(code) => match witness() {
            WitnessVerdict::Accepted => ProcessError::Block(code),
            WitnessVerdict::Rejected => ProcessError::BadObject(code),
            WitnessVerdict::Unavailable => {
                ProcessError::NotJudged("the block signature: the verifier is unavailable")
            }
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn rule_2_takes_the_expected_prevoted_height_and_nothing_else() {
        assert_eq!(check_prevoted(0, 0), Ok(()));
        assert_eq!(check_prevoted(57, 57), Ok(()));
        for (mhp, expected) in [(1, 0), (0, 1), (58, 57), (56, 57), (u32::MAX, 57)] {
            assert_eq!(
                check_prevoted(mhp, expected),
                Err(MAX_HEIGHT_PREVOTED_UNEXPECTED),
                "{mhp} {expected}"
            );
        }
    }

    #[test]
    fn rule_3_floors_the_previous_forged_height_at_the_latest_block_within_the_reach() {
        assert_eq!(check_floor(0, None), Ok(()));
        assert_eq!(check_floor(40, Some(40)), Ok(()));
        assert_eq!(check_floor(41, Some(40)), Ok(()));
        for (mhpf, latest) in [(39, 40), (0, 40), (0, 1)] {
            assert_eq!(
                check_floor(mhpf, Some(latest)),
                Err(PREVIOUS_FORGED_HEIGHT_BELOW_LATEST),
                "{mhpf} {latest}"
            );
        }
    }

    /// A chain of plain producers: the producer of height `h` is `producers[h - 1]`, heights 1 to
    /// `producers.len()`; a height above it is not held.
    fn reader(producers: &[u8]) -> impl Fn(u32) -> Result<Option<ChainBlock>, String> + '_ {
        move |at| {
            let index = usize::try_from(at).expect("an index").checked_sub(1);
            Ok(index
                .and_then(|index| producers.get(index))
                .map(|byte| block([*byte; 32])))
        }
    }

    /// A block of a plain chain by `producer` (its id is not read by rule 3).
    fn block(producer: [u8; 32]) -> ChainBlock {
        ChainBlock {
            id: [0; 32],
            producer,
        }
    }

    #[test]
    fn the_latest_block_is_the_producers_nearest_below_the_height_within_the_reach() {
        // Heights 1 to 10: the genesis block (producer 0), then 1, 2, 3, 1, 2, 3, 1, 2, 3.
        let chain = [0, 1, 2, 3, 1, 2, 3, 1, 2, 3];
        let read = reader(&chain);
        let latest = |producer: u8, height, reach| {
            latest_within_reach(&[producer; 32], height, reach, &read).expect("a chain")
        };
        assert_eq!(latest(1, 11, 11), Some(8));
        assert_eq!(latest(2, 11, 11), Some(9));
        assert_eq!(latest(3, 11, 11), Some(10));
        // At the edge of the reach: height - reach is within it, one below is not.
        assert_eq!(latest(1, 11, 3), Some(8));
        assert_eq!(latest(1, 11, 2), None);
        // A producer that made no block within the reach, and one that made none at all.
        assert_eq!(latest(9, 11, 11), None);
        assert_eq!(latest(3, 7, 2), None);
        // The genesis block's producer is a block like any other, and height 0 is never read.
        assert_eq!(latest(0, 11, 20), Some(1));
        assert_eq!(latest(0, 2, 5), Some(1));
        assert_eq!(latest(1, 1, 5), None);
    }

    #[test]
    fn the_walk_stops_at_the_first_block_of_the_producer_and_a_gap_is_the_nodes_error() {
        let chain = [0, 1, 2, 3, 1, 2, 3];
        let asked = Cell::new(0_u32);
        let read = |at| {
            asked.set(asked.get().saturating_add(1));
            reader(&chain)(at)
        };
        assert_eq!(latest_within_reach(&[2; 32], 8, 100, &read), Ok(Some(6)),);
        assert_eq!(asked.get(), 2, "heights 7 and 6");
        // A height the chain does not answer, and a chain that cannot be read.
        assert!(latest_within_reach(&[9; 32], 9, 100, &reader(&chain)).is_err());
        let broken = |_| Err("unreadable".to_owned());
        assert_eq!(
            latest_within_reach(&[1; 32], 8, 100, &broken),
            Err("unreadable".to_owned())
        );
    }

    #[test]
    fn rule_2_comes_before_rule_3_and_the_chain_is_read_only_when_rule_2_passes() {
        let asked = Cell::new(0_u32);
        let counter = &asked;
        let latest = |value| {
            move || {
                counter.set(counter.get().saturating_add(1));
                value
            }
        };
        // Both fail: rule 2 names the refusal and the chain is not read.
        assert_eq!(
            check_rules((3, 9), 8, latest(Some(5))),
            Err(MAX_HEIGHT_PREVOTED_UNEXPECTED)
        );
        assert_eq!(asked.get(), 0);
        assert_eq!(
            check_rules((3, 8), 8, latest(Some(5))),
            Err(PREVIOUS_FORGED_HEIGHT_BELOW_LATEST)
        );
        assert_eq!(check_rules((5, 8), 8, latest(Some(5))), Ok(()));
        assert_eq!(check_rules((0, 8), 8, latest(None)), Ok(()));
        assert_eq!(asked.get(), 3);
    }

    fn header(height: u32, producer: u8, (mhpf, mhp): (u32, u32)) -> BlockHeader {
        BlockHeader {
            height,
            producer: [producer; 32],
            max_height_previously_forged: mhpf,
            max_height_prevoted: mhp,
            ..BlockHeader::genesis(
                [0; 32],
                &heartwood_crypto::blocks::BodySummary {
                    count: 0,
                    payload_length: 0,
                    payload_root: [0; 32],
                    witness_root: [0; 32],
                },
            )
        }
    }

    #[test]
    fn a_state_without_a_tally_or_a_chain_is_the_nodes_error() {
        let stop = |result: Result<(), ProcessError>| {
            result.expect_err("an error").verdict() == super::super::Verdict::Stop
        };
        assert!(stop(judge_enforced(
            &header(2, 1, (0, 0)),
            (None, None),
            None
        )));
        let tally = Tally::anchored(&heartwood_finality::Params::scaled(4), 1, &[])
            .expect("an empty tally");
        // Rule 2 refuses without reading the chain.
        assert_eq!(
            judge_enforced(&header(2, 1, (0, 9)), (Some(&tally), Some(1)), None),
            Err(ProcessError::Block(MAX_HEIGHT_PREVOTED_UNEXPECTED))
        );
        // Rule 3 needs the chain: none given, and a chain that cannot be read.
        assert!(stop(judge_enforced(
            &header(2, 1, (0, 1)),
            (Some(&tally), Some(1)),
            None
        )));
        let broken = |_| Err("unreadable".to_owned());
        assert!(stop(judge_enforced(
            &header(2, 1, (0, 1)),
            (Some(&tally), Some(1)),
            Some(&broken)
        )));
        let chain = [0_u8];
        assert_eq!(
            judge_enforced(
                &header(2, 1, (0, 1)),
                (Some(&tally), Some(1)),
                Some(&reader(&chain))
            ),
            Ok(())
        );
        // At a block whose round start applies a recovery record the expected height is the
        // record's anchor, not the tally's after the parent.
        assert_eq!(
            judge_enforced(
                &header(2, 1, (0, 1)),
                (Some(&tally), Some(7)),
                Some(&reader(&chain))
            ),
            Err(ProcessError::Block(MAX_HEIGHT_PREVOTED_UNEXPECTED))
        );
    }

    #[test]
    fn the_witness_decides_the_fault_of_rules_2_and_3_and_is_asked_for_nothing_else() {
        use super::super::Verdict;
        let asked = Cell::new(0_u32);
        let counter = &asked;
        let witness = |verdict| {
            move || {
                counter.set(counter.get().saturating_add(1));
                verdict
            }
        };
        for code in [
            MAX_HEIGHT_PREVOTED_UNEXPECTED,
            PREVIOUS_FORGED_HEIGHT_BELOW_LATEST,
        ] {
            let signed =
                fault_by_witness(ProcessError::Block(code), witness(WitnessVerdict::Accepted));
            assert_eq!(signed, ProcessError::Block(code));
            assert_eq!(signed.verdict(), Verdict::InvalidBlock);
            let unsigned =
                fault_by_witness(ProcessError::Block(code), witness(WitnessVerdict::Rejected));
            assert_eq!(unsigned, ProcessError::BadObject(code));
            assert_eq!(unsigned.verdict(), Verdict::BadBody);
            assert_eq!(unsigned.code(), Some(code));
            let unjudged = fault_by_witness(
                ProcessError::Block(code),
                witness(WitnessVerdict::Unavailable),
            );
            assert_eq!(unjudged.verdict(), Verdict::NotJudged);
        }
        assert_eq!(asked.get(), 6);
        // Rules 1 and 4, every other refusal and the node's errors keep their fault, unasked.
        for error in [
            ProcessError::Block(
                super::super::header_fields::PREVIOUS_FORGED_HEIGHT_NOT_BELOW_HEIGHT,
            ),
            ProcessError::Block(super::super::header_fields::SET_HASH_MISMATCH),
            ProcessError::Block(super::super::BAD_BLOCK_SIGNATURE),
            ProcessError::Refused(heartwood_state::Refusal::BadSlot),
            ProcessError::Internal("broken".to_owned()),
        ] {
            assert_eq!(
                fault_by_witness(error.clone(), witness(WitnessVerdict::Rejected)),
                error
            );
        }
        assert_eq!(asked.get(), 6);
    }

    /// Rules 2 and 3 on plain values, with the producer's latest block placed at a height of a
    /// plain chain: the first failing rule is the first of the rules that the finality reference's
    /// `header_validity` (`tools/finality-ref/finality_ref/validity.py`) lists as invalid in the
    /// enforced phase for the same values (and as counted only in the shadow phase): (height, MHPF,
    /// MHP, expected MHP, the producer's latest height or 0, the reach, the reference's list).
    /// (height, MHPF, MHP, expected MHP, latest height or 0, reach, the reference's invalid rules).
    type Case = (u32, u32, u32, u32, u32, u32, &'static [u8]);

    #[test]
    fn the_first_failing_rule_is_the_first_the_reference_lists() {
        let table: [Case; 10] = [
            (50, 49, 21, 20, 40, 158, &[2]),
            (50, 39, 20, 20, 40, 158, &[3]),
            (50, 39, 21, 20, 40, 158, &[2, 3]),
            (50, 0, 20, 20, 40, 10, &[3]),
            (50, 0, 20, 20, 40, 9, &[]),
            (50, 40, 20, 20, 40, 158, &[]),
            (50, 41, 20, 20, 40, 158, &[]),
            (50, 0, 20, 20, 0, 158, &[]),
            (11, 7, 5, 5, 8, 3, &[3]),
            (11, 7, 5, 5, 8, 2, &[]),
        ];
        for (height, mhpf, mhp, expected, latest_at, reach, listed) in table {
            // Producer 7's only block is at `latest_at` (none when 0); producer 1 made the others.
            let below = |at: u32| {
                Ok(
                    (at >= 1 && at < height).then_some(block(if at == latest_at {
                        [7; 32]
                    } else {
                        [1; 32]
                    })),
                )
            };
            let latest = latest_within_reach(&[7; 32], height, reach, &below).expect("a chain");
            let verdict = check_rules((mhpf, mhp), expected, || latest);
            let first = match listed.first() {
                None => Ok(()),
                Some(2) => Err(MAX_HEIGHT_PREVOTED_UNEXPECTED),
                Some(_) => Err(PREVIOUS_FORGED_HEIGHT_BELOW_LATEST),
            };
            assert_eq!(
                verdict, first,
                "{height} {mhpf} {mhp} {expected} {latest_at} {reach}"
            );
        }
    }
}
