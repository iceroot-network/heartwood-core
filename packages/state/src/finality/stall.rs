//! The stall rule inside the state (`docs/finality.md` section 13; the rules are
//! `heartwood_finality::stall`'s).
//!
//! On a chain whose first milestone entry sets `finality.rulesFrom` the rules state keeps the record
//! of the last advance of the finalized height: the round and the height of the last block whose
//! application advanced it, initialised at the anchor to the block that applies it (the genesis
//! block on a fresh network). A block is judged with its own round and the record after its parent,
//! before its own votes are counted: from `finality.stallPauseRounds` rounds it is **paused**
//! ([`Pause::Paused`]) and every transaction in it must be of a kind of the pause list
//! ([`pause_kind`]); the first check of stage 3 refuses any other (`paused`). A chain without the
//! key keeps no record and is never paused.
//!
//! The record is the stall part of the finality-rules section of the digest (`docs/spec/state.md`):
//! a block that changes it keeps the record before it in the rules part of its undo record, and the
//! tip's chain record holds it, so a revert and a start from the store's records read it back.

use heartwood_crypto::Params;
use heartwood_crypto::transactions::types::{Operation, ResignKind};
use heartwood_finality::Params as FinalityParams;
use heartwood_finality::stall::level;
pub use heartwood_finality::stall::{LastAdvance, Level, PauseKind};

/// Whether a block is judged under the pause of the stall rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Pause {
    /// The block may carry any kind (every block of a chain that does not enforce finality).
    #[default]
    Free,
    /// The block may carry only the kinds of the pause list.
    Paused,
}

impl Pause {
    /// Whether `operation` may be in a block judged under this pause.
    pub fn allows(self, operation: &Operation) -> bool {
        self == Pause::Free || pause_kind(operation).is_some()
    }
}

/// The kind of the pause list `operation` is of, `None` for an operation that is not on the list.
/// Of the asset group's thirteen, only the claim and the refund of a hash time-locked transfer
/// are on it (`docs/spec/assets.md` section 2). The match has no catch-all arm, so that an
/// operation added later is placed on the list or off it by name.
pub fn pause_kind(operation: &Operation) -> Option<PauseKind> {
    match operation {
        Operation::Evidence(_) => Some(PauseKind::Evidence),
        Operation::ValidatorRegister(_) => Some(PauseKind::ValidatorRegistration),
        Operation::ValidatorResign(ResignKind::Temporary | ResignKind::Permanent) => {
            Some(PauseKind::ValidatorResignation)
        }
        Operation::ValidatorResign(ResignKind::Revoke) => {
            Some(PauseKind::ValidatorResignationRevoke)
        }
        Operation::ValidatorUpdate(_) => Some(PauseKind::ValidatorUpdate),
        Operation::GenesisIssue(_)
        | Operation::SecondKeyRegister(_)
        | Operation::Transfer(_)
        | Operation::Burn(_)
        | Operation::Vote(_)
        | Operation::KeyRotate(_)
        | Operation::MultisigRegister(_)
        | Operation::NameRegister(_)
        | Operation::NameClaim(_)
        | Operation::ShareDeclare(_) => None,
        Operation::HtlcClaim(_) => Some(PauseKind::HtlcClaim),
        Operation::HtlcRefund(_) => Some(PauseKind::HtlcRefund),
        Operation::AssetCreate(_)
        | Operation::AssetMetadataUpdate(_)
        | Operation::AuthorityPropose(_)
        | Operation::AuthorityAccept(_)
        | Operation::AuthorityCancel(_)
        | Operation::AuthorityRenounce(_)
        | Operation::TimeLockTransfer(_)
        | Operation::TimeLockClaim(_)
        | Operation::HtlcLock(_)
        | Operation::Swap(_)
        | Operation::AssetExit(_) => None,
    }
}

/// The thresholds of the stall rule of a chain whose block is judged under `params`: `Some` when
/// the values set `finality.rulesFrom` to `true` (the first entry's, which hold for every height),
/// with the first entry's `finality.stallAlertRounds` and `finality.stallPauseRounds` or their
/// defaults. Only those two values of the answer are read.
pub fn stall_params(params: &Params) -> Option<FinalityParams> {
    (params.rules_from == Some(true)).then(|| super::penalties::penalty_params(params))
}

/// What the node reports of the stall rule at its tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StallStatus {
    /// The level at the tip's round.
    pub level: Level,
    /// The rounds from the round of the last advance to the tip's round.
    pub rounds_since_progress: u32,
    /// The height of the last block whose application advanced the finalized height (the block
    /// that applied the anchor before the first advance).
    pub last_finalized_at: u32,
}

/// The record of the last advance of a chain that enforces finality, with the thresholds of the
/// first milestone entry that judge it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StallState {
    params: FinalityParams,
    /// The record after the tip.
    pub(crate) last: LastAdvance,
}

impl StallState {
    /// The record at the anchor: the block at `height` in `round` applied it.
    pub fn anchored(params: FinalityParams, round: u32, height: u32) -> StallState {
        StallState {
            params,
            last: LastAdvance::at_anchor(round, height),
        }
    }

    /// The record after the tip.
    pub fn last(&self) -> LastAdvance {
        self.last
    }

    /// The level of a block of `round` over the tip.
    pub fn level_at(&self, round: u32) -> Level {
        level(self.last.rounds_to(round), &self.params)
    }

    /// The pause of a block of `round` over the tip.
    pub fn pause_at(&self, round: u32) -> Pause {
        match self.level_at(round) {
            Level::Paused => Pause::Paused,
            Level::Ok | Level::Stalled => Pause::Free,
        }
    }

    /// The status at a tip of `round`.
    pub fn status(&self, round: u32) -> StallStatus {
        StallStatus {
            level: self.level_at(round),
            rounds_since_progress: self.last.rounds_to(round),
            last_finalized_at: self.last.height,
        }
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::finality::RulesState;
    use crate::finality::penalties::PenaltyDelta;
    use heartwood_finality::rules_record::{RevertedBlock, RulesUndoPart};

    fn params(alert: u32, pause: u32) -> FinalityParams {
        FinalityParams {
            stall_alert_rounds: alert,
            stall_pause_rounds: pause,
            ..FinalityParams::iceroot()
        }
    }

    #[test]
    fn of_the_asset_group_only_the_hash_lock_claim_and_refund_are_on_the_pause_list() {
        use heartwood_crypto::assets::{
            AssetExit, AuthorityRole, AuthorityTarget, EscrowId, HtlcClaim, HtlcRefund,
            TimeLockClaim,
        };
        use heartwood_primitives::AssetId;
        let asset = AssetId::from_bytes([7; 32]);
        let escrow = EscrowId::from_bytes([9; 32]);
        let claim = Operation::HtlcClaim(HtlcClaim {
            asset,
            escrow,
            secret: [1; 32],
        });
        let refund = Operation::HtlcRefund(HtlcRefund { asset, escrow });
        assert_eq!(pause_kind(&claim), Some(PauseKind::HtlcClaim));
        assert_eq!(pause_kind(&refund), Some(PauseKind::HtlcRefund));
        let target = AuthorityTarget {
            asset,
            role: AuthorityRole::Asset,
        };
        let off = [
            Operation::AssetExit(AssetExit::new(asset, 5).unwrap()),
            Operation::AuthorityAccept(target),
            Operation::AuthorityRenounce(target),
            Operation::TimeLockClaim(TimeLockClaim::new(asset, vec![escrow]).unwrap()),
        ];
        for operation in &off {
            assert_eq!(pause_kind(operation), None, "{operation:?}");
            assert!(!Pause::Paused.allows(operation));
            assert!(Pause::Free.allows(operation));
        }
        assert!(Pause::Paused.allows(&claim) && Pause::Paused.allows(&refund));
    }

    #[test]
    fn the_pause_is_judged_from_the_record_and_the_round() {
        let state = StallState::anchored(params(1, 2), 1, 1);
        assert_eq!(state.pause_at(1), Pause::Free);
        assert_eq!(state.pause_at(2), Pause::Free);
        assert_eq!(state.pause_at(3), Pause::Paused);
        assert_eq!(
            state.status(2),
            StallStatus {
                level: Level::Stalled,
                rounds_since_progress: 1,
                last_finalized_at: 1
            }
        );
    }

    /// The block at `height` in `round`, applied to `rules`: its rules part.
    fn apply(rules: &mut RulesState, round: u32, height: u32, advanced: bool) -> RulesUndoPart {
        let advance = advanced.then_some(LastAdvance { round, height });
        rules.commit(None, PenaltyDelta::default(), advance)
    }

    fn revert(rules: &mut RulesState, part: &RulesUndoPart, round: u32, height: u32) {
        let block = RevertedBlock {
            height,
            round,
            opened_round: false,
            recovery: false,
        };
        rules
            .revert(part, &block)
            .expect("a revert of the tip's block");
    }

    #[test]
    fn a_revert_returns_to_the_advance_before() {
        let mut rules = RulesState::fresh(params(4, 24), 1, [].iter());
        let parts = [
            apply(&mut rules, 2, 2, true),
            apply(&mut rules, 2, 3, false),
            apply(&mut rules, 3, 4, true),
        ];
        assert_eq!(
            rules.stall().last(),
            LastAdvance {
                round: 3,
                height: 4
            }
        );
        assert_eq!(parts[1].stall, None, "the block left the record unchanged");
        revert(&mut rules, &parts[2], 3, 4);
        assert_eq!(
            rules.stall().last(),
            LastAdvance {
                round: 2,
                height: 2
            }
        );
        revert(&mut rules, &parts[1], 2, 3);
        assert_eq!(
            rules.stall().last(),
            LastAdvance {
                round: 2,
                height: 2
            }
        );
        revert(&mut rules, &parts[0], 2, 2);
        assert_eq!(rules.stall().last(), LastAdvance::at_anchor(1, 1));
        assert_eq!(rules, RulesState::fresh(params(4, 24), 1, [].iter()));
    }

    /// P-F7, pause determinism (`docs/finality.md` section 13): along random abstract chains of
    /// blocks (the gap in rounds to the parent and whether the block advanced the finalized height),
    /// with reverts of the last blocks at random points through each block's rules part, the record
    /// after every step, the pause of the next block of any round and the rounds since the last
    /// advance are the ones the specification gives from the chain prefix; a revert of the tip's
    /// block through its part is never refused. The cases follow `PROPTEST_CASES` (2,000 by
    /// default; the stage counts them, 10^5 in all).
    mod p_f7 {
        use proptest::prelude::*;

        use super::*;
        use heartwood_finality::stall::block_allowed;

        fn cases(default: u32) -> u32 {
            std::env::var("PROPTEST_CASES")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(default)
        }

        #[derive(Debug, Clone)]
        enum Op {
            Apply { gap: u32, advanced: bool },
            Revert(u32),
        }

        fn ops(len: std::ops::Range<usize>, applies: u32) -> impl Strategy<Value = Vec<Op>> {
            let op = prop_oneof![
                applies => (0u32..4, prop::bool::weighted(0.3))
                    .prop_map(|(gap, advanced)| Op::Apply { gap, advanced }),
                1 => (1u32..12).prop_map(Op::Revert),
            ];
            prop::collection::vec(op, len)
        }

        fn run(alert: u32, pause: u32, ops: Vec<Op>, probe: u32) -> Result<(), TestCaseError> {
            let p = params(alert, pause);
            let mut rules = RulesState::fresh(p, 1, [].iter());
            // The rounds and the rules parts of the blocks above the genesis block, and the record
            // after each prefix of the chain: the newest advancing block among them, else the
            // genesis block.
            let mut blocks: Vec<(u32, RulesUndoPart)> = Vec::new();
            let mut records = vec![LastAdvance::at_anchor(1, 1)];
            for op in ops {
                match op {
                    Op::Apply { gap, advanced } => {
                        let round = blocks.last().map_or(1, |b| b.0) + gap;
                        let record = *records.last().unwrap();
                        let paused = level(record.rounds_to(round), &p) == Level::Paused;
                        prop_assert_eq!(rules.stall().pause_at(round) == Pause::Paused, paused);
                        let height = u32::try_from(blocks.len()).unwrap() + 2;
                        blocks.push((round, apply(&mut rules, round, height, advanced)));
                        records.push(if advanced {
                            LastAdvance { round, height }
                        } else {
                            record
                        });
                    }
                    Op::Revert(count) => {
                        for _ in 0..count {
                            let height = u32::try_from(blocks.len()).unwrap() + 1;
                            let Some((round, part)) = blocks.pop() else {
                                break;
                            };
                            revert(&mut rules, &part, round, height);
                            records.pop();
                        }
                    }
                }
                let record = *records.last().unwrap();
                prop_assert_eq!(rules.stall().last(), record);
                let round = blocks.last().map_or(1, |b| b.0) + probe;
                let status = rules.stall().status(round);
                prop_assert_eq!(status.rounds_since_progress, round - record.round);
                prop_assert_eq!(status.level, level(round - record.round, &p));
                prop_assert_eq!(status.last_finalized_at, record.height);
            }
            Ok(())
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(cases(2_000)))]

            #[test]
            fn the_record_and_the_pause_are_functions_of_the_chain_prefix(
                alert in 1u32..6,
                extra in 1u32..30,
                ops in ops(1..400, 6),
                probe in 0u32..80,
            ) {
                run(alert, alert + extra, ops, probe)?;
            }

            /// The verdict of a block by kind: a block is valid in a pause exactly when every
            /// transaction is of a kind of the list (D3's list), and always below the pause.
            #[test]
            fn the_verdict_of_a_block_is_the_pause_list_s(
                kinds in prop::collection::vec(prop::option::weighted(0.7, 0usize..7), 0..12),
                rounds in 0u32..60,
                alert in 1u32..6,
                extra in 1u32..30,
            ) {
                let p = params(alert, alert + extra);
                let kinds: Vec<Option<PauseKind>> =
                    kinds.into_iter().map(|k| k.map(|i| PauseKind::ALL[i])).collect();
                let all_listed = kinds.iter().all(Option::is_some);
                let want = rounds < alert + extra || all_listed;
                prop_assert_eq!(block_allowed(kinds.iter().copied(), rounds, &p), want);
            }
        }
    }
}
