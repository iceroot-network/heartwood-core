//! A due recovery record at the round start of a chain that enforces finality (`docs/finality.md`
//! sections 11 and 14.2; the rules on plain values are `heartwood_finality::recovery`'s).
//!
//! Step 0 of the round start, on the parent's completed state, before the effect of a pending change
//! and before the election check: the records of the chain's milestone file whose round lies above
//! the parent's round and at or below the block's are due, in ascending `(round, set_id)`. Each is
//! decided on the state the earlier ones left: void when finality has passed its anchor (it changes
//! nothing), not applicable when its set id is not above the set sequence, when its anchor is not
//! the block at its height on the chain the block extends, or when an account it lists is not a
//! registered validator (the block is then refused `recovery_not_applicable`), else applied. An
//! applied record drops the pending change, sets the sequence to its set id (which may skip), seats
//! its accounts and re-anchors the tally at its anchor; the round start then seats them as any round
//! start does.
//!
//! The ids of the chain are facts of the caller ([`Crossing`]): the processor reads its store, a
//! branch replay its branch, a builder of blocks the blocks it holds. A chain whose milestone file
//! names no record never reads them, and its round starts are those of a release without records.

use std::collections::BTreeMap;

use heartwood_crypto::blocks::BlockId;
use heartwood_crypto::managers::Recovery;
use heartwood_finality::recovery::{
    Decision, DueRecord, NotApplicable, RecordId, decide_in_order, due_at,
};
use heartwood_primitives::Address;

use super::set_change::SetChangeState;
use crate::errors::StateError;
use crate::ledger::Ledger;
use crate::refusal::Refusal;
use crate::slot_rounds::Parent;

/// The ids of the blocks of the chain a block extends at the anchor heights of the recovery records
/// due at its round start (`None`: the chain holds no block there, as at a height above the
/// parent's). Empty for a block at whose round start no record is due, which is every block of a
/// chain whose milestone file names no record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Crossing {
    ids: BTreeMap<u32, Option<BlockId>>,
}

impl Crossing {
    /// No fact: the crossing of a block at whose round start no record is due.
    pub fn none() -> Crossing {
        Crossing::default()
    }

    /// The anchor heights of the records of `records` due at a block of round `block_round` whose
    /// parent is of round `parent_round`, ascending: the heights a caller reads the ids of.
    pub fn heights_due(records: &[Recovery], parent_round: u32, block_round: u32) -> Vec<u32> {
        let mut heights: Vec<u32> = (due(records, parent_round, block_round).into_iter())
            .map(Recovery::anchor_height)
            .collect();
        heights.sort_unstable();
        heights.dedup();
        heights
    }

    /// The crossing of a block of round `block_round` whose parent is of round `parent_round`:
    /// `read` gives the id of the block at a height of the chain the block extends (`Ok(None)`: no
    /// block there), asked once for each anchor height of a due record.
    pub fn gather<E>(
        records: &[Recovery],
        parent_round: u32,
        block_round: u32,
        mut read: impl FnMut(u32) -> Result<Option<BlockId>, E>,
    ) -> Result<Crossing, E> {
        let mut ids = BTreeMap::new();
        for height in Crossing::heights_due(records, parent_round, block_round) {
            ids.insert(height, read(height)?);
        }
        Ok(Crossing { ids })
    }

    /// This crossing with the id `id` at `height`.
    pub fn with(mut self, height: u32, id: Option<BlockId>) -> Crossing {
        self.ids.insert(height, id);
        self
    }

    /// The id at `height`, when the caller gave it.
    fn id_at(&self, height: u32) -> Option<Option<BlockId>> {
        self.ids.get(&height).copied()
    }
}

/// The records of `records` due at a block of round `block_round` whose parent is of round
/// `parent_round`, in ascending `(round, set_id)`.
fn due(records: &[Recovery], parent_round: u32, block_round: u32) -> Vec<&Recovery> {
    let ids: Vec<RecordId> = records.iter().map(RecordId::from).collect();
    (due_at(&ids, parent_round, block_round).into_iter())
        .filter_map(|id| records.iter().find(|record| RecordId::from(*record) == id))
        .collect()
}

/// A record decided at a round start: applied or void (a record that is not applicable refuses the
/// block, so it is never decided).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecidedRecord {
    /// The record.
    pub record: Recovery,
    /// The record's hash on the chain (`TH("heartwood/recovery/v1", ...)` over the chain id and
    /// the genesis hash of the block's signing scope); zero until the block is applied.
    pub hash: [u8; 32],
    /// Whether it was applied (`true`) or void.
    pub applied: bool,
}

/// What step 0 of a round start did: the records it decided, in order, and the state the applied
/// ones leave.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepZero {
    /// The records decided, in ascending `(round, set_id)`.
    pub decided: Vec<DecidedRecord>,
    /// The re-anchors of the applied records, in order: the anchor height and the accounts seated.
    pub reanchors: Vec<(u32, Vec<Address>)>,
    /// The set-change state after the last applied record: its set id, nothing pending.
    pub set_change: Option<SetChangeState>,
}

impl StepZero {
    /// Whether a record was applied.
    pub fn applied(&self) -> bool {
        !self.reanchors.is_empty()
    }

    /// The seated set of the last applied record, ascending.
    pub fn seated(&self) -> Option<&[Address]> {
        self.reanchors.last().map(|(_, members)| members.as_slice())
    }

    /// The anchor height of the last applied record: the expected prevoted height of the block's
    /// header (`docs/finality.md` section 5, rule 2, at the block that applies a record).
    pub fn anchor(&self) -> Option<u32> {
        self.reanchors.last().map(|(anchor, _)| *anchor)
    }
}

/// The facts of the records due at the round start of round `number` by a block whose parent is
/// `parent`, on `ledger` (the state after the parent): the records in ascending `(round, set_id)`
/// with what their decisions read. An anchor above the parent's height is never an ancestor of the
/// parent, whatever block the caller's chain holds there (a stored chain above a fork point). A
/// node error when `crossing` lacks the id at a due record's anchor height.
fn due_facts<'r>(
    ledger: &Ledger,
    records: &'r [Recovery],
    (parent, number): (Parent, u32),
    crossing: &Crossing,
) -> Result<(Vec<&'r Recovery>, Vec<DueRecord>), StateError> {
    let due = due(records, parent.round, number);
    let validators = ledger.validators();
    let mut facts = Vec::with_capacity(due.len());
    for record in &due {
        let id = crossing
            .id_at(record.anchor_height())
            .ok_or(StateError::Invariant(
                "the chain's facts of a round start miss a due recovery record's anchor",
            ))?;
        facts.push(DueRecord {
            set_id: record.set_id(),
            anchor_height: record.anchor_height(),
            anchor_is_ancestor: record.anchor_height() <= parent.height
                && id == Some(record.anchor_id()),
            listed_registered: (record.validators().iter())
                .all(|account| validators.get(account).is_some()),
        });
    }
    Ok((due, facts))
}

/// The due record that is not applicable at the round start of round `number` by a block whose
/// parent is `parent`, with the reason (`docs/finality.md` section 14.2: the node names it in its
/// log beside the refusal `recovery_not_applicable`); `None` when every due record is decided.
pub(crate) fn not_applicable(
    ledger: &Ledger,
    (set_change, finalized_at_parent): (&SetChangeState, u32),
    records: &[Recovery],
    (parent, number): (Parent, u32),
    crossing: &Crossing,
) -> Result<Option<(RecordId, NotApplicable)>, StateError> {
    let (due, facts) = due_facts(ledger, records, (parent, number), crossing)?;
    let refused = decide_in_order(&facts, finalized_at_parent, set_change.sequence).err();
    Ok(refused.and_then(|(index, reason)| {
        due.get(index)
            .map(|record| (RecordId::from(*record), reason))
    }))
}

/// Step 0 of the round start of round `number` by a block whose parent is `parent`, on `ledger`
/// (the state after the parent), the set-change state `set_change` and the finalized height
/// `finalized_at_parent` of the tally after the parent. Changes nothing. Refused
/// `recovery_not_applicable` when a due record is not applicable ([`not_applicable`] names it); a
/// node error when `crossing` lacks the id at a due record's anchor height.
pub(crate) fn step_zero(
    ledger: &Ledger,
    (set_change, finalized_at_parent): (&SetChangeState, u32),
    records: &[Recovery],
    (parent, number): (Parent, u32),
    crossing: &Crossing,
) -> Result<StepZero, StateError> {
    let (due, facts) = due_facts(ledger, records, (parent, number), crossing)?;
    if due.is_empty() {
        return Ok(StepZero::default());
    }
    let decisions = decide_in_order(&facts, finalized_at_parent, set_change.sequence)
        .map_err(|_| Refusal::RecoveryNotApplicable)?;
    let mut out = StepZero::default();
    for (record, decision) in due.into_iter().zip(decisions) {
        let applied = decision == Decision::Apply;
        if applied {
            out.reanchors
                .push((record.anchor_height(), record.validators().to_vec()));
            out.set_change = Some(SetChangeState {
                sequence: record.set_id(),
                pending: None,
            });
        }
        out.decided.push(DecidedRecord {
            record: record.clone(),
            hash: [0; 32],
            applied,
        });
    }
    Ok(out)
}
