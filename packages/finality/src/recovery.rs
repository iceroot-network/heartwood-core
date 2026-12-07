//! The recovery record's rules on plain values (`docs/finality.md` section 14.2): when a record is
//! due, how a due record is decided against the state its block starts from, the checks of a
//! record a node installs, the comparison a start makes of its decided records with the release's,
//! and the release's anchor bound. The record itself, its reader and its hash are
//! [`heartwood_crypto::managers::Recovery`]; the re-anchor of the tally is
//! [`crate::Tally::reanchored`].
//!
//! Nothing here reads a store, a chain or a clock: the caller gives the facts (the parent's
//! finalized height and set sequence, whether the anchor is an ancestor of the parent, the stored
//! decisions). The functions are the reference's twins (`tools/finality-ref`, `recovery.py`), with
//! the readings ruled for this record: a listed account that is not a registered validator makes
//! the record not applicable, and several records due at one block are decided in order, each on
//! the state the earlier ones left.

use heartwood_crypto::blocks::BlockId;
use heartwood_crypto::managers::Recovery;
use heartwood_crypto::managers::recovery::validators_in_shape;

/// The identity of a record: its round and its set id. Records are decided in ascending
/// `(round, set_id)` order, the order of this type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordId {
    /// The round at whose start the record becomes due.
    pub round: u32,
    /// The set sequence of the recovered set.
    pub set_id: u32,
}

impl From<&Recovery> for RecordId {
    fn from(record: &Recovery) -> RecordId {
        RecordId {
            round: record.round(),
            set_id: record.set_id(),
        }
    }
}

/// The records of `records` that are due at a block of round `block_round`, given the records
/// already `applied` (decided): every other record whose round is at or below `block_round`, in
/// ascending order. The reference's form of the rule.
pub fn due_records(records: &[RecordId], block_round: u32, applied: &[RecordId]) -> Vec<RecordId> {
    let mut due: Vec<RecordId> = (records.iter().copied())
        .filter(|record| record.round <= block_round && !applied.contains(record))
        .collect();
    due.sort_unstable();
    due
}

/// The records due at a block of round `block_round` whose parent is of round `parent_round`:
/// those whose round lies above the parent's round and at or below the block's, in ascending
/// order. Along one chain the rounds of the blocks increase, so each record is due at exactly one
/// block, the first whose round is at or past the record's, whatever slots were missed or rounds
/// left empty; a block of the parent's own round has none due. This is [`due_records`] with the
/// records at or below the parent's round counted as decided.
pub fn due_at(records: &[RecordId], parent_round: u32, block_round: u32) -> Vec<RecordId> {
    let decided: Vec<RecordId> = (records.iter().copied())
        .filter(|record| record.round <= parent_round)
        .collect();
    due_records(records, block_round, &decided)
}

/// Why a due record is not applicable: the block that would apply it is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotApplicable {
    /// The record's set id is not above the set sequence it is decided on.
    SequenceNotAbove,
    /// The record's anchor is not an ancestor of the block's parent (the block at the anchor height
    /// on the chain the block extends is missing or has another id).
    AnchorNotAncestor,
    /// An account the record lists is not a registered validator in the parent's state.
    ListedNotRegistered,
}

impl NotApplicable {
    /// The reason, as the node's log names it.
    pub const fn reason(self) -> &'static str {
        match self {
            NotApplicable::SequenceNotAbove => "the set id is not above the set sequence",
            NotApplicable::AnchorNotAncestor => "the anchor is not an ancestor of the parent",
            NotApplicable::ListedNotRegistered => "a listed account is not a registered validator",
        }
    }
}

/// What happens to a due record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The record is applied: the tally is re-anchored at its anchor, the set becomes its set with
    /// its set id as the sequence.
    Apply,
    /// Finality has passed the record's anchor: the record changes nothing and is never retried.
    Void,
    /// The record is not applicable: the block that would apply it is invalid.
    Reject(NotApplicable),
}

/// The facts of one due record that its decision reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DueRecord {
    /// The record's set id.
    pub set_id: u32,
    /// The record's anchor height.
    pub anchor_height: u32,
    /// Whether the block at the anchor height on the chain the block extends is the record's
    /// anchor block.
    pub anchor_is_ancestor: bool,
    /// Whether every account the record lists is a registered validator in the parent's state.
    pub listed_registered: bool,
}

/// The decision of a due record on a state whose finalized height is `finalized` and whose set
/// sequence is `sequence`. Void comes first: a record whose anchor lies below the finalized height
/// is void whatever its set id, its ancestry and its accounts (ordinary set changes raise the
/// sequence exactly while the chain keeps finalizing, so an overtaken record can have a stale set
/// id). Otherwise a set id not above the sequence, an anchor that is not an ancestor or a listed
/// account that is not a registered validator rejects it, in that order; any other is applied.
pub fn decide(record: &DueRecord, finalized: u32, sequence: u32) -> Decision {
    if record.anchor_height < finalized {
        Decision::Void
    } else if record.set_id <= sequence {
        Decision::Reject(NotApplicable::SequenceNotAbove)
    } else if !record.anchor_is_ancestor {
        Decision::Reject(NotApplicable::AnchorNotAncestor)
    } else if !record.listed_registered {
        Decision::Reject(NotApplicable::ListedNotRegistered)
    } else {
        Decision::Apply
    }
}

/// The decisions of the records due at one block, in their order (ascending `(round, set_id)`),
/// each on the state the earlier ones left: the parent's finalized height and set sequence for the
/// first, and after an applied record its anchor height and its set id (a void record changes
/// nothing). The ancestry and the accounts of every record are judged against the parent block
/// and the parent's state, as the caller gives them. The first record that is not applicable
/// makes the block invalid: the answer is then its index and the reason, and no later record is
/// decided.
pub fn decide_in_order(
    due: &[DueRecord],
    parent_finalized: u32,
    parent_sequence: u32,
) -> Result<Vec<Decision>, (usize, NotApplicable)> {
    let (mut finalized, mut sequence) = (parent_finalized, parent_sequence);
    let mut out = Vec::with_capacity(due.len());
    for (index, record) in due.iter().enumerate() {
        let decision = decide(record, finalized, sequence);
        match decision {
            Decision::Reject(reason) => return Err((index, reason)),
            Decision::Apply => {
                finalized = record.anchor_height;
                sequence = record.set_id;
            }
            Decision::Void => {}
        }
        out.push(decision);
    }
    Ok(out)
}

coded_enum! {
    /// Why a node refuses to install a record it has not decided yet (the reference's names).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum InstallRefusal;
    pub const fn code = "The refusal's name.";
    /// The record is not of the chain's shape.
    Shape = "shape",
    /// A block of the chain at or below the local finalized height conflicts with the record.
    ConflictingFinalizedBlock = "conflicting_finalized_block",
    /// On a synced node, the set id is not above the current set sequence.
    SetIdNotAboveCurrentSequence = "set_id_not_above_current_sequence",
    /// On a synced node with a set change pending (recorded, not yet in effect), the set id is
    /// the current set sequence plus 1, the sequence the pending change reaches when it takes
    /// effect.
    SetIdReachedByPendingChange = "set_id_reached_by_pending_change",
    /// The round is earlier than the round of the release's or the local finalized height.
    RoundNotFuture = "round_not_future",
    /// The anchor height is below the release's or the local finalized height.
    AnchorBelowFinality = "anchor_below_finality",
    /// On a synced node, the chain has no block at the anchor height.
    AnchorMissing = "anchor_missing",
    /// On a synced node, the block at the anchor height is not the anchor.
    AnchorMismatch = "anchor_mismatch",
    /// On a synced node, an account the record lists is not a registered validator at the tip.
    ListedNotRegistered = "listed_not_registered",
}

/// The facts of a node that the installation checks of a record read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstallFacts {
    /// Whether the node is synced for the record (the checks of the anchor block and of the current
    /// sequence are deferred on a node that is not).
    pub synced: bool,
    /// The current set sequence.
    pub current_sequence: u32,
    /// The round of the local finalized height.
    pub finalized_round: u32,
    /// The release's finalized height.
    pub release_finalized_height: u32,
    /// The local finalized height.
    pub local_finalized_height: u32,
    /// The id of the chain's block at the record's anchor height, `None` when the chain has none.
    pub anchor_id_at_height: Option<BlockId>,
    /// Whether a block of the chain at or below the local finalized height conflicts with the
    /// record.
    pub conflicting_finalized: bool,
    /// The round of the release's finalized height.
    pub release_round: u32,
    /// Whether every account the record lists is a registered validator at the tip (read only on a
    /// synced node).
    pub listed_registered: bool,
}

/// Every installation check of `record` on a chain of `seats` seats that fails, in the order of
/// `docs/finality.md` section 14.2 (the shape, no conflicting finalized block, the set id above
/// the current sequence, the round not earlier than the release's or the local finalized round,
/// the anchor not below the release's or the local finalized height, the anchor block present with
/// its id), then, last and on a synced node only, every listed account a registered validator at
/// the tip; empty when the record may be installed. The last check is not in the reference's
/// `install_refusals`, whose records judge only the checks before it. No set change is taken as
/// pending: [`install_refusals_with_change`] with `change_pending` false.
pub fn install_refusals(
    record: &Recovery,
    seats: u32,
    facts: &InstallFacts,
) -> Vec<InstallRefusal> {
    install_refusals_with_change(record, seats, facts, false)
}

/// The installation checks of [`install_refusals`], with `change_pending` telling whether a set
/// change is pending at the installation (recorded, not yet in effect). On a synced node with a
/// change pending, a set id above the current sequence must also be above the current sequence
/// plus 1, the sequence the change reaches when it takes effect: a change can take effect before
/// the record's round while finality stays at or below the anchor, and the record would then be
/// not applicable at its round (`docs/finality.md` section 14.2, "Installing"). That refusal takes
/// the place of the sequence's in the order; it changes no decision at the round start.
pub fn install_refusals_with_change(
    record: &Recovery,
    seats: u32,
    facts: &InstallFacts,
    change_pending: bool,
) -> Vec<InstallRefusal> {
    let mut out = Vec::new();
    if !validators_in_shape(record.validators(), seats) {
        out.push(InstallRefusal::Shape);
    }
    if facts.conflicting_finalized {
        out.push(InstallRefusal::ConflictingFinalizedBlock);
    }
    if facts.synced && record.set_id() <= facts.current_sequence {
        out.push(InstallRefusal::SetIdNotAboveCurrentSequence);
    } else if facts.synced
        && change_pending
        && record.set_id() <= facts.current_sequence.saturating_add(1)
    {
        out.push(InstallRefusal::SetIdReachedByPendingChange);
    }
    if record.round() < facts.release_round.max(facts.finalized_round) {
        out.push(InstallRefusal::RoundNotFuture);
    }
    let finality = (facts.release_finalized_height).max(facts.local_finalized_height);
    if record.anchor_height() < finality {
        out.push(InstallRefusal::AnchorBelowFinality);
    }
    if facts.synced {
        match facts.anchor_id_at_height {
            None => out.push(InstallRefusal::AnchorMissing),
            Some(id) if id != record.anchor_id() => out.push(InstallRefusal::AnchorMismatch),
            Some(_) => {}
        }
        if !facts.listed_registered {
            out.push(InstallRefusal::ListedNotRegistered);
        }
    }
    out
}

/// A record a node has decided (applied or void), as its store keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decided {
    /// The record's identity.
    pub id: RecordId,
    /// The record's hash.
    pub hash: [u8; 32],
    /// The height of the block that decided it.
    pub height: u32,
}

/// A record of the release a node runs: its identity and its hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Configured {
    /// The record's identity.
    pub id: RecordId,
    /// The record's hash.
    pub hash: [u8; 32],
}

/// Why a start refuses the release's records, with the height to roll back below or resync from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartRefusal {
    /// A decided record that the release no longer holds, or holds with another hash; the height is
    /// that of the block that decided it.
    Changed {
        /// The decided record.
        id: RecordId,
        /// The height of the block that decided it.
        height: u32,
    },
    /// A record of the release whose round is at or below the stored tip's round and that the node
    /// never decided; the height is that of the first stored block at or past its round, `None`
    /// when the caller knows none.
    NotDecided {
        /// The release's record.
        id: RecordId,
        /// The height of the first stored block at or past its round.
        height: Option<u32>,
    },
}

/// The restart comparison of the records a node decided with the release's (`docs/finality.md`
/// section 14.2, "Restart after application", as ruled): a decided record that the release no
/// longer holds or holds with another hash refuses the start, and so does a record of the release
/// whose round is at or below the stored tip's round that the node never decided. A decided record
/// and its release record that agree are not checked further (not that the round is still future,
/// not that the anchor is above today's finality). `first_height_at` gives the height of the first
/// stored block whose round is at or past a round. The decided records are judged first, in
/// ascending identity, then the release's records in ascending identity; the first refusal is the
/// answer.
pub fn restart_refusal(
    decided: &[Decided],
    configured: &[Configured],
    tip_round: u32,
    first_height_at: impl Fn(u32) -> Option<u32>,
) -> Option<RestartRefusal> {
    let mut rows: Vec<&Decided> = decided.iter().collect();
    rows.sort_unstable_by_key(|row| row.id);
    for row in rows {
        let same = configured
            .iter()
            .any(|record| record.id == row.id && record.hash == row.hash);
        if !same {
            return Some(RestartRefusal::Changed {
                id: row.id,
                height: row.height,
            });
        }
    }
    let mut records: Vec<&Configured> = configured.iter().collect();
    records.sort_unstable_by_key(|record| record.id);
    (records.into_iter())
        .find(|record| {
            record.id.round <= tip_round && !decided.iter().any(|row| row.id == record.id)
        })
        .map(|record| RestartRefusal::NotDecided {
            id: record.id,
            height: first_height_at(record.id.round),
        })
}

/// The release procedure's anchor bound: the anchor height is at or above every `MHP` in the
/// signing records of the validators the release counts on to forge (a validator keeps refusing a
/// header whose `MHP` is below its record).
pub fn anchor_bound_ok(anchor_height: u32, counted_mhps: &[u32]) -> bool {
    counted_mhps.iter().all(|mhp| anchor_height >= *mhp)
}
