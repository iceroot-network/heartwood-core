//! The fork choice on the node's side (docs/finality.md section 7): which tip a peer names is a
//! candidate, the local finalized height no choice goes below, and the receipt flags of the blocks
//! the node accepted.
//!
//! The comparison itself is [`heartwood_finality::fork_choice::prefer_in`]: on a network that
//! enforces finality (`finality.rulesFrom`) the larger `MHP`, then the greater height, then the
//! receipt flag; on any other network the height, then the receipt flag. There is no block-id
//! tie-break between a held tip and a candidate. A claim is a reason to fetch, never a reason to
//! revert: the follower fetches the chosen branch from its peer and offers it to the node page by
//! page ([`BranchOffer`]). The node replays the pages on an isolated copy of its state taken back to
//! the common block, with the same processor, and compares each validated prefix's tip with its
//! own; nothing live changes before a prefix wins. It switches at the first prefix that wins, in
//! one commit, and a switch refused on the live pass restores the old chain from undo records
//! ([`SwitchOutcome`]). No block below the [`Floor`] is ever removed.
//!
//! The floor is the highest finalized height the node has held since it started on a network that
//! enforces finality, never lowered by a removal or a switch; on any other network it is the
//! genesis block, the only block the comparison keeps. A relay whose stored chain holds its
//! persisted finality anchor starts with the floor at the anchor's height when that is higher; one
//! whose chain ends below it holds the anchor as pending until it applies the anchored block
//! ([`crate::finality_anchor`]). The receipt flags are held in memory only:
//! a block without one (held from before the start, or dropped from the newest
//! [`RECEIPT_FLAGS_KEPT`]) counts as received in its own slot.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use heartwood_crypto::blocks::BlockId;
use heartwood_finality::fork_choice::{Mode, Preference, TipView, claim_order, prefer_in};

use crate::finality_anchor::Standing;
use crate::processor::{IncomingBlock, Verdict};
use crate::shadow::NodeOutcome;

/// The deepest switch: a claim whose common block lies more than this many blocks below the tip is
/// not a candidate (on a network that does not enforce finality a deeper fork is an operator's
/// resync). It is the depth the peer verifier judges ([`crate::fork_round::MAX_REWIND`]).
pub const MAX_BRANCH_DEPTH: u32 = 5_000;

/// The receipt flags kept, for the newest blocks; the lowest heights are dropped first.
pub const RECEIPT_FLAGS_KEPT: usize = 4_096;

/// How long a candidate that failed is not chosen again (unless its peer names another tip).
pub const ABANDON_FOR: Duration = Duration::from_secs(600);

/// A peer whose branch did not hold the tip it named is left alone for this many times the time
/// the branch took.
pub const ASIDE_TIMES: u32 = 10;

/// The longest a peer is left alone so.
pub const ASIDE_MOST: Duration = Duration::from_secs(3_600);

/// The peers left alone that are remembered, at most; the one whose time ends first is forgotten.
pub const ASIDE_KEPT: usize = 1_024;

/// The failed candidates remembered, at most; the oldest is forgotten first.
pub const ABANDONED_KEPT: usize = 64;

/// The first wait before a candidate whose branch the node could not judge yet
/// ([`SwitchOutcome::NotYet`] with no slot) is fetched again; it doubles with each such answer in
/// a row for the same tip, at most [`RETRY_STEPS`] times.
pub const RETRY_FIRST: Duration = Duration::from_secs(1);

/// The doublings of [`RETRY_FIRST`], at most.
pub const RETRY_STEPS: u32 = 6;

/// The candidate branches the node replays at once: a page that does not continue the one being
/// replayed starts another and drops it. The replay's copies of the state are its own: they never
/// take the peer verifier's turn of a copy, and the verifier's copies never take theirs.
pub const CANDIDATE_BRANCHES_AT_ONCE: usize = 1;

/// The genesis height, the floor of a network that does not enforce finality.
const GENESIS: u32 = 1;

/// The local finalized height no choice and no removal goes below, and the persisted finality
/// anchor still to be reached when the stored chain ended below it at the start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Floor {
    enforced: bool,
    height: u32,
    pending: Option<(u32, BlockId)>,
}

/// What [`Floor::reach`] found at the pending anchor's height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// No anchor is pending, or the chain does not reach its height yet.
    NotThere,
    /// The chain holds the anchored block: the floor rose to its height and nothing is pending.
    Reached,
    /// The chain holds another block at the anchor's height.
    Other,
}

impl Floor {
    /// The floor of a node that starts with the tally's finalized height `finalized`, on a network
    /// that enforces finality when `enforced`.
    pub fn new(enforced: bool, finalized: u32) -> Floor {
        let mut floor = Floor {
            enforced,
            height: GENESIS,
            pending: None,
        };
        floor.raise_to(finalized);
        floor
    }

    /// The floor of a node that starts with the tally's finalized height `finalized` and the stored
    /// chain standing as `standing` against the persisted anchor: a chain that holds the anchored
    /// block starts with the floor at the anchor's height when that is higher; a chain that ends
    /// below it starts with the tally's value and the anchor pending, so that the peers' branches
    /// can be judged until the anchored block is applied again.
    pub fn seeded(enforced: bool, finalized: u32, standing: &Standing) -> Floor {
        let mut floor = Floor::new(enforced, finalized);
        match standing {
            Standing::Genesis => {}
            Standing::Held(anchor) => floor.raise_to(anchor.height),
            Standing::Below(anchor) => {
                if enforced {
                    floor.pending = Some((anchor.height, anchor.block_id));
                }
            }
        }
        floor
    }

    /// The anchor still to be reached, by height and id.
    pub fn pending(&self) -> Option<(u32, BlockId)> {
        self.pending
    }

    /// Judge the pending anchor against the chain whose tip is at `tip` and whose block at the
    /// anchor's height is `stored`: the anchored block raises the floor to its height and ends the
    /// hold.
    pub fn reach(&mut self, tip: u32, stored: Option<BlockId>) -> Reach {
        let Some((height, id)) = self.pending else {
            return Reach::NotThere;
        };
        if tip < height {
            return Reach::NotThere;
        }
        if stored != Some(id) {
            return Reach::Other;
        }
        self.pending = None;
        self.raise_to(height);
        Reach::Reached
    }

    /// Raise the floor to `finalized` when it is higher and the network enforces finality; it is
    /// never lowered.
    pub fn raise_to(&mut self, finalized: u32) {
        if self.enforced {
            self.height = self.height.max(finalized);
        }
    }

    /// The floor's height.
    pub fn height(&self) -> u32 {
        self.height
    }

    /// Whether the network enforces finality.
    pub fn enforced(&self) -> bool {
        self.enforced
    }
}

/// Whether the node received each of its newest blocks in the block's own slot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReceiptFlags {
    flags: BTreeMap<(u32, [u8; 32]), bool>,
}

impl ReceiptFlags {
    /// Note the flag of the block `id` at `height`.
    pub fn record(&mut self, height: u32, id: &BlockId, received_in_slot: bool) {
        self.flags
            .insert((height, *id.as_bytes()), received_in_slot);
        while self.flags.len() > RECEIPT_FLAGS_KEPT {
            self.flags.pop_first();
        }
    }

    /// The flag of the block `id` at `height`; a block without one counts as received in its slot.
    pub fn get(&self, height: u32, id: &BlockId) -> bool {
        self.flags
            .get(&(height, *id.as_bytes()))
            .copied()
            .unwrap_or(true)
    }

    /// How many flags are kept.
    pub fn len(&self) -> usize {
        self.flags.len()
    }

    /// Whether no flag is kept.
    pub fn is_empty(&self) -> bool {
        self.flags.is_empty()
    }
}

/// A tip a peer names, with the highest block its chain and the node's have in common.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TipClaim {
    /// The peer.
    pub peer: IpAddr,
    /// The tip's id.
    pub id: BlockId,
    /// The tip's height.
    pub height: u32,
    /// The `MHP` of the tip's header.
    pub max_height_prevoted: u32,
    /// The tip's timestamp.
    pub timestamp: u32,
    /// The height of the highest block the peer's chain and the node's have in common.
    pub common: u32,
    /// When the node received the claimed block, posted by the peer, by the node's clock in
    /// milliseconds since the Unix epoch; `None` for a tip the peer names only in its status
    /// answer (read as not received in its slot).
    pub received_at: Option<i64>,
}

/// The node's tip as the comparison reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldTip {
    /// The tip's id.
    pub id: BlockId,
    /// The tip as the comparison reads it.
    pub view: TipView,
}

/// What the node answered to a set of claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    /// The node's tip as the comparison read it.
    pub held: TipView,
    /// The claim to fetch first, if one would win.
    pub chosen: Option<TipClaim>,
    /// The peers whose claimed branch does not contain the local finalized block, each with the
    /// tip it claimed.
    pub conflicting: Vec<(IpAddr, BlockId)>,
}

/// A page of a candidate branch, offered to the node: the blocks after the node's block at
/// `common`, whose first block names `parent` as its parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchOffer {
    /// The height of the block the page follows.
    pub common: u32,
    /// The parent the first block names.
    pub parent: BlockId,
    /// The ids the blocks were served under, in order: the leading blocks the node already holds
    /// at their heights are kept, not removed and applied again.
    pub ids: Vec<BlockId>,
    /// The blocks, in order.
    pub blocks: Vec<IncomingBlock>,
    /// A block of the page the node received before (the claimed tip, posted by its peer) and
    /// when, by the node's clock in milliseconds since the Unix epoch: its receipt flag reads that
    /// time; every other block counts as received when the page is offered.
    pub received: Option<(BlockId, i64)>,
}

/// What the node did with a [`BranchOffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchOutcome {
    /// The branch won: the node switched to its first validated prefix that the comparison
    /// prefers to the tip, in one commit, and ran the rest of the page as ordinary blocks (also
    /// the answer to a page that extends the tip or that the node holds whole).
    Applied {
        /// The node's blocks taken back.
        removed: u32,
        /// Whether the node now holds the page's last block at its height.
        holds_last: bool,
    },
    /// The page was validated on the isolated copy and its tip does not win yet: nothing live
    /// changed. The next page continues the branch.
    Validated {
        /// The blocks of the branch validated so far.
        held: u32,
    },
    /// A block of the page was refused on the isolated copy: nothing live changed, and the
    /// candidate ends. `verdict` says whom the refusal is held against.
    Refused {
        /// Whom the refusal is held against.
        verdict: Verdict,
        /// The refusal's code, when it has one.
        code: Option<&'static str>,
    },
    /// A block of the page could not be judged yet on the isolated copy: its slot has not started
    /// by the node's clock ([`Verdict::Later`]), the node could not judge it
    /// ([`Verdict::NotJudged`]) or it holds for an activation ([`Verdict::HeldForActivation`]).
    /// Nothing live changed and nothing is held against the branch or its peer: the candidate
    /// ends for now and may be offered again, from the slot's start when there is one.
    NotYet {
        /// Why the block was not judged.
        verdict: Verdict,
        /// The first second of the block's slot, since the network epoch, for [`Verdict::Later`].
        slot_start: Option<u32>,
    },
    /// The switch was refused on the live pass at `height` and the old chain was restored from
    /// undo records: nothing was committed.
    Restored {
        /// The height of the block refused.
        height: u32,
    },
    /// The common block lies below the floor: nothing changed.
    BelowFloor {
        /// The floor.
        floor: u32,
    },
    /// The first block's parent is not the node's block at `common` (nor the last block of the
    /// branch being replayed), or the page is empty or its ids do not match its blocks: nothing
    /// changed.
    DoesNotLink,
    /// The common block lies more than [`MAX_BRANCH_DEPTH`] below the tip, the branch grew past
    /// that depth without winning, or the node's undo records do not reach the common block:
    /// nothing live changed, and the candidate ends.
    TooDeep,
}

/// The comparison's form for the first block above `common`: `enforced_at` is the loader's
/// reader of whether a block enforces the rules of finality.
pub fn mode_at(enforced_at: impl Fn(u32) -> bool, common: u32) -> Mode {
    if enforced_at(common.saturating_add(1)) {
        Mode::Enforced
    } else {
        Mode::NotEnforced
    }
}

/// The claim to fetch first among `claims`, against the node's tip `held` at height
/// `held.view.height`: a claim on the node's chain (its common block is the tip or above) or whose
/// common block lies more than [`MAX_BRANCH_DEPTH`] below the tip is not a candidate; a claim
/// whose common block lies below `floor` conflicts with local finality and is never chosen; the
/// others are compared with the tip by [`prefer_in`] under the mode `mode` gives for their common
/// block, read with the header's own `MHP` and height and as received in their slot when `in_slot`
/// says so (a block its peer posted that reached the node in its slot; a tip named only in a status
/// answer is not). Each comparison is told to `compared` with what the node did. The winners are
/// ordered by [`claim_order`], best first: a fetch order only, never a tie-break between the tip
/// and a candidate.
pub fn choose(
    held: &HeldTip,
    claims: &[TipClaim],
    (floor, in_slot): (&Floor, impl Fn(&TipClaim) -> bool),
    mode: impl Fn(u32) -> Mode,
    mut compared: impl FnMut(&TipClaim, &TipView, NodeOutcome),
) -> Choice {
    let tip = held.view.height;
    let mut choice = Choice {
        held: held.view,
        chosen: None,
        conflicting: Vec::new(),
    };
    let mut winners: Vec<(TipClaim, TipView, Mode)> = Vec::new();
    for claim in claims {
        if claim.common >= tip || claim.common >= claim.height {
            continue;
        }
        if tip.saturating_sub(claim.common) > MAX_BRANCH_DEPTH {
            continue;
        }
        let view = TipView {
            max_height_prevoted: claim.max_height_prevoted,
            height: claim.height,
            received_in_slot: in_slot(claim),
            contains_finalized: claim.common >= floor.height(),
        };
        let form = mode(claim.common);
        let verdict = prefer_in(form, &held.view, &view);
        if verdict == Preference::RefuseConflictsWithFinality {
            if !choice.conflicting.contains(&(claim.peer, claim.id)) {
                choice.conflicting.push((claim.peer, claim.id));
            }
            continue;
        }
        let outcome = if verdict == Preference::TakeCandidate {
            NodeOutcome::TookCandidate
        } else {
            NodeOutcome::KeptCurrent
        };
        compared(claim, &view, outcome);
        if verdict == Preference::TakeCandidate {
            winners.push((*claim, view, form));
        }
    }
    winners.sort_by(|(a, a_view, form), (b, b_view, _)| {
        claim_order(*form, (a_view, &a.id), (b_view, &b.id))
    });
    choice.chosen = winners.first().map(|(claim, _, _)| *claim);
    choice
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(peer: u8, id: u8, height: u32, mhp: u32, common: u32) -> TipClaim {
        TipClaim {
            peer: IpAddr::from([127, 0, 0, peer]),
            id: BlockId::from_bytes([id; 32]),
            height,
            max_height_prevoted: mhp,
            timestamp: 0,
            common,
            received_at: None,
        }
    }

    fn held(height: u32, mhp: u32) -> HeldTip {
        HeldTip {
            id: BlockId::from_bytes([200; 32]),
            view: TipView {
                max_height_prevoted: mhp,
                height,
                received_in_slot: true,
                contains_finalized: true,
            },
        }
    }

    fn not_enforced(_: u32) -> Mode {
        Mode::NotEnforced
    }

    #[test]
    fn the_floor_is_the_genesis_block_where_finality_is_not_enforced() {
        let mut floor = Floor::new(false, 40);
        assert_eq!(floor.height(), 1);
        floor.raise_to(90);
        assert_eq!(floor.height(), 1);
        assert!(!floor.enforced());
        assert_eq!(Floor::new(true, 40).height(), 40);
        assert_eq!(Floor::new(true, 0).height(), 1);
    }

    #[test]
    fn the_floor_never_falls_when_the_tally_s_finalized_height_does() {
        let mut floor = Floor::new(true, 40);
        floor.raise_to(55);
        floor.raise_to(30);
        assert_eq!(floor.height(), 55);
    }

    #[test]
    fn a_claim_on_the_node_s_chain_is_not_a_candidate() {
        let choice = choose(
            &held(10, 0),
            &[claim(1, 1, 14, 0, 10), claim(2, 2, 10, 0, 10)],
            (&Floor::new(false, 0), |_: &TipClaim| false),
            not_enforced,
            |_, _, _| {},
        );
        assert_eq!(choice.chosen, None);
        assert!(choice.conflicting.is_empty());
    }

    #[test]
    fn a_claim_whose_common_block_is_below_the_floor_is_refused_and_its_peer_named() {
        let mut seen = 0;
        let choice = choose(
            &held(50, 9),
            &[claim(1, 1, 60, 30, 20), claim(2, 2, 52, 12, 45)],
            (&Floor::new(true, 40), |_: &TipClaim| false),
            |_| Mode::Enforced,
            |_, _, _| seen += 1,
        );
        assert_eq!(
            choice.conflicting,
            vec![(IpAddr::from([127, 0, 0, 1]), BlockId::from_bytes([1; 32]))]
        );
        assert_eq!(
            choice.chosen.map(|c| c.peer),
            Some(IpAddr::from([127, 0, 0, 2]))
        );
        assert_eq!(
            seen, 1,
            "a refused claim is not a comparison the recorder hears of"
        );
    }

    #[test]
    fn a_claim_deeper_than_the_switch_depth_is_not_a_candidate() {
        let tip = 5_100;
        assert_eq!(MAX_BRANCH_DEPTH, 5_000);
        let deep = claim(1, 1, 5_150, 0, 99);
        let edge = claim(2, 2, 5_150, 0, 100);
        let choice = choose(
            &held(tip, 0),
            &[deep],
            (&Floor::new(false, 0), |_: &TipClaim| false),
            not_enforced,
            |_, _, _| {},
        );
        assert_eq!(choice.chosen, None);
        let choice = choose(
            &held(tip, 0),
            &[edge],
            (&Floor::new(false, 0), |_: &TipClaim| false),
            not_enforced,
            |_, _, _| {},
        );
        assert_eq!(choice.chosen, Some(edge));
    }

    #[test]
    fn the_receipt_flags_are_bounded_and_a_missing_flag_counts_as_received() {
        let mut flags = ReceiptFlags::default();
        let id = |n: u32| BlockId::from_bytes([n.to_le_bytes()[0]; 32]);
        assert!(flags.get(5, &id(5)));
        assert!(flags.is_empty());
        let top = 4_106;
        for height in 1..=top {
            flags.record(height, &id(height), false);
        }
        assert_eq!(flags.len(), RECEIPT_FLAGS_KEPT);
        // The lowest heights went first: their flag is gone and counts as received.
        assert!(flags.get(3, &id(3)));
        assert!(!flags.get(top, &id(top)));
    }

    #[test]
    fn the_best_claim_is_chosen_and_a_full_tie_is_no_candidate() {
        let claims = [
            claim(1, 9, 12, 0, 5),
            claim(2, 3, 12, 0, 5),
            claim(3, 4, 11, 0, 5),
        ];
        let choice = choose(
            &held(10, 0),
            &claims,
            (&Floor::new(false, 0), |_: &TipClaim| false),
            not_enforced,
            |_, _, _| {},
        );
        // Equal claims: the lower tip id is fetched first.
        assert_eq!(
            choice.chosen.map(|c| c.id),
            Some(BlockId::from_bytes([3; 32]))
        );
        let tie = [claim(1, 1, 10, 0, 5)];
        let choice = choose(
            &held(10, 0),
            &tie,
            (&Floor::new(false, 0), |_: &TipClaim| false),
            not_enforced,
            |_, _, _| {},
        );
        assert_eq!(choice.chosen, None);
    }
}
