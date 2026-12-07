"""Fork choice comparison, demotion and the re-selection after a demotion."""
from dataclasses import dataclass
from typing import List, Optional, Sequence

KEEP = "KeepCurrent"
TAKE = "TakeCandidate"
REFUSE = "RefuseConflictsWithFinality"


@dataclass(frozen=True)
class TipView:
    max_height_prevoted: int
    height: int
    received_in_slot: bool
    contains_finalized: bool


ENFORCED = "Enforced"
NOT_ENFORCED = "NotEnforced"
MODES = (ENFORCED, NOT_ENFORCED)


def prefer_in(mode: str, current: TipView, candidate: TipView) -> str:
    """The comparison of docs/finality.md section 7 in one of its two forms. `Enforced` (a network with
    `finality.rulesFrom`): the candidate wins on a larger max_height_prevoted, then a greater height, then (on a
    full tie) only if the current tip was not received in its own slot and the candidate was. `NotEnforced`
    skips the step on max_height_prevoted, which is not enforced there: a greater height, then the receipt
    rule. Step 1 (a candidate whose branch does not contain the protected block is refused) applies in both;
    on a network that does not enforce finality the protected block is the genesis block. No block id enters
    either form, and on a full tie the current tip stays."""
    if mode not in MODES:
        raise ValueError("unknown mode %r" % (mode,))
    if not candidate.contains_finalized:
        return REFUSE
    if mode == ENFORCED and candidate.max_height_prevoted != current.max_height_prevoted:
        return TAKE if candidate.max_height_prevoted > current.max_height_prevoted else KEEP
    if candidate.height != current.height:
        return TAKE if candidate.height > current.height else KEEP
    if (not current.received_in_slot) and candidate.received_in_slot:
        return TAKE
    return KEEP


def prefer(current: TipView, candidate: TipView) -> str:
    """The enforced comparison (`prefer_in` with mode `Enforced`)."""
    return prefer_in(ENFORCED, current, candidate)


def demotion(tip_is_one_of_pair: bool, tip_has_child: bool, tip_height: int,
             finalized_height: int) -> str:
    """When a node holds two blocks for one slot by one producer: revert the tip only if it is
    one of the pair, has no child on the node's chain, and sits above the finalized height."""
    if tip_is_one_of_pair and not tip_has_child and tip_height > finalized_height:
        return "RevertTip"
    return "Keep"


@dataclass(frozen=True)
class HeldLeaf:
    """A candidate of the re-selection, as it sees it: the tip view of the block's branch (the MHP of the
    block's header, its height, the own-slot flag), whether the branch contains the node's finalized block,
    whether the whole branch passed validation, and whether the block is one of a pair (two different blocks
    the node holds for one slot by one producer, whatever their parents or heights). `block_id` is the 32
    bytes of the block id. Which held blocks are candidates is `reselect_candidates`: an eligible block none
    of whose held children is eligible (an eligible block need not be childless). The reverted block itself
    is not listed."""
    block_id: bytes
    max_height_prevoted: int
    height: int
    received_in_slot: bool
    contains_finalized: bool
    chain_valid: bool
    in_pair: bool

    def view(self) -> TipView:
        return TipView(self.max_height_prevoted, self.height, self.received_in_slot, self.contains_finalized)


@dataclass(frozen=True)
class HeldBlock:
    """A block of the held tree, as plain values: the flags of `HeldLeaf` and the id of its parent (None for
    the root of a branch)."""
    block_id: bytes
    parent_id: Optional[bytes]
    max_height_prevoted: int
    height: int
    received_in_slot: bool
    contains_finalized: bool
    chain_valid: bool
    in_pair: bool

    def as_leaf(self) -> HeldLeaf:
        return HeldLeaf(self.block_id, self.max_height_prevoted, self.height, self.received_in_slot,
                        self.contains_finalized, self.chain_valid, self.in_pair)


@dataclass(frozen=True)
class Reselect:
    """`action` is the demotion's ("RevertTip" or "Keep"). After a revert `tip` is the id of the held leaf
    the node takes as its tip, or None when it stays at the parent of the reverted block; after "Keep"
    the tip is the node's current one and `tip` is None."""
    action: str
    tip: Optional[bytes]

    @property
    def where(self) -> str:
        """"current", "parent", or the hexadecimal block id of the leaf taken."""
        if self.action != "RevertTip":
            return "current"
        return "parent" if self.tip is None else self.tip.hex()


def leaf_is_eligible(leaf: HeldLeaf, finalized_height: int) -> bool:
    """A held leaf the fork choice may take after a demotion: the branch is valid and contains the
    finalized block, the block is not a demoted one (one of a pair) and it sits above the finalized height."""
    return (leaf.chain_valid
            and leaf.contains_finalized
            and not leaf.in_pair
            and leaf.height > finalized_height)


def demotion_reselect(tip_is_one_of_pair: bool, tip_has_child: bool, tip_height: int,
                      finalized_height: int, parent: TipView, leaves: Sequence[HeldLeaf]) -> Reselect:
    """The demotion followed at once by the choice of the new tip (docs/finality.md section 7).

    The demotion decides as `demotion` does. `leaves` are the candidates (`reselect_candidates`; the
    reverted block and its parent are not among them). After a revert the node stands on `parent`, the
    parent of the reverted block (its tip view), and takes the eligible candidates one after the other with
    the fork choice's own comparison `prefer`, so the tip it ends on is the best of the parent and the
    eligible candidates: the larger MHP, then the greater height, then the own-slot flag.

    The tie order (ruled): a full tie between eligible leaves goes to the lower block id (bytewise,
    unsigned); this is a deterministic local pick that applies only inside the re-selection after a
    demotion. The comparison `prefer` between a held tip and a candidate has no block-id tie-break and the
    current tip stays on a full tie.

    The start (ruled): the node starts at the parent of the reverted block. A held leaf takes the tip only
    if the fork choice prefers it to the parent; a leaf that ties the parent does not take it, whatever the
    block ids, and with no better leaf the node stays at the parent.

    A pair member (ruled): only the pair member itself is marked (`in_pair`); a descendant of a pair member
    is an ordinary eligible leaf."""
    if parent.height != tip_height - 1:
        raise ValueError("the parent is one below the tip")
    if len({leaf.block_id for leaf in leaves}) != len(leaves):
        raise ValueError("a leaf is listed once")
    if demotion(tip_is_one_of_pair, tip_has_child, tip_height, finalized_height) != "RevertTip":
        return Reselect("Keep", None)
    tip, tip_view = None, parent
    for leaf in sorted(leaves, key=lambda l: l.block_id):
        if leaf_is_eligible(leaf, finalized_height) and prefer(tip_view, leaf.view()) == TAKE:
            tip, tip_view = leaf.block_id, leaf.view()
    return Reselect("RevertTip", tip)


def reselect_candidates(blocks: Sequence[HeldBlock], reverted_id: bytes, finalized_height: int) -> List[HeldLeaf]:
    """The candidate leaves of the re-selection over a held tree (docs/finality.md section 7; the ruled
    definition of an eligible leaf): an eligible block (see `leaf_is_eligible`) none of whose held children
    is eligible. The reverted block is not a candidate and neither is its parent, which is the tip the
    re-selection starts from. So the parent of a demoted block is the starting tip, and a block whose only
    held children are a pair member or a branch that failed validation is a candidate. The words are the
    ruled ones: "none of whose held children is eligible" (an ancestor whose only child is a pair member that
    has an eligible child is one too, and so is that child). A descendant of a pair member is an ordinary
    candidate."""
    by_id = {b.block_id: b for b in blocks}
    if reverted_id not in by_id:
        raise ValueError("the reverted block is held")
    parent_id = by_id[reverted_id].parent_id
    eligible = {b.block_id for b in blocks if leaf_is_eligible(b.as_leaf(), finalized_height)}
    has_eligible_child = {b.parent_id for b in blocks if b.block_id in eligible}
    return [b.as_leaf() for b in blocks
            if b.block_id in eligible and b.block_id not in (reverted_id, parent_id)
            and b.block_id not in has_eligible_child]
