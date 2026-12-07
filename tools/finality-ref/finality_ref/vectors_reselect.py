"""V-F3 records of the re-selection after a demotion: operation `demotion_reselect`.

The Rust replay counts these records and does not run them yet. The records are written after every
other record of V-F3, so the earlier ones stay byte for byte as they were. Every view of a record (the
parent and each leaf) has an MHP below its height (the genesis view MHP 0): `holdable` asserts it when a
record is written. That is a bound on each view, not a claim that every record is a state a node holds:
some records are plain-value tests of the comparison. The hand-written cases carry the expected answer next to the inputs; the writer
writes what the reference answers and `tests/test_reselect_vectors.py` checks the answers against the
expectations. The tree cases (`tree_cases`) come last: their flat `leaves` are computed from a held tree
by `forkchoice.reselect_candidates`.
"""
from typing import Dict, List, Tuple, Union

from . import forkchoice as fc
from .rng import Rng

OP = "demotion_reselect"
FIN = 8       # the finalized height of most hand-written cases
TIP = 10      # the height of the demoted block; its parent is at height 9
PARENT = fc.TipView(1, 9, True, True)


def L(i: int, mhp: int, height: int, received: bool = False, contains: bool = True, valid: bool = True,
      pair: bool = False) -> fc.HeldLeaf:
    """A held leaf whose block id is the byte `i` repeated 32 times."""
    return fc.HeldLeaf(bytes([i]) * 32, mhp, height, received, contains, valid, pair)


def leaf_dict(leaf: fc.HeldLeaf) -> Dict:
    return {"block_id": leaf.block_id.hex(), "max_height_prevoted": leaf.max_height_prevoted,
            "height": leaf.height, "received_in_slot": leaf.received_in_slot,
            "contains_finalized": leaf.contains_finalized, "chain_valid": leaf.chain_valid,
            "in_pair": leaf.in_pair}


def holdable(view: fc.TipView, what: str, genesis_allowed: bool) -> None:
    """A view whose MHP is below its height (the genesis view MHP 0): the MHP of a header is the expected
    prevoted height of the block's parent chain (docs/finality.md section 5, `MHP`), so it is below the
    block's own height; section 12 (the forger refuses a view "at or above the height of the block it is
    about to sign"). The one block at height 0 is the genesis block: it has no parent chain, its
    MHP is 0 and the lift never judges it (section 5, rule 1); it can only be the parent."""
    if view.height == 0:
        if not (genesis_allowed and view.max_height_prevoted == 0):
            raise ValueError("%s: a view at height 0 is the genesis block (MHP 0) and only the parent" % what)
    elif not 0 <= view.max_height_prevoted < view.height:
        raise ValueError("%s: MHP %d is not below height %d" % (what, view.max_height_prevoted, view.height))


def record(pair: bool, child: bool, tip_h: int, fin: int, parent: fc.TipView, leaves: List[fc.HeldLeaf],
           note: str) -> Dict:
    holdable(parent, "parent", True)
    if not parent.contains_finalized:
        raise ValueError("the parent is on the node's own chain, which holds its finalized block")
    for x in leaves:
        holdable(x.view(), "leaf %s" % x.block_id.hex()[:2], False)
    result = fc.demotion_reselect(pair, child, tip_h, fin, parent, leaves)
    return {"class": "V-F3", "op": OP,
            "input": {"tip_is_one_of_pair": pair, "tip_has_child": child, "tip_height": tip_h,
                      "finalized_height": fin, "parent": dict(parent.__dict__),
                      "leaves": [leaf_dict(x) for x in leaves]},
            "output": {"action": result.action, "tip": result.where},
            "note": note}


Want = Union[str, int]   # "current", "parent" or the byte i of a leaf's id


def _want(w: Want) -> str:
    return w if isinstance(w, str) else (bytes([w]) * 32).hex()


# (pair, child, tip height, finalized, parent, leaves, expected, note)
Case = Tuple[bool, bool, int, int, fc.TipView, List[fc.HeldLeaf], Want, str]


def cases() -> List[Case]:
    P = PARENT
    c: List[Case] = []
    add = lambda *a: c.append(a)  # noqa: E731
    # no demotion: the answer is Keep whatever leaves are held
    add(False, False, TIP, FIN, P, [L(1, 3, 12)], "current", "the tip is not one of a pair: nothing is reverted, the better leaf is not looked at")
    add(True, True, TIP, FIN, P, [L(1, 3, 12)], "current", "a pair member with a child stays, the better leaf is not looked at")
    add(True, False, FIN, FIN, fc.TipView(1, 7, True, True), [L(1, 3, 12)], "current",
        "the tip at the finalized height is never demoted")
    add(True, False, FIN - 1, FIN, fc.TipView(1, 6, True, True), [L(1, 3, 12)], "current",
        "the tip below the finalized height is never demoted")
    # a demotion with nothing else held
    add(True, False, TIP, FIN, P, [], "parent", "the demoted block is the only leaf: the node stays at the parent")
    add(True, False, TIP, FIN, P, [L(1, 5, 10, pair=True)], "parent",
        "the other block of the pair, without a child, is a demoted leaf and is not taken even with a larger MHP")
    add(True, False, TIP, FIN, P, [L(1, 5, 11, received=True, pair=True)], "parent",
        "the other block of the pair is not taken at a greater height either")
    add(True, False, TIP, FIN, P, [L(1, 3, 11)], 1,
        "the pair's sibling has a child: the child is a leaf of a larger MHP and a greater height and is taken")
    add(True, False, TIP, FIN, P, [L(1, 3, 11), L(2, 5, 10, pair=True)], 1,
        "leaf 01 is the child of the pair's sibling (the sibling has a child, so it is not listed) and is taken; "
        "leaf 02 is a third block of the same slot, a pair member without a child, of a larger MHP, and is not; "
        "the new tip's MHP (3) is above the parent's (1)")
    # eligibility
    add(True, False, TIP, FIN, P, [L(1, 5, 6, contains=False)], "parent", "a leaf below the finalized height off the finalized chain is not eligible")
    add(True, False, TIP, FIN, P, [L(1, 5, 12, contains=False)], "parent", "a leaf above the finalized height whose branch lacks the finalized block is not eligible")
    add(True, False, TIP, FIN, P, [L(1, 5, 12, valid=False)], "parent", "a leaf of a chain that failed validation is not eligible")
    add(True, False, TIP, FIN, P, [L(1, 5, FIN)], "parent", "a leaf at the finalized height is not eligible (the height guard alone)")
    add(True, False, TIP, FIN, P, [L(1, 5, FIN - 1)], "parent", "a leaf below the finalized height is not eligible (the height guard alone)")
    add(True, False, TIP, FIN, P, [L(1, 5, FIN + 1)], 1, "a leaf one above the finalized height is eligible")
    add(True, False, TIP, FIN, P, [L(1, 9, 12, contains=False), L(2, 8, 12, valid=False), L(3, 7, 12, pair=True), L(4, 2, 11)], 4,
        "of four leaves only the last is eligible, and it is taken though the three others have larger MHPs")
    # ordering of two eligible leaves (the listed order and the id order are made to differ)
    add(True, False, TIP, FIN, P, [L(2, 3, 11), L(1, 2, 20, received=True)], 2, "by MHP: the larger MHP wins over a greater height and the slot flag")
    add(True, False, TIP, FIN, P, [L(1, 3, 11), L(2, 2, 20, received=True)], 1, "by MHP: the larger MHP wins, the lower id listed first")
    add(True, False, TIP, FIN, P, [L(2, 2, 12), L(1, 2, 11, received=True)], 2, "by height: equal MHP, the greater height wins over the slot flag")
    add(True, False, TIP, FIN, P, [L(1, 2, 11), L(2, 2, 12)], 2, "by height: the higher leaf has the higher id")
    add(True, False, TIP, FIN, P, [L(2, 2, 11, received=True), L(1, 2, 11)], 2, "by receipt: equal MHP and height, the leaf received in its own slot wins over the lower id")
    add(True, False, TIP, FIN, P, [L(1, 2, 11, received=True), L(2, 2, 11)], 1, "by receipt: the leaf received in its own slot has the lower id")
    add(True, False, TIP, FIN, P, [L(2, 2, 11), L(1, 2, 11)], 1, "by id: a full tie goes to the lower block id")
    add(True, False, TIP, FIN, P, [L(1, 2, 11, received=True), L(2, 2, 11, received=True)], 1, "by id: a full tie, both received in their own slot, goes to the lower block id")
    add(True, False, TIP, FIN, P, [L(0, 2, 11), L(255, 2, 11)], 0, "by id: the ids are compared as unsigned bytes (0 below 255)")
    add(True, False, TIP, FIN, P, [L(3, 2, 11), L(2, 2, 11), L(1, 2, 11)], 1, "by id: three tied leaves, the lowest id wins")
    # two leaves that both beat the parent: the running best is the one compared, not the parent
    add(True, False, TIP, FIN, P, [L(1, 3, 11), L(2, 2, 12)], 1,
        "both leaves beat the parent; the second is below the first and does not displace it")
    add(True, False, TIP, FIN, P, [L(1, 2, 11), L(2, 3, 11)], 2,
        "both leaves beat the parent; the second is above the first and displaces it")
    # the parent against the leaves
    add(True, False, TIP, FIN, P, [L(1, 0, 20)], "parent", "a leaf with a lower MHP than the parent does not take the tip, however high")
    add(True, False, TIP, FIN, P, [L(1, 1, 9)], "parent", "a leaf at the parent's MHP and height, with the parent received in its own slot, does not take the tip")
    add(True, False, TIP, FIN, fc.TipView(1, 9, False, True), [L(1, 1, 9, received=True)], 1,
        "a full tie with the parent not received in its own slot and the leaf received: the leaf is taken")
    add(True, False, TIP, FIN, fc.TipView(1, 9, False, True), [L(1, 1, 9)], "parent",
        "a full tie with neither received in its own slot: the parent stays")
    add(True, False, TIP, FIN, P, [L(1, 1, 10)], 1, "equal MHP and a greater height: the leaf is taken")
    add(True, False, TIP, FIN, P, [L(0, 1, 9, received=True)], "parent",
        "a full tie with the parent and the leaf both received in their own slot: the parent stays, "
        "though the leaf has the lowest possible block id (the id order is for ties between leaves only)")
    add(True, False, TIP, FIN, fc.TipView(4, 9, True, True), [L(1, 3, 30)], "parent", "the parent has the larger MHP")
    add(True, False, TIP, FIN, fc.TipView(4, 9, True, True), [L(1, 5, 9)], 1, "a re-selection that lands on a leaf with a larger MHP than the parent at the same height")
    # boundaries 0 and 1
    add(True, False, 1, 0, fc.TipView(0, 0, True, True), [], "parent", "finalized height 0, the tip at height 1, nothing held: the genesis is the parent")
    add(True, False, 1, 0, fc.TipView(0, 0, True, True), [L(1, 0, 1, contains=False)], "parent",
        "finalized height 0: a leaf at height 1 whose branch lacks the finalized (genesis) block is not eligible")
    add(True, False, 1, 0, fc.TipView(0, 0, True, True), [L(1, 0, 1)], 1, "finalized height 0: a leaf at height 1 with MHP 0 beats the genesis on height")
    add(True, False, 1, 0, fc.TipView(0, 0, True, True), [L(1, 1, 2)], 1, "finalized height 0: a leaf at height 2 with MHP 1 beats the genesis")
    add(False, False, 1, 0, fc.TipView(0, 0, True, True), [L(1, 1, 2)], "current", "finalized height 0, the tip not a pair member")
    add(True, False, 2, 1, fc.TipView(0, 1, True, True), [L(1, 0, 1)], "parent", "finalized height 1: a leaf at height 1 is not eligible")
    add(True, False, 2, 1, fc.TipView(0, 1, True, True), [L(1, 0, 2)], 1, "finalized height 1: a leaf at height 2 is eligible")
    add(True, False, 2, 1, fc.TipView(0, 1, True, True), [L(1, 0, 2, received=True), L(2, 0, 2, received=True)], 1, "finalized height 1: a tie between leaves at height 2 goes to the lower id")
    add(True, False, 1, 1, fc.TipView(0, 0, True, True), [L(1, 1, 5)], "current", "finalized height 1: the tip at height 1 is not demoted")
    # the comparison with the parent is the fork choice's: the larger MHP wins at any height
    add(True, False, TIP, 5, P, [L(1, 2, 8)], 1, "a leaf with a larger MHP and a lower height than the parent takes the tip")
    return c


def random_cases(count: int = 59) -> List[Dict]:
    """Seeded and deterministic. Every view has an MHP below its height, by construction: a height of at
    least 1 for a leaf, the MHP drawn below the height (the genesis block, at height 0, has MHP 0)."""
    rng = Rng(0xF3E5)
    out = []
    mhp_below = lambda height: rng.below(min(4, height)) if height > 0 else 0  # noqa: E731
    for _ in range(count):
        fin = rng.below(6)
        tip_h = fin + rng.below(4) if rng.chance(300) else fin + 1 + rng.below(4)
        tip_h = max(tip_h, 1)
        pair = rng.chance(850)
        child = rng.chance(100)
        parent = fc.TipView(mhp_below(tip_h - 1), tip_h - 1, rng.chance(500), True)
        used = rng.sample(list(range(1, 40)), rng.below(6))
        leaves = []
        for i in used:
            height = max(1, fin - 1 + rng.below(6))
            leaves.append(L(i, mhp_below(height), height, rng.chance(500), not rng.chance(150),
                            not rng.chance(100), rng.chance(150)))
        out.append(record(pair, child, tip_h, fin, parent, leaves, "random held leaves"))
    return out


def B(i: int, parent, mhp: int, height: int, received: bool = False, contains: bool = True, valid: bool = True,
      pair: bool = False) -> fc.HeldBlock:
    """A block of a held tree; its id is the byte `i` repeated 32 times, its parent's the byte `parent`."""
    return fc.HeldBlock(bytes([i]) * 32, None if parent is None else bytes([parent]) * 32, mhp, height, received,
                        contains, valid, pair)


# a held tree: the finalized block 0x0f at height 8, the reverted block 0x21 (one of a pair) at height 10 on
# its parent 0x20 at height 9
F_ = B(0x0F, None, 0, 8, received=True)
P_ = B(0x20, 0x0F, 1, 9, received=True)
T_ = B(0x21, 0x20, 1, 10, pair=True)

# (blocks, expected, note); the expectation is "parent" or the byte of a block id
TreeCase = Tuple[List[fc.HeldBlock], Want, str]


def tree_cases() -> List[TreeCase]:
    return [
        ([F_, P_, T_, B(0x30, 0x0F, 2, 10, received=True), B(0x31, 0x30, 2, 11, pair=True)], 0x30,
         "held tree: the reverted block 21 under 20; block 30 (MHP 2, height 10) under the finalized block has one held "
         "child, 31, the other block of the pair; 30 is a candidate and beats the parent, 31 is a demoted block; leaves: [30]"),
        ([F_, P_, T_, B(0x30, 0x0F, 2, 10, received=True), B(0x31, 0x30, 2, 11, valid=False)], 0x30,
         "held tree: the reverted block 21 under 20; block 30 (MHP 2, height 10) has one held child, 31, whose branch "
         "failed validation; 30 is a candidate and beats the parent; leaves: [30]"),
        ([F_, P_, T_, B(0x30, 0x0F, 2, 10, pair=True), B(0x31, 0x30, 2, 11)], 0x31,
         "held tree: a pair member 30 with a child 31: the child is an ordinary candidate and beats the parent; "
         "30 is a demoted block; leaves: [31]"),
        ([F_, P_, T_, B(0x28, 0x0F, 2, 9, received=True), B(0x30, 0x28, 2, 10, pair=True), B(0x31, 0x30, 2, 11)], 0x31,
         "held tree: block 28 (MHP 2, height 9) has one held child, 30, a pair member with a child 31; read "
         "literally 28 and 31 are both candidates, and 31 wins on height; leaves: [28, 31]"),
        ([F_, P_, T_, B(0x30, 0x20, 1, 10, received=True)], 0x30,
         "held tree: the parent 20 has another eligible child 30 of the same MHP and a greater height; the parent is "
         "the starting tip and not a candidate, 30 is; leaves: [30]"),
    ]


def tree_record(blocks: List[fc.HeldBlock], note: str) -> Dict:
    by_id = {b.block_id: b for b in blocks}
    reverted = T_
    parent = by_id[reverted.parent_id]
    leaves = fc.reselect_candidates(blocks, reverted.block_id, F_.height)
    view = fc.TipView(parent.max_height_prevoted, parent.height, parent.received_in_slot, True)
    r = record(True, False, reverted.height, F_.height, view, leaves, note)
    r["note"] = note + "; reference only, not replayed by the Rust node yet"
    return r


def gen_f3_reselect() -> List[Dict]:
    out = []
    for pair, child, tip_h, fin, parent, leaves, want, note in cases():
        out.append(record(pair, child, tip_h, fin, parent, leaves, note))
    return out + random_cases() + [tree_record(blocks, note) for blocks, _, note in tree_cases()]
