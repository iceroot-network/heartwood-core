"""The re-selection after a demotion (forkchoice.demotion_reselect)."""
import itertools
import unittest

from finality_ref import forkchoice as fc
from finality_ref.rng import Rng
from finality_ref.forkchoice import (HeldBlock, HeldLeaf, TipView, demotion, demotion_reselect, leaf_is_eligible,
                                     reselect_candidates)


def leaf(i, mhp, height, received=False, contains=True, valid=True, pair=False):
    return HeldLeaf(bytes([i]) * 32, mhp, height, received, contains, valid, pair)


PARENT = TipView(1, 9, True, True)


def pick(leaves, parent=PARENT, fin=8, tip_h=10, pair=True, child=False):
    return demotion_reselect(pair, child, tip_h, fin, parent, leaves)


class Reselect(unittest.TestCase):
    def test_the_old_function_is_untouched(self):
        self.assertEqual(demotion(True, False, 8, 5), "RevertTip")
        self.assertEqual(demotion(True, True, 8, 5), "Keep")
        self.assertEqual(demotion(True, False, 5, 5), "Keep")
        self.assertEqual(demotion(False, False, 8, 5), "Keep")

    def test_the_action_is_the_demotions_whatever_leaves_are_held(self):
        for pair, child, tip_h, fin in itertools.product((False, True), (False, True), range(1, 6), range(0, 5)):
            r = demotion_reselect(pair, child, tip_h, fin, TipView(0, tip_h - 1, True, True), [leaf(1, 9, 20)])
            self.assertEqual(r.action, demotion(pair, child, tip_h, fin))
            if r.action == "Keep":
                self.assertIsNone(r.tip)
                self.assertEqual(r.where, "current")

    def test_nothing_held_stays_at_the_parent(self):
        r = pick([])
        self.assertEqual((r.action, r.tip, r.where), ("RevertTip", None, "parent"))

    def test_a_pair_sibling_without_a_child_is_not_taken_and_with_a_child_its_child_is(self):
        self.assertEqual(pick([leaf(1, 5, 11, pair=True)]).where, "parent")
        self.assertEqual(pick([leaf(1, 3, 11)]).tip, bytes([1]) * 32)

    def test_eligibility(self):
        ok = leaf(1, 0, 9)
        self.assertTrue(leaf_is_eligible(ok, 8))
        self.assertFalse(leaf_is_eligible(leaf(1, 0, 8), 8))
        self.assertFalse(leaf_is_eligible(leaf(1, 0, 7), 8))
        self.assertFalse(leaf_is_eligible(leaf(1, 0, 9, contains=False), 8))
        self.assertFalse(leaf_is_eligible(leaf(1, 0, 9, valid=False), 8))
        self.assertFalse(leaf_is_eligible(leaf(1, 0, 9, pair=True), 8))
        self.assertTrue(leaf_is_eligible(leaf(1, 0, 1), 0))
        self.assertFalse(leaf_is_eligible(leaf(1, 0, 0), 0))
        self.assertTrue(leaf_is_eligible(leaf(1, 0, 2), 1))
        self.assertFalse(leaf_is_eligible(leaf(1, 0, 1), 1))

    def test_order_by_mhp_then_height_then_receipt_then_id(self):
        both = lambda a, b: (pick([a, b]).tip, pick([b, a]).tip)
        a, b = leaf(2, 3, 11), leaf(1, 2, 20, received=True)
        self.assertEqual(both(a, b), (a.block_id,) * 2)
        a, b = leaf(2, 2, 12), leaf(1, 2, 11, received=True)
        self.assertEqual(both(a, b), (a.block_id,) * 2)
        a, b = leaf(2, 2, 11, received=True), leaf(1, 2, 11)
        self.assertEqual(both(a, b), (a.block_id,) * 2)
        a, b = leaf(2, 2, 11), leaf(1, 2, 11)
        self.assertEqual(both(a, b), (b.block_id,) * 2)
        a, b = leaf(0, 2, 11), leaf(255, 2, 11)
        self.assertEqual(both(a, b), (a.block_id,) * 2)

    def test_the_parent_stays_unless_a_leaf_beats_it(self):
        self.assertEqual(pick([leaf(1, 0, 20)]).where, "parent")
        self.assertEqual(pick([leaf(1, 1, 9)]).where, "parent")
        self.assertEqual(pick([leaf(1, 1, 10)]).tip, bytes([1]) * 32)
        # a full tie: only the slot flag moves the tip
        late = TipView(1, 9, False, True)
        self.assertEqual(pick([leaf(1, 1, 9, received=True)], parent=late).tip, bytes([1]) * 32)
        self.assertEqual(pick([leaf(1, 1, 9)], parent=late).where, "parent")

    def test_the_running_best_is_what_the_next_leaf_is_compared_with(self):
        self.assertEqual(pick([leaf(1, 3, 11), leaf(2, 2, 12)]).tip, bytes([1]) * 32)
        self.assertEqual(pick([leaf(1, 2, 11), leaf(2, 3, 11)]).tip, bytes([2]) * 32)

    def test_a_demotion_at_or_below_the_finalized_height_keeps_the_tip(self):
        self.assertEqual(pick([leaf(1, 9, 20)], parent=TipView(1, 7, True, True), tip_h=8).where, "current")
        self.assertEqual(pick([leaf(1, 9, 20)], parent=TipView(1, 6, True, True), tip_h=7).where, "current")

    def test_inputs_that_cannot_be_a_node_are_refused(self):
        with self.assertRaises(ValueError):
            pick([], parent=TipView(1, 5, True, True))
        with self.assertRaises(ValueError):
            pick([leaf(1, 0, 9), leaf(1, 1, 9)])

    def test_boundaries(self):
        g = TipView(0, 0, True, True)
        self.assertEqual(demotion_reselect(True, False, 1, 0, g, []).where, "parent")
        self.assertEqual(demotion_reselect(True, False, 1, 0, g, [leaf(1, 0, 0)]).where, "parent")
        self.assertEqual(demotion_reselect(True, False, 1, 0, g, [leaf(1, 0, 1)]).tip, bytes([1]) * 32)
        self.assertEqual(demotion_reselect(True, False, 1, 1, g, [leaf(1, 0, 3)]).where, "current")


def block(i, parent, mhp, height, received=False, contains=True, valid=True, pair=False):
    return HeldBlock(bytes([i]) * 32, None if parent is None else bytes([parent]) * 32, mhp, height, received,
                     contains, valid, pair)


def ids(leaves):
    return [x.block_id[0] for x in leaves]


class Candidates(unittest.TestCase):
    """The candidate set: an eligible block none of whose held children is eligible (the ruled definition)."""
    F = block(15, None, 0, 8, received=True)                      # the finalized block
    P = block(32, 15, 1, 9, received=True)                        # the parent of the reverted block
    T = block(33, 32, 1, 10, pair=True)                           # the reverted block, one of a pair

    def run_it(self, extra, fin=8):
        tree = [self.F, self.P, self.T] + extra
        cands = reselect_candidates(tree, self.T.block_id, fin)
        parent = TipView(self.P.max_height_prevoted, self.P.height, self.P.received_in_slot, True)
        return cands, demotion_reselect(True, False, self.T.height, fin, parent, cands)

    def test_a_block_whose_only_held_child_is_the_other_pair_member_is_a_candidate_and_is_taken(self):
        p2, s = block(48, 15, 2, 10, received=True), block(49, 48, 2, 11, pair=True)
        cands, got = self.run_it([p2, s])
        self.assertEqual(ids(cands), [48])
        self.assertEqual(got.tip, p2.block_id)

    def test_a_block_whose_only_held_child_failed_validation_is_a_candidate(self):
        q, r = block(48, 15, 2, 10, received=True), block(49, 48, 2, 11, valid=False)
        cands, got = self.run_it([q, r])
        self.assertEqual(ids(cands), [48])
        self.assertEqual(got.tip, q.block_id)

    def test_a_block_with_an_eligible_child_is_not_a_candidate_its_child_is(self):
        q, r = block(48, 15, 2, 10, received=True), block(49, 48, 2, 11)
        cands, got = self.run_it([q, r])
        self.assertEqual(ids(cands), [49])
        self.assertEqual(got.tip, r.block_id)

    def test_a_pair_member_with_a_child_leaves_its_child_an_ordinary_candidate(self):
        # ruled: only the pair member is marked; its descendant is an ordinary eligible leaf
        a, b = block(48, 15, 2, 10, pair=True), block(49, 48, 2, 11)
        cands, got = self.run_it([a, b])
        self.assertEqual(ids(cands), [49])
        self.assertEqual(got.tip, b.block_id)

    def test_the_reverted_block_and_its_parent_are_never_candidates(self):
        cands, got = self.run_it([])
        self.assertEqual(cands, [])
        self.assertEqual(got.where, "parent")
        # the parent has another eligible child: the child is the candidate, the parent is not
        c = block(48, 32, 1, 10, received=True)
        cands, _ = self.run_it([c])
        self.assertEqual(ids(cands), [48])

    def test_blocks_that_are_not_eligible_are_left_out(self):
        off = block(48, None, 5, 12, contains=False)
        low = block(49, 15, 5, 8)                 # at the finalized height
        bad = block(50, 15, 5, 10, valid=False)
        pair = block(51, 15, 5, 10, pair=True)
        cands, got = self.run_it([off, low, bad, pair])
        self.assertEqual(cands, [])
        self.assertEqual(got.where, "parent")

    def test_the_literal_reading_an_ancestor_whose_only_child_is_a_pair_member_is_a_candidate(self):
        # the ruled words: a candidate is an eligible block none of whose held children is eligible
        g, a, b = block(40, 15, 2, 9, received=True), block(48, 40, 2, 10, pair=True), block(49, 48, 2, 11)
        cands, got = self.run_it([g, a, b])
        self.assertEqual(sorted(ids(cands)), [40, 49])
        self.assertEqual(got.tip, b.block_id)

    def test_the_reverted_block_must_be_held(self):
        with self.assertRaises(ValueError):
            reselect_candidates([self.F, self.P], self.T.block_id, 8)

    def test_a_childless_only_reading_would_miss_the_first_two(self):
        # the childless blocks of the first two trees are ineligible, so offering only them answers "parent"
        p2, s = block(48, 15, 2, 10, received=True), block(49, 48, 2, 11, pair=True)
        childless = [HeldBlock.as_leaf(s)]
        parent = TipView(1, 9, True, True)
        self.assertEqual(demotion_reselect(True, False, 10, 8, parent, childless).where, "parent")
        self.assertEqual(self.run_it([p2, s])[1].where, p2.block_id.hex())


def brute(parent, leaves, fin):
    """The best of the parent and the eligible leaves by a key that is not the pairwise comparison: the
    larger MHP, the greater height, the own-slot flag, then the parent over any leaf and a lower id over
    a higher one."""
    ranked = [(parent.max_height_prevoted, parent.height, parent.received_in_slot, 1, None)]
    for x in leaves:
        if x.chain_valid and x.contains_finalized and not x.in_pair and x.height > fin:
            # a lower id ranks higher: negate the id as an integer
            ranked.append((x.max_height_prevoted, x.height, x.received_in_slot, 0, -int.from_bytes(x.block_id, "big"), x))
    key = lambda r: r[:4] + ((r[4],) if r[3] == 0 else (0,))
    best = max(ranked, key=key)
    return best[5].block_id if len(best) > 5 else None


class Forests(unittest.TestCase):
    """Random forests: blocks with parents, a finalized block at the root of the branches that contain it
    and a stale root whose branches do not."""

    def forest(self, rng):
        fin = rng.below(5)
        blocks = []      # (parent index or None, height, mhp, received, contains, valid, in_pair)
        blocks.append((None, fin, rng.below(3), True, True, True, False))              # the finalized block
        if rng.chance(600):
            blocks.append((None, rng.below(fin + 3), rng.below(4), rng.chance(500), False, True, False))   # a stale root
        for _ in range(rng.below(10)):
            p = rng.below(len(blocks))
            pb = blocks[p]
            blocks.append((p, pb[1] + 1, rng.below(4), rng.chance(500), pb[4], pb[5] and not rng.chance(100),
                           rng.chance(200)))
        return fin, blocks

    def test_the_reselected_tip_is_the_maximum_and_never_below_finality_or_demoted(self):
        rng = Rng(0xD3A7)
        runs = taken = stayed = 0
        for _ in range(4000):
            fin, blocks = self.forest(rng)
            kids = {b[0] for b in blocks if b[0] is not None}   # the reverted block is childless
            # the demoted block: a childless pair member of the finalized chain above the finalized height
            tips = [i for i, b in enumerate(blocks) if i not in kids and b[6] and b[4] and b[1] > fin]
            if not tips:
                continue
            tip = tips[rng.below(len(tips))]
            parent_i = blocks[tip][0]
            pb = blocks[parent_i]
            parent = TipView(pb[2], pb[1], pb[3], True)
            # the candidates are the eligible blocks none of whose held children is eligible, other than the
            # reverted block and its parent (the starting tip)
            tree = [HeldBlock(bytes([i + 1]) * 32, None if b[0] is None else bytes([b[0] + 1]) * 32,
                              b[2], b[1], b[3], b[4], b[5], b[6]) for i, b in enumerate(blocks)]
            held = reselect_candidates(tree, bytes([tip + 1]) * 32, fin)
            got = demotion_reselect(True, False, blocks[tip][1], fin, parent, held)
            self.assertEqual(got.action, "RevertTip")
            self.assertEqual(got.tip, brute(parent, held, fin))
            runs += 1
            if got.tip is None:
                stayed += 1
                continue
            taken += 1
            chosen = next(h for h in held if h.block_id == got.tip)
            self.assertGreater(chosen.height, fin)
            self.assertFalse(chosen.in_pair)
            self.assertTrue(chosen.contains_finalized and chosen.chain_valid)
            self.assertNotEqual(got.tip, bytes([tip + 1]) * 32)
            # no eligible leaf is better, and it beats the parent
            self.assertEqual(fc.prefer(parent, chosen.view()), fc.TAKE)
            for h in held:
                if leaf_is_eligible(h, fin):
                    self.assertEqual(fc.prefer(chosen.view(), h.view()), fc.KEEP)
        self.assertGreater(runs, 1000)
        self.assertGreater(taken, 200)
        self.assertGreater(stayed, 200)

    def test_the_order_the_leaves_are_listed_in_does_not_matter(self):
        rng = Rng(0x0DE5)
        for _ in range(500):
            ids = rng.sample(list(range(1, 30)), 1 + rng.below(6))
            leaves = [leaf(i, rng.below(3), 8 + rng.below(4), rng.chance(500), not rng.chance(100), True, rng.chance(100))
                      for i in ids]
            a = pick(leaves)
            for _ in range(3):
                self.assertEqual(pick(rng.shuffle(leaves)), a)


def makes_the_parent_a_candidate(words):
    return "the parent of a demoted block is an eligible leaf" in words


class Readme(unittest.TestCase):
    def section(self):
        import pathlib
        text = (pathlib.Path(__file__).resolve().parents[1] / "README.md").read_text()
        start = text.index("## Re-selection after a demotion")
        return " ".join(text[start:].split("\n## ")[0].split())

    def test_the_readme_does_not_make_the_parent_a_candidate(self):
        words = self.section()
        self.assertFalse(makes_the_parent_a_candidate(words))
        self.assertIn("takes the tip only if the fork choice prefers it to the parent", words)
        self.assertIn("the parent wins a tie against a leaf", words)

    def test_the_readme_check_can_fail(self):
        old = "none of whose held children is eligible; so the parent of a demoted block is an eligible leaf when it has no other eligible child"
        self.assertTrue(makes_the_parent_a_candidate(old))


if __name__ == "__main__":
    unittest.main()
