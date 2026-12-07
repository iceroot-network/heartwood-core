"""The dedicated LV-3 model against the reference fork-choice functions (`tools/finality-ref`, forkchoice.py).

    python3 -m unittest discover -s tools/finality-model/quint -p 'test_*.py'

* the demotion of the model (`revert` of lv3.qnt) is the reference `demotion` at the finalized height of the model
  (the genesis, 0): over every combination of its inputs they agree;
* the fork choice of the model is the set of results of the reference `prefer` over every arrival order of the
  candidates (`newTipSet`): over every start and every order of up to four candidates the two sets are equal;
* the model text states what the checks above assume.
"""
import itertools
import os
import re
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "finality-ref"))

from finality_ref.forkchoice import KEEP, TAKE, TipView, demotion, prefer  # noqa: E402


def model_revert(is_pair, has_child, tip_h):
    """lv3.qnt `revert` for a block y > 0 at height tip_h > 0 (the finalized height is the genesis)."""
    return is_pair and not has_child and tip_h > 0


def read(name):
    with open(os.path.join(HERE, name)) as f:
        return f.read()


class Conform(unittest.TestCase):
    def test_demotion_agrees_with_the_reference(self):
        n = 0
        for is_pair, has_child, tip_h in itertools.product((False, True), (False, True), range(1, 6)):
            ref = demotion(is_pair, has_child, tip_h, 0) == "RevertTip"
            self.assertEqual(ref, model_revert(is_pair, has_child, tip_h), (is_pair, has_child, tip_h))
            n += 1
        self.assertEqual(n, 20)

    def test_reference_fold_outcomes_are_the_model_set(self):
        """The set of results of the reference `prefer` applied in sequence, over every arrival order of the candidates,
        equals the set `newTipSet` of lv3.qnt gives (views are (height, received in its own slot))."""
        def model_set(start, cands):
            allv = [start] + list(cands)
            mh = max(v[0] for v in allv)
            m = [v for v in allv if v[0] == mh]
            mf = [v for v in m if v[1]]
            if start[0] == mh and start[1]:
                return {start}
            if mf:
                return set(mf)
            if start[0] == mh:
                return {start}
            return set(m)

        views = [(h, r) for h in range(0, 4) for r in (False, True)]
        cases = 0
        for start in views:
            for k in range(0, 5):
                for cands in itertools.product(views, repeat=k):
                    outcomes = set()
                    for order in set(itertools.permutations(range(k))):
                        cur = start
                        for j in order:
                            x = cands[j]
                            if prefer(TipView(0, cur[0], cur[1], True), TipView(0, x[0], x[1], True)) == TAKE:
                                cur = x
                        outcomes.add(cur)
                    self.assertEqual(outcomes, model_set(start, cands), (start, cands))
                    cases += 1
        self.assertGreater(cases, 10000)

    def test_prefer_never_takes_a_lower_block(self):
        for a, b in itertools.product(itertools.product(range(0, 4), (False, True)), repeat=2):
            r = prefer(TipView(0, a[0], a[1], True), TipView(0, b[0], b[1], True))
            if b[0] < a[0]:
                self.assertEqual(r, KEEP)
            if b[0] > a[0]:
                self.assertEqual(r, TAKE)

    def test_revert_point_trace_with_the_exact_tie_rule(self):
        """The finding of invRev, replayed with the reference functions and the exact tie rule. Honest block 1 (height 1,
        parent genesis); the equivocator's blocks 2 (parent genesis) and 3 (parent 1) are a pair of one slot. A node
        receives 2 in its own slot, then 1 late (a full height tie: it keeps 2), then 3: it reverts 2 to the genesis,
        and 1 is not an eligible leaf (it has a child, the demoted 3), so the node sits at height 0 below the held
        honest block 1."""
        parent = {1: 0, 2: 0, 3: 1}
        height = {0: 0, 1: 1, 2: 1, 3: 2}
        pair = {2, 3}
        held, tip = {0}, 0

        def arrive(b, in_slot):
            nonlocal held, tip
            held = held | {b}
            kids = {parent[x] for x in held if x != 0}
            if tip != 0 and demotion(tip in pair and pair <= held, tip in kids, height[tip], 0) == "RevertTip":
                tip = parent[tip]
            took = []
            for x in sorted(held):
                if x == 0 or x in kids or (x in pair and pair <= held):
                    continue
                if prefer(TipView(0, height[tip], tip in recv_own, True), TipView(0, height[x], in_slot if x == b else x in recv_own, True)) == TAKE:
                    tip = x
                    took.append(x)
            return took

        recv_own = set()
        self.assertEqual(arrive(2, True), [2])
        recv_own.add(2)
        self.assertEqual(arrive(1, False), [])      # full tie, the tip was received in its own slot: kept
        self.assertEqual(tip, 2)
        self.assertEqual(arrive(3, False), [])
        self.assertEqual(tip, 0)
        self.assertGreater(height[1], height[tip])

    @unittest.skipUnless(shutil.which("quint"), "quint is not on the path (source the tools environment)")
    def test_quint_definitions_on_fixed_states(self):
        """Executes `revert`, `elig` and `newTipSet` of lv3.qnt on fixed block tables (lv3_tests.qnt)."""
        r = subprocess.run(["quint", "test", os.path.join(HERE, "lv3_tests.qnt"), "--main", "lv3_tests"],
                           capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("4 passing", r.stdout)

    def test_model_text_states_the_assumptions(self):
        text = read("lv3.qnt")
        self.assertIn("def revert(S: Set[int], y: int): bool = MUT != \"no_demotion\" and y > 0 and pairIn(S, y) and not(childIn(S, y))", text)
        self.assertIn("val m = c.filter(y => c.forall(z => s.hgt.get(z) <= s.hgt.get(y)))", text)
        self.assertIn("else if (m.contains(t1) and F.contains(t1)) Set(t1)", text)
        self.assertIn("h > s.rec.get(i)", text)


if __name__ == "__main__":
    unittest.main()
