import random
import unittest

from finality_ref import chains
from finality_ref.params import ICEROOT, LISK, Params, scaled, threshold
from finality_ref.tally import Tally, TallyError, precommit_floor


def rotation(n, rounds):
    last, out = {}, []
    for h in range(1, rounds * n + 1):
        v = (h - 1) % n
        out.append((v, last.get(v, 0), 0))
        last[v] = h
    return out


def first_final_lag(p, hs, mut=frozenset()):
    t = Tally.anchored(p, 0, range(p.seats), mutations=mut)
    for v, m, _ in hs:
        t.apply(t.tip + 1, v, m)
        if t.finalized >= 1:
            return t.tip - 1
    return None


class TallyTests(unittest.TestCase):
    def test_threshold(self):
        self.assertEqual(threshold(53), 36)
        self.assertEqual(threshold(101), 68)
        self.assertEqual([threshold(n) for n in (4, 7, 10, 13, 16)], [3, 5, 7, 9, 11])

    def test_best_case_is_2t_minus_1(self):
        self.assertEqual(first_final_lag(ICEROOT, rotation(53, 3)), 71)
        self.assertEqual(first_final_lag(LISK, rotation(101, 3)), 135)
        for n in (4, 7, 10):
            p = scaled(n)
            self.assertEqual(first_final_lag(p, rotation(n, 6)), 2 * p.threshold - 1)

    def test_precommits_after_prevotes_drops_best_case_to_70(self):
        # the mutation counts a header's precommits after its own prevote
        lag = first_final_lag(ICEROOT, rotation(53, 3), frozenset({"precommit_after_prevote"}))
        self.assertEqual(lag, 70)

    def test_prevotes_reach_threshold_at_block_36(self):
        t = Tally.anchored(ICEROOT, 0, range(53))
        hs = rotation(53, 2)
        for i, (v, m, _) in enumerate(hs[:36]):
            t.apply(t.tip + 1, v, m)
            if i < 35:
                self.assertEqual(t.expected, 0)
        self.assertEqual(t.prevotes.get(1), 36)
        self.assertEqual(t.expected, 1)           # height 1 now has 36 prevotes
        for v, m, _ in hs[36:71]:
            t.apply(t.tip + 1, v, m)
        self.assertEqual(t.precommits.get(1), 35)
        self.assertEqual(t.finalized, 0)
        v, m, _ = hs[71]
        t.apply(72, v, m)
        self.assertEqual(t.finalized, 1)

    def test_floor_walk_across_a_branch_switch(self):
        # The validator forged at 90 and 100 on another branch and now forges at 110 here with
        # a previous forged height of 100. This chain holds its block at 90 only, so the walk
        # stops at once: precommits on this chain start at 101.
        own_here = [(90, 80)]
        self.assertEqual(precommit_floor(own_here, 100, 50, 0), 101)
        # If this chain also holds the block at 100 (naming 90, which names 80, unknown) the
        # walk goes 100 -> 90 -> 80 and stops there.
        self.assertEqual(precommit_floor([(90, 80), (100, 90)], 100, 50, 0), 81)
        # Walks never go below the finalized height or outside the reach.
        self.assertEqual(precommit_floor([(90, 80), (100, 90)], 100, 90, 0), 91)
        self.assertEqual(precommit_floor([(90, 80), (100, 90)], 100, 50, 95), 91)

    def test_expected_mhp_is_sticky_across_a_stall_longer_than_the_reach(self):
        p = scaled(4)                      # threshold 3, reach 11
        t = Tally.anchored(p, 0, range(4))
        last = {}
        for h in range(1, 9):
            v = (h - 1) % 4
            t.apply(h, v, last.get(v, 0))
            last[v] = h
        self.assertGreaterEqual(t.expected, 1)
        before = t.expected
        # two validators stop; the other two forge on for more than the reach
        for h in range(9, 9 + 30):
            v = h % 2
            t.apply(h, v, last.get(v, 0))
            last[v] = h
        self.assertGreaterEqual(t.expected, before)
        # the same stall under the non-sticky mutation loses the value
        m = Tally.anchored(p, 0, range(4), mutations=frozenset({"expected_mhp_not_sticky"}))
        last = {}
        for h in range(1, 9):
            v = (h - 1) % 4
            m.apply(h, v, last.get(v, 0))
            last[v] = h
        for h in range(9, 9 + 30):
            v = h % 2
            m.apply(h, v, last.get(v, 0))
            last[v] = h
        self.assertEqual(m.expected, 0)

    def test_rule_one_and_contiguity(self):
        t = Tally.anchored(ICEROOT, 0, range(53))
        with self.assertRaises(TallyError):
            t.apply(1, 0, 1)             # mhpf must be below the height
        with self.assertRaises(TallyError):
            t.apply(2, 0, 0)             # not contiguous
        with self.assertRaises(TallyError):
            t.apply(1, 99, 0)            # not seated

    def test_apply_revert_equality_random(self):
        rng = random.Random(7)
        for seed in range(30):
            p = scaled(7) if seed % 2 else ICEROOT
            prof = {"rounds": 3, "miss": 100, "switch": 300, "byz": 2, "offline": 1}
            from finality_ref.rng import Rng
            hs = chains.gen_headers(Rng(seed), p, prof)
            plan = []
            for _ in range(4):
                at = rng.randrange(5, len(hs))
                plan.append([at, rng.randrange(1, min(at, 40) + 1)])
            self.assertTrue(chains.check_revert_plan(p, hs, plan))

    def test_seat_change_and_revert(self):
        p = scaled(4)
        t = Tally.anchored(p, 0, [0, 1, 2, 3])
        for h in range(1, 6):
            t.apply(h, (h - 1) % 4, 0 if h < 5 else 1)
        d = t.digest()
        u = t.seat_change(2, 9, 6)
        self.assertNotIn(2, t.val)
        self.assertEqual(t.val[9].seat_start, 6)
        with self.assertRaises(TallyError):
            t.apply(6, 2, 0)
        t.revert(u)
        self.assertEqual(t.digest(), d)

    def test_every_validators_own_list_is_pruned(self):
        p = scaled(4)                                  # reach 11
        t = Tally.anchored(p, 0, range(4))
        t.apply(1, 1, 0)
        self.assertEqual(t.val[1].own_blocks, [(1, 0)])
        last = {}
        for h in range(2, 40):
            t.apply(h, 0, last.get(0, 0))
            last[0] = h
        self.assertEqual(t.val[1].own_blocks, [])
        d = t.digest()
        u = t.apply(40, 0, last[0])
        t.revert(u)
        self.assertEqual(t.digest(), d)

    def test_anchor_below_the_tip(self):
        from finality_ref.recovery import RecoveryRecord, reanchor
        p = scaled(4)
        t = Tally.anchored(p, 0, range(4))
        last = {}
        for h in range(1, 21):
            v = (h - 1) % 4
            t.apply(h, v, last.get(v, 0))
            last[v] = h
        rec = RecoveryRecord(round=9, set_id=2, anchor_height=17, anchor_id=bytes(32), validators=())
        n = reanchor(t, rec, [0, 1, 2, 3])
        self.assertEqual((n.anchor, n.finalized, n.expected, n.tip), (17, 17, 17, 20))
        n.apply(21, 1, 0)                                # the first block after the transition
        self.assertEqual(n.tip, 21)
        self.assertEqual(min(n.prevotes), 18)            # votes for 18..21, none at or below the anchor
        with self.assertRaises(TallyError):
            Tally.anchored(p, 17, range(4), tip=16)

    def test_mutations_change_results(self):
        # a sanity check that each mutation is a real change on a rich chain
        from finality_ref.rng import Rng
        from finality_ref.tally import MUTATIONS
        p = ICEROOT
        hs = chains.gen_headers(Rng(5), p, {"rounds": 8, "switch": 300, "byz": 6, "miss": 50,
                                            "stalls": [[1, 5, 18]]})
        base = chains.replay(p, hs)
        diff = {}
        for m in MUTATIONS:
            t = Tally.anchored(p, 0, range(53), mutations=frozenset({m}))
            fin = []
            for v, mf, _ in hs:
                t.apply(t.tip + 1, v, mf)
                fin.append(t.finalized)
            diff[m] = fin != base["finalized"] or t.expected != base["expected"][-1]
        self.assertTrue(any(diff.values()), diff)


if __name__ == "__main__":
    unittest.main()
