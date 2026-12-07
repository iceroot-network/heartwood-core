"""The worked examples of docs/finality.md, one by one."""
import unittest

from finality_ref import evidence as ev, setchange as sc
from finality_ref.header import Header
from finality_ref.params import ICEROOT, scaled
from finality_ref.tally import Tally, precommit_floor


class SpecExamples(unittest.TestCase):
    def test_sticky_example(self):
        p = scaled(4)
        t = Tally.anchored(p, 0, range(4))
        last = {}
        for h in range(1, 9):
            v = (h - 1) % 4
            t.apply(h, v, last.get(v, 0))
            last[v] = h
        self.assertEqual((t.finalized, t.expected), (3, 6))
        for h in range(9, 39):
            v = h % 2
            t.apply(h, v, last.get(v, 0))
            last[v] = h
        self.assertEqual(t.expected, 8)
        self.assertEqual(t.finalized, 5)

    def test_sticky_example_other_survivors(self):
        p = scaled(4)
        t = Tally.anchored(p, 0, range(4))
        last = {}
        for h in range(1, 9):
            v = (h - 1) % 4
            t.apply(h, v, last.get(v, 0))
            last[v] = h
        for i, h in enumerate(range(9, 39)):
            v = (2, 3)[i % 2]
            t.apply(h, v, last.get(v, 0))
            last[v] = h
        self.assertEqual((t.finalized, t.expected), (3, 6))

    def test_floor_examples(self):
        self.assertEqual(precommit_floor([(90, 80)], 100, 50, 0), 101)
        self.assertEqual(precommit_floor([(90, 80), (100, 90)], 100, 50, 0), 81)
        self.assertEqual(precommit_floor([(90, 80), (100, 90)], 100, 90, 0), 91)
        self.assertEqual(precommit_floor([(90, 80), (100, 90)], 100, 50, 95), 91)

    def test_penalty_examples(self):
        self.assertEqual(sc.jail_end_round(30, ICEROOT), 240)           # (30 // 24 + 1 + 8) * 24
        self.assertEqual(sc.withheld_until_round(30, ICEROOT), 158)     # 30 + 128
        self.assertEqual(sc.jail_end_round(23, ICEROOT), 216)           # (0 + 1 + 8) * 24

    def test_evidence_table(self):
        def H(h, f, m, salt=0):
            return Header(height=h, producer=bytes(32), mhpf=f, mhp=m, payload_root=bytes([salt]) * 32)
        a = ev.hv_of(H(100, 40, 20))
        got = [ev.contradicting(a, ev.hv_of(H(*x))) for x in
               [(100, 40, 20, 1), (90, 80, 20), (110, 100, 20), (110, 100, 25), (110, 60, 20), (110, 100, 19), (100, 70, 30)]]
        self.assertEqual(got, ["DoubleForge", "DoubleForge", None, None, "OverlappingVotes", "PrevotedDecreased",
                               "OverlappingVotes"])

    def test_sizes(self):
        self.assertEqual(72 * 3561, 256392)
        self.assertEqual(109 * 3561, 388149)
        self.assertEqual(72 * 3529, 254088)
        self.assertEqual(109 * 3529, 384661)
        self.assertEqual(53 * 1952, 103456)
        self.assertEqual(1 + 2 + 249 + 3312 + 2 + 249 + 3312, 7127)
        self.assertEqual(1 + 2 + 217 + 3312 + 2 + 217 + 3312, 7063)


if __name__ == "__main__":
    unittest.main()
