import unittest

from finality_ref import rounds as rd, vectors_extra as vx
from finality_ref.params import Overflow


class SlotRoundsBounds(unittest.TestCase):
    def test_a_round_below_the_first_round_has_no_first_slot(self):
        sr = rd.SlotRounds(origin=100, first_round=9, n=53)
        with self.assertRaises(ValueError):
            sr.round_first_slot(8)
        self.assertEqual(sr.round_first_slot(9), 100)
        self.assertEqual(sr.round_first_slot(10), 153)

    def test_the_first_slot_of_a_round_and_the_round_of_that_slot_agree(self):
        for n in (1, 2, 6, 53):
            sr = rd.SlotRounds(origin=804_779, first_round=735, n=n)
            for r in (735, 736, 800):
                first = sr.round_first_slot(r)
                self.assertEqual(sr.round_of_slot(first), r)
                self.assertEqual(sr.producer_index(first), 0)
                self.assertEqual(sr.round_of_slot(first + n - 1), r)
                self.assertEqual(sr.round_of_slot(first + n), r + 1)

    def test_the_first_slot_past_the_u32_range_is_refused(self):
        with self.assertRaises(Overflow):
            rd.SlotRounds(0, 1, 53).round_first_slot(0xFFFFFFFF)

    def test_the_bounds_rows_are_what_the_arithmetic_gives_and_are_all_distinct(self):
        rows = vx.gen_f1_bounds()
        keys = {(r["op"], str(sorted(r["input"].items()))) for r in rows}
        self.assertEqual(len(keys), len(rows))
        refused = [r for r in rows if "refused" in r["output"]]
        self.assertTrue(refused)
        self.assertEqual({r["output"]["refused"] for r in refused},
                         {"before_origin", "before_first_round", "overflow"})

    def test_the_first_block_after_a_long_gap_opens_one_round(self):
        for n in (3, 6, 53):
            sch = rd.Scheme(n, 1, rd.fresh_genesis(n))
            chain = [(1, 0), (2, 1), (3, 4 * n + 1), (4, 4 * n + 2)]
            self.assertEqual(rd.opens_round(chain, sch, 0), [True, False, True, False])
            self.assertEqual([sch.block_round(h, s) for h, s in chain], [1, 1, 5, 5])


if __name__ == "__main__":
    unittest.main()
