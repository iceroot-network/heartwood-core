import unittest

from finality_ref import reliability as rl, rounds as rd, signingrecord as sr, vectors_extra as vx
from finality_ref.rng import Rng


class Reliability(unittest.TestCase):
    def test_one_slot_per_validator_in_every_complete_round_after_the_activation(self):
        for rec in vx.gen_f1_reliability(24):
            rounds = rec["output"]["assigned_per_round"]
            self.assertTrue(rounds or rec["input"]["n"] > 0)
            for _, counts in rounds:
                self.assertEqual(counts, [1] * rec["input"]["n"], rec["input"])

    def test_the_figure_is_the_floor_and_absent_without_slots(self):
        self.assertEqual(rl.reliability_ppm(2, 1), 666666)
        self.assertIsNone(rl.reliability_ppm(0, 0))
        self.assertEqual(rl.reliability_ppm(5, 0), 1000000)

    def test_before_the_activation_an_empty_slot_follows_the_order_of_the_later_blocks_round(self):
        n = 3
        sch = rd.Scheme(n, None, None)
        blocks = [(1, 0, 0), (2, 1, 1), (3, 4, 2)]        # slots 2 and 3 are empty
        missed = rl.missed_slots(blocks, sch)
        self.assertEqual([(s, r) for s, _, r in missed], [(2, 1), (3, 1)])
        self.assertEqual([v for _, v, _ in missed], [rl.order_of_round(1, n)[2], rl.order_of_round(1, n)[0]])


class Record(unittest.TestCase):
    def test_encode_decode_round_trip(self):
        rec = [r for r in vx.gen_f7_records() if r["op"] == "record_check" and r["output"]["ok"]][0]["input"]["record"]
        self.assertEqual(sr.decode(sr.encode(rec)), rec)

    def test_text_that_is_not_a_record_is_refused(self):
        for data in (b"", b"{", b"[]", b"\xff\xfe"):
            with self.assertRaises(sr.RecordError):
                sr.decode(data)

    def test_confirmation_keeps_the_block_and_raises_the_bound(self):
        rec = [r for r in vx.gen_f7_records() if r["op"] == "record_check" and r["output"]["ok"]][0]["input"]["record"]
        c = sr.confirm(rec, own_latest=90, tip=120, expected_mhp=95, at_height=121)
        self.assertEqual((c["maxHeightPreviouslyForged"], c["maxHeightPrevoted"], c["confirmedAt"]), (120, 95, 121))
        self.assertEqual((c["blockId"], c["bytes"], c["slot"]), (rec["blockId"], rec["bytes"], rec["slot"]))

    def test_conversion_refuses_two_blocks_for_one_slot_and_lists_unseated_keys(self):
        outs = {r["note"].split(":")[0]: r["output"] for r in vx.gen_f7_records() if r["op"] == "convert_format_2"}
        self.assertEqual(outs["two_blocks_for_one_slot"], {"refused": "two_blocks_for_one_slot"})
        self.assertEqual(len(outs["a_key_without_a_seat_is_listed"]["skipped"]), 1)
        self.assertEqual(len(outs["a_key_without_a_seat_is_listed"]["records"]), 1)
        self.assertEqual(outs["marker_of_another_network"], {"refused": "marker_network"})


if __name__ == "__main__":
    unittest.main()
