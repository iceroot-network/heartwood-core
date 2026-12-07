"""The round of the accused's last penalty (rule EVR-10 of docs/spec/operations.md section 7.14).

An EVIDENCE is refused with `evidence_already_penalized` when no header's round is above the round of the
block that recorded the last EVIDENCE against the accused; with none recorded there is no bound. The round
is kept after the jail and withheld periods end. The records of the op `already_penalized` are appended
after every other record of V-F5, which stay byte for byte as they were.
"""
import json
import os
import unittest

from finality_ref import setchange as sc, vectors
from finality_ref.params import ICEROOT, Overflow, Params, U32_MAX

HERE = os.path.dirname(os.path.abspath(__file__))
VF5 = os.path.join(HERE, "..", "vectors", "vf5.jsonl")


class Rule(unittest.TestCase):
    def test_no_penalty_recorded_is_no_bound(self):
        for rounds in ((1, 1), (1, 2), (5, 9), (U32_MAX, U32_MAX)):
            self.assertFalse(sc.evidence_already_penalized(rounds, None), rounds)

    def test_a_header_in_a_round_above_the_last_penalty_is_enough(self):
        self.assertFalse(sc.evidence_already_penalized((4, 6), 5))
        self.assertFalse(sc.evidence_already_penalized((6, 6), 5))
        self.assertFalse(sc.evidence_already_penalized((6, 4), 5))   # the order of the two is not read

    def test_no_header_above_the_last_penalty_is_refused(self):
        self.assertTrue(sc.evidence_already_penalized((5, 5), 5))    # the round itself is not above it
        self.assertTrue(sc.evidence_already_penalized((4, 5), 5))
        self.assertTrue(sc.evidence_already_penalized((3, 4), 5))
        self.assertTrue(sc.evidence_already_penalized((1, 1), 5))

    def test_the_limits_of_a_u32_round(self):
        self.assertTrue(sc.evidence_already_penalized((U32_MAX, U32_MAX), U32_MAX))
        self.assertFalse(sc.evidence_already_penalized((U32_MAX, 1), U32_MAX - 1))

    def test_a_round_outside_a_u32_is_an_overflow(self):
        with self.assertRaises(Overflow):
            sc.evidence_already_penalized((U32_MAX + 1, 1), 5)
        with self.assertRaises(Overflow):
            sc.evidence_already_penalized((1, 1), U32_MAX + 1)


class Records(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(VF5) as f:
            cls.all = [json.loads(line) for line in f]
        cls.new = [(i, r) for i, r in enumerate(cls.all) if r["op"] == "already_penalized"]

    def test_the_records_exist_and_come_after_every_other_earlier_record(self):
        # only the first-election worlds (vectors.gen_f5_first_election), appended later, follow them
        self.assertGreaterEqual(len(self.new), 40)
        first = self.new[0][0]
        after = len(vectors.gen_f5_first_election())
        self.assertEqual([i for i, _ in self.new], list(range(first, len(self.all) - after)))
        self.assertTrue(all(r["op"] != "already_penalized" for r in self.all[:first]))
        self.assertTrue(all(r["op"] == "set_world" for r in self.all[len(self.all) - after:]))

    def test_every_record_equals_the_rule(self):
        for _, r in self.new:
            i = r["input"]
            want = sc.evidence_already_penalized(tuple(i["header_rounds"]), i["last_penalty_round"])
            self.assertEqual(r["output"]["already_penalized"], want, r["note"])

    def test_the_round_is_kept_after_the_periods_end(self):
        seen = False
        for _, r in self.new:
            i, o = r["input"], r["output"]
            if "probe_round" not in i:
                continue
            p = Params(election_check_rounds=i["params"]["election_check_rounds"],
                       jail_election_checks=i["params"]["jail_election_checks"],
                       withheld_rounds=i["params"]["withheld_rounds"])
            ended = i["probe_round"] >= max(sc.jail_end_round(i["last_penalty_round"], p),
                                            sc.withheld_until_round(i["last_penalty_round"], p))
            self.assertEqual(o["periods_ended"], ended, r["note"])
            if ended and o["already_penalized"]:
                seen = True
        self.assertTrue(seen, "a record shows a refusal after both periods ended")

    def test_the_cases_name_each_side_of_every_bound(self):
        got = {(tuple(r["input"]["header_rounds"]), r["input"]["last_penalty_round"] is None,
                None if r["input"]["last_penalty_round"] is None
                else max(r["input"]["header_rounds"]) - r["input"]["last_penalty_round"])
               for _, r in self.new}
        for delta in (-1, 0, 1):
            self.assertTrue(any(g[2] == delta for g in got), delta)
        self.assertTrue(any(g[1] for g in got), "no penalty recorded")

    def test_generation_is_deterministic(self):
        self.assertEqual(vectors.gen_f5_already_penalized(), vectors.gen_f5_already_penalized())

    def test_the_generator_comes_after_every_earlier_v_f5_generator(self):
        everything = vectors.GENERATORS["V-F5"]()
        tail = vectors.gen_f5_already_penalized()
        later = vectors.gen_f5_first_election()
        self.assertEqual(everything[-len(later):], later)
        everything = everything[:-len(later)]
        self.assertEqual(everything[-len(tail):], tail)
        self.assertTrue(all(r["op"] != "already_penalized" for r in everything[:-len(tail)]))


if __name__ == "__main__":
    unittest.main()
