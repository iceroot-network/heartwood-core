"""The fork choice comparison in its two forms (docs/finality.md section 7): where finality is enforced and where it is not.

`NotEnforced` skips the step on max_height_prevoted: a greater height, then the receipt rule, no block id,
the current tip stays on a full tie. Step 1 (the branch must contain the protected block) applies in both."""
import hashlib
import itertools
import json
import os
import unittest

from finality_ref import forkchoice as fc, vectors_mode as vm, vectors_rules as vrl
from finality_ref.vectors import rec

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(HERE, "..", "vectors", "vf3.jsonl")
EARLIER_RECORDS = 952
# vf3.jsonl before the mode records were appended: its length and SHA-256 (the manifest's entry of that file)
EARLIER_BYTES = 4937662
EARLIER_SHA256 = "2c8a0e156c60c91f62febda5ac03dbb34f6e99ebcf518c6f4eeeea2a8aea2780"
KEEP, TAKE, REFUSE = fc.KEEP, fc.TAKE, fc.REFUSE


def tv(mhp, height, received=True, contains=True):
    return fc.TipView(mhp, height, received, contains)


def views():
    return [tv(m, h, r, c) for m in range(3) for h in range(1, 4) for r in (False, True) for c in (True, False)]


class Modes(unittest.TestCase):
    def test_the_enforced_form_is_prefer(self):
        for a, b in itertools.product(views(), repeat=2):
            self.assertEqual(fc.prefer_in(fc.ENFORCED, a, b), fc.prefer(a, b))

    def test_not_enforced_does_not_read_the_prevoted_height(self):
        # a candidate with a larger prevoted height and a lower height does not win; one with a smaller
        # prevoted height and a greater height does
        self.assertEqual(fc.prefer_in(fc.ENFORCED, tv(1, 5), tv(3, 4)), TAKE)
        self.assertEqual(fc.prefer_in(fc.NOT_ENFORCED, tv(1, 5), tv(3, 4)), KEEP)
        self.assertEqual(fc.prefer_in(fc.ENFORCED, tv(3, 4), tv(1, 5)), KEEP)
        self.assertEqual(fc.prefer_in(fc.NOT_ENFORCED, tv(3, 4), tv(1, 5)), TAKE)

    def test_not_enforced_is_the_enforced_form_with_equal_prevoted_heights(self):
        for a, b in itertools.product(views(), repeat=2):
            za, zb = tv(0, a.height, a.received_in_slot, a.contains_finalized), tv(0, b.height, b.received_in_slot, b.contains_finalized)
            self.assertEqual(fc.prefer_in(fc.NOT_ENFORCED, a, b), fc.prefer(za, zb))

    def test_a_full_tie_keeps_the_current_tip_in_each_form_and_the_receipt_rule_decides_only_that_tie(self):
        for mode in fc.MODES:
            for cur, cand in itertools.product((False, True), repeat=2):
                want = TAKE if (not cur and cand) else KEEP
                self.assertEqual(fc.prefer_in(mode, tv(2, 3, cur), tv(2, 3, cand)), want, (mode, cur, cand))
        # not enforced: different prevoted heights at one height is a tie
        for cur, cand in itertools.product((False, True), repeat=2):
            want = TAKE if (not cur and cand) else KEEP
            self.assertEqual(fc.prefer_in(fc.NOT_ENFORCED, tv(1, 3, cur), tv(2, 3, cand)), want)
            self.assertEqual(fc.prefer_in(fc.NOT_ENFORCED, tv(2, 3, cur), tv(1, 3, cand)), want)

    def test_a_branch_without_the_protected_block_is_refused_in_each_form(self):
        for mode in fc.MODES:
            self.assertEqual(fc.prefer_in(mode, tv(0, 1), tv(9, 9, True, False)), REFUSE)

    def test_the_comparison_is_antisymmetric_in_each_form(self):
        for mode in fc.MODES:
            for a, b in itertools.product(views(), repeat=2):
                if not (a.contains_finalized and b.contains_finalized):
                    continue
                self.assertFalse(fc.prefer_in(mode, a, b) == TAKE and fc.prefer_in(mode, b, a) == TAKE, (mode, a, b))

    def test_an_unknown_mode_is_refused(self):
        with self.assertRaises(ValueError):
            fc.prefer_in("enforced", tv(0, 1), tv(0, 1))


class Vectors(unittest.TestCase):
    def lines(self):
        with open(VEC, "rb") as f:
            return f.read().splitlines()

    def mode_lines(self):
        """The mode records: the ones after the earlier records and before the finality-rules section's."""
        return self.lines()[EARLIER_RECORDS:EARLIER_RECORDS + len(vm.gen_f3_modes(rec))]

    def test_the_file_begins_with_the_earlier_records_byte_for_byte(self):
        with open(VEC, "rb") as f:
            head = f.read()[:EARLIER_BYTES]
        self.assertEqual(hashlib.sha256(head).hexdigest(), EARLIER_SHA256)
        self.assertEqual(head.count(b"\n"), EARLIER_RECORDS)

    def test_the_mode_records_follow_every_earlier_record(self):
        lines = self.lines()
        # the records of the finality-rules section come after them (tests/test_rulesrecord.py), and after
        # those the 35 records of the recovery record's tally part of form 2 (tests/test_recovery_vectors.py)
        modes = lines[EARLIER_RECORDS:EARLIER_RECORDS + len(vm.gen_f3_modes(rec))]
        self.assertEqual(len(lines), EARLIER_RECORDS + len(modes) + len(vrl.gen_all()) + 37)
        for line in lines[:EARLIER_RECORDS]:
            self.assertNotIn(b'"mode"', line)
        for line in modes:
            r = json.loads(line)
            self.assertEqual((r["class"], r["op"]), ("V-F3", "fork_choice"))
            self.assertIn(r["input"]["mode"], fc.MODES)

    def test_each_mode_has_hand_written_cases_ties_refusals_and_random_ones(self):
        records = [json.loads(l) for l in self.mode_lines()]
        for mode in fc.MODES:
            mine = [r for r in records if r["input"]["mode"] == mode]
            self.assertGreater(len(mine), 100)
            verdicts = {r["output"]["verdict"] for r in mine}
            self.assertEqual(verdicts, {KEEP, TAKE, REFUSE})
            ties = [r for r in mine if r["input"]["current"]["height"] == r["input"]["candidate"]["height"]
                    and (mode == fc.NOT_ENFORCED or r["input"]["current"]["max_height_prevoted"] == r["input"]["candidate"]["max_height_prevoted"])
                    and r["input"]["candidate"]["contains_finalized"]]
            self.assertGreaterEqual(len(ties), 4)
        # the two forms differ on some record
        differs = [r for r in records if r["input"]["mode"] == fc.NOT_ENFORCED
                   and fc.prefer_in(fc.ENFORCED, fc.TipView(**r["input"]["current"]), fc.TipView(**r["input"]["candidate"]))
                   != r["output"]["verdict"]]
        self.assertGreater(len(differs), 10)

    def test_the_stored_verdicts_are_the_references(self):
        for line in self.mode_lines():
            r = json.loads(line)
            i = r["input"]
            self.assertEqual(fc.prefer_in(i["mode"], fc.TipView(**i["current"]), fc.TipView(**i["candidate"])),
                             r["output"]["verdict"])

    def test_the_note_of_the_record_with_a_greater_height_and_a_smaller_prevoted_height_says_who_wins(self):
        # the candidate has the greater height and the smaller prevoted height; it loses where finality is
        # enforced and wins where it is not
        notes = {"a greater height with a smaller prevoted height loses where finality is enforced": KEEP,
                 "a greater height wins where finality is not enforced": TAKE}
        seen = set()
        for line in self.mode_lines():
            r = json.loads(line)
            if r["note"] in notes:
                i = r["input"]
                self.assertGreater(i["candidate"]["height"], i["current"]["height"])
                self.assertLess(i["candidate"]["max_height_prevoted"], i["current"]["max_height_prevoted"])
                self.assertEqual(r["output"]["verdict"], notes[r["note"]])
                seen.add(r["note"])
        self.assertEqual(seen, set(notes))


if __name__ == "__main__":
    unittest.main()
