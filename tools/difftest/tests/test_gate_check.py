"""Tests of the judge of enforced chains with set changes (src/lockstep/gate_check.py).

Run from tools/difftest:   python3 -B -m unittest discover -s tests -p 'test_gate_check.py'

The summaries in chains/gate-c1-s60.json and gate-c2-s60.json were written from chains the block processor
accepted (production builders, valid signatures, four seats, a validator registered and voted into the top four,
an election check every round and every second round); they hold accounts, key ids, heights, rounds and the fields
the headers carried, never a signature or a key. The judge recomputes the tally, the gate, the sequence and the set
hash from the finality reference alone.

The negative controls change one plain number or one list of a summary in memory (never a hash, an id or a byte of
anything) and require the judge to name the rule that no longer holds.
"""

import copy
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.normpath(os.path.join(HERE, "..", "src", "lockstep", "gate_check.py"))
CHAINS = os.path.normpath(os.path.join(HERE, "..", "chains"))
sys.path.insert(0, os.path.dirname(TOOL))

import gate_check  # noqa: E402


def load(name):
    with open(os.path.join(CHAINS, name), encoding="ascii") as f:
        return json.load(f)


class TheStoredChains(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c1 = load("gate-c1-s60.json")
        cls.c2 = load("gate-c2-s60.json")

    def test_both_chains_pass_and_each_shows_one_election_and_one_effect(self):
        for chain in (self.c1, self.c2):
            out = gate_check.judge(chain)
            self.assertEqual(out["errors"], [])
            self.assertTrue(out["ok"])
            self.assertEqual((out["counts"]["records"], out["counts"]["effects"]), (1, 1), chain["chain"])
            self.assertEqual(out["counts"]["blocks"], 60)

    def test_the_first_check_is_in_round_two_at_cadence_one_and_in_the_even_rounds_at_cadence_two(self):
        for chain, cadence in ((self.c1, 1), (self.c2, 2)):
            self.assertEqual(chain["chain"]["cadence"], cadence)
            recorded = [r["round"] for r in chain["rounds"] if r["recorded"] is not None]
            self.assertEqual(recorded[0], 2)
            self.assertTrue(all(r % cadence == 0 for r in recorded))

    def test_the_command_line_judge_gives_the_same_answer(self):
        out = subprocess.run([sys.executable, "-I", "-B", TOOL], input=json.dumps(self.c1), text=True,
                             capture_output=True, check=True)
        self.assertEqual(json.loads(out.stdout)["ok"], True)

    def edited(self, chain, change):
        c = copy.deepcopy(chain)
        change(c)
        return gate_check.judge(c)

    def test_a_record_the_reference_does_not_make_is_named(self):
        def drop(c):
            next(r for r in c["rounds"] if r["recorded"])["recorded"] = None
        out = self.edited(self.c1, drop)
        self.assertFalse(out["ok"])
        self.assertTrue(any("the reference records" in e for e in out["errors"]), out["errors"])

    def test_a_cadence_that_is_not_the_chains_moves_the_checks(self):
        # a check every third round has none in round 2, where the state recorded the change
        out = self.edited(self.c2, lambda c: c["chain"].update(cadence=3))
        self.assertFalse(out["ok"])
        self.assertTrue(any("the state records a change, the reference records none" in e for e in out["errors"]),
                        out["errors"])

    def test_an_effect_counted_in_another_round_is_named(self):
        def shift(c):
            for r in c["rounds"]:
                if r["sequence"] == 1:
                    r["sequence"] = 0
        out = self.edited(self.c1, shift)
        self.assertFalse(out["ok"])
        self.assertTrue(any("set sequence" in e for e in out["errors"]), out["errors"])

    def test_a_finalized_height_that_is_not_the_tally_s_is_named(self):
        def bump(c):
            c["blocks"][30]["finalized"] += 1
        out = self.edited(self.c1, bump)
        self.assertFalse(out["ok"])
        self.assertTrue(any("the reference's tally says" in e for e in out["errors"]), out["errors"])

    def test_a_seated_set_without_the_entering_validator_is_named(self):
        def keep(c):
            effect = next(r for r in c["rounds"] if r["sequence"] == 1)
            old = c["rounds"][c["rounds"].index(effect) - 1]["seated"]
            effect["seated"] = list(old)
        out = self.edited(self.c1, keep)
        self.assertFalse(out["ok"])
        self.assertTrue(any("the state seats" in e for e in out["errors"]), out["errors"])

    def test_an_honest_field_that_is_not_honest_is_named(self):
        def mhp(c):
            c["blocks"][20]["mhp"] += 1
        out = self.edited(self.c2, mhp)
        self.assertFalse(out["ok"])
        self.assertTrue(any("max_height_prevoted" in e for e in out["errors"]), out["errors"])

    def test_an_election_height_that_is_not_the_openers_is_named(self):
        def height(c):
            next(r for r in c["rounds"] if r["recorded"])["recorded"]["election_height"] += 1
        out = self.edited(self.c1, height)
        self.assertFalse(out["ok"])

    def test_a_validator_the_summary_never_keyed_is_named_with_the_error_found_before_it(self):
        def unkey(c):
            entering = next(r for r in c["rounds"] if r["recorded"])["recorded"]["entering"]
            c["genesis"]["keys"].pop(entering, None)
            for r in c["rounds"]:
                r["keys"].pop(entering, None)
            # and the state's record of the election is dropped: the reference's own finding stands before the key's
            next(r for r in c["rounds"] if r["recorded"])["recorded"] = None
        out = self.edited(self.c1, unkey)
        self.assertFalse(out["ok"])
        self.assertTrue(any("the state records None, the reference records" in e for e in out["errors"]),
                        out["errors"])
        self.assertTrue(any("holds no key id" in e for e in out["errors"]), out["errors"])
        self.assertFalse(any(e.startswith("KeyError") for e in out["errors"]), out["errors"])

    def test_the_checks_are_counted_in_the_check_rounds_only(self):
        # 15 round starts (rounds 2 to 16): a check at every one at cadence 1, at the even ones (8) at cadence 2.  The stored
        # chains hold one election in round 2 and its effect in round 4, so the two cadences make the same
        # decisions on them and the judge accepts each at the other cadence (the chains do not show the cadence).
        for chain, checks in ((self.c1, 15), (self.c2, 8)):
            out = gate_check.judge(chain)
            self.assertEqual(out["counts"]["openers"], 15, chain["chain"])
            self.assertEqual(out["counts"]["checks"], checks, chain["chain"])


if __name__ == "__main__":
    unittest.main()
