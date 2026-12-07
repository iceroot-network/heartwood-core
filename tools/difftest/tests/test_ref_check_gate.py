"""Tests of the set-change judge of ref_check.py (`judge_round_start`), on plain values.

Run from tools/difftest:   python3 -B -m unittest discover -s tests -p 'test_ref_check_gate.py'

The judge makes the decisions of a round start of an enforced chain again (docs/finality.md section 11) from what the
node's election check read (a ranking, the jailed, the resigned, as small whole numbers standing for validators) and
the reference tally's finalized height at the parent, and compares the node's seated set, set sequence, seated ranks
and recorded change with its own. Every input here is a plain number or list: no key, signature, hash or block.
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "src", "lockstep")))

import ref_check  # noqa: E402
from finality_ref.params import scaled  # noqa: E402

SEATS = 4


def facts(ranking, sequence=0, recorded=None, jailed=(), resigned=()):
    return {"ranking": list(ranking), "jailed": list(jailed), "resigned": list(resigned), "sequence": sequence,
            "recorded": recorded}


class Judge:
    """A reference gate state of four seats and the lines it fails with."""

    def __init__(self, cadence=1, seated=(1, 2, 3, 4)):
        self.params = scaled(SEATS, election_check_rounds=cadence)
        self.gs = ref_check.GateState(seated)
        self.lines = []

    def start(self, rnd, height, finalized, node_facts, node_seated):
        return ref_check.judge_round_start(self.gs, rnd, height, finalized, node_facts, list(node_seated),
                                           self.params, self.lines.append)


class TheRoundStart(unittest.TestCase):
    def test_an_entrant_above_the_lowest_seat_is_recorded_and_takes_effect_once_its_election_block_is_final(self):
        j = Judge()
        # round 2: validator 5 ranks second, 4 last; the opener at height 10 records 4 out, 5 in
        recorded = {"leaving": 4, "entering": 5, "election_height": 10}
        self.assertIsNone(j.start(2, 10, 3, facts([1, 5, 2, 3, 4], recorded=recorded), [1, 2, 3, 4]))
        # round 3: the parent's finalized height 9 is below 10: no effect, and the pending change blocks the check
        self.assertIsNone(j.start(3, 14, 9, facts([1, 5, 2, 3, 4]), [1, 2, 3, 4]))
        # round 4: 10 is final at the parent: the effect, sequence 1, then a check that finds nothing more
        self.assertEqual(j.start(4, 18, 10, facts([1, 5, 2, 3, 4], sequence=1), [1, 5, 2, 3]), (4, 5))
        self.assertEqual(j.lines, [])
        self.assertEqual(j.gs.sequence, 1)
        self.assertEqual(j.gs.changes, [{"election_round": 2, "election_height": 10, "effect_round": 4,
                                         "leaving": 4, "entering": 5}])
        self.assertEqual(j.gs.checks, 3)

    def test_a_node_that_seats_the_entrant_before_its_election_block_is_final_is_named_by_height_and_member(self):
        j = Judge()
        recorded = {"leaving": 4, "entering": 5, "election_height": 10}
        j.start(2, 10, 3, facts([1, 5, 2, 3, 4], recorded=recorded), [1, 2, 3, 4])
        j.start(3, 14, 9, facts([1, 5, 2, 3, 4], sequence=1), [1, 5, 2, 3])
        self.assertEqual(len(j.lines), 2, j.lines)
        self.assertIn("height 14 (round 3): the node seats [5] where the reference seats [4]", j.lines[0])
        self.assertIn("set sequence is 1, the reference counts 0", j.lines[1])

    def test_at_a_cadence_of_two_round_three_runs_no_check(self):
        j = Judge(cadence=2)
        j.start(2, 10, 3, facts([1, 2, 3, 4, 5]), [1, 2, 3, 4])
        self.assertEqual(j.lines, [])
        # 5 now ranks above 4, but round 3 is no check round: a node that records it is wrong
        j.start(3, 14, 9, facts([1, 5, 2, 3, 4], recorded={"leaving": 4, "entering": 5, "election_height": 14}),
                [1, 2, 3, 4])
        self.assertEqual(len(j.lines), 1, j.lines)
        self.assertIn("records {'leaving': 4, 'entering': 5, 'election_height': 14}, the reference records None",
                      j.lines[0])
        # round 4 is: the change is recorded there
        j.lines.clear()
        j.start(4, 18, 12, facts([1, 5, 2, 3, 4], recorded={"leaving": 4, "entering": 5, "election_height": 18}),
                [1, 2, 3, 4])
        self.assertEqual(j.lines, [])
        self.assertEqual(j.gs.checks, 2)

    def test_a_resigned_seated_validator_leaves_first_and_the_best_eligible_without_a_seat_enters(self):
        j = Judge()
        # 2 resigned; 5 ranks last of all and is the only eligible validator without a seat
        recorded = {"leaving": 2, "entering": 5, "election_height": 10}
        j.start(2, 10, 3, facts([1, 2, 3, 4, 5], recorded=recorded, resigned=[2]), [1, 2, 3, 4])
        self.assertEqual(j.lines, [])
        # a node that removes the lowest-ranked active validator instead is reported
        k = Judge()
        k.start(2, 10, 3, facts([1, 2, 3, 4, 5], recorded={"leaving": 4, "entering": 5, "election_height": 10},
                                resigned=[2]), [1, 2, 3, 4])
        self.assertEqual(len(k.lines), 1, k.lines)
        self.assertIn("the reference records {'leaving': 2, 'entering': 5, 'election_height': 10}", k.lines[0])

    def test_the_seated_ranks_are_the_ranking_restricted_to_the_seated_set(self):
        j = Judge()
        j.start(2, 10, 3, facts([2, 1, 3, 4]), [1, 2, 3, 4])
        self.assertEqual(len(j.lines), 1, j.lines)
        self.assertIn("seated rank 1 is 1, the ranking restricted to the seated set says 2", j.lines[0])

    def test_a_ranking_that_leaves_out_a_seated_validator_is_reported(self):
        j = Judge()
        j.start(2, 10, 3, facts([1, 2, 3]), [1, 2, 3, 4])
        self.assertEqual(len(j.lines), 1, j.lines)
        self.assertIn("leaves out the seated [4]", j.lines[0])

    def test_with_nobody_to_enter_a_jailed_seated_validator_keeps_its_seat(self):
        j = Judge()
        j.start(2, 10, 3, facts([1, 2, 3, 4], jailed=[3]), [1, 2, 3, 4])
        self.assertEqual(j.lines, [])
        self.assertEqual(j.gs.changes, [])


class StallParams(unittest.TestCase):
    """The thresholds of the stall rule: the scenario's where it names them, the reference's default where not."""

    def test_a_threshold_left_out_is_the_reference_default(self):
        default = ref_check.REF_PARAMS()
        both = ref_check.stall_params({"alert": None, "pause": None})
        self.assertEqual((both.stall_alert_rounds, both.stall_pause_rounds),
                         (default.stall_alert_rounds, default.stall_pause_rounds))
        named = ref_check.stall_params({"alert": 1, "pause": None})
        self.assertEqual((named.stall_alert_rounds, named.stall_pause_rounds), (1, default.stall_pause_rounds))
        self.assertEqual(ref_check.stall_params({"alert": 1, "pause": 2}).stall_pause_rounds, 2)


if __name__ == "__main__":
    unittest.main()
