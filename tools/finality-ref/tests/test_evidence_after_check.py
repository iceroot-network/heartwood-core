"""A world round's evidence applies after that round's election check.

Evidence recorded in a block of round r cannot be seen by the check that opens round r: the check reads the
completed state of the parent block (docs/finality.md sections 9.3 and 11). The accused is not eligible at
the next election check after round r, and at the J - 1 checks that follow it: J checks in all, whether or
not round r is itself a check round. Rankings, resignations and revokes listed at world round r are state
that round r's check reads. The bounds of the jail are computed from the number of round r."""
import json
import os
import unittest

from finality_ref import setchange as sc, worlds
from finality_ref.params import Params, scaled

RANKING = list(range(5))
SEATED_LAST = 3          # seated, ranked last of the four seats
ENTRANT = 4              # best-ranked outside the set


def elections(log):
    return [e for e in log if e[0] == "election"]


def world_for(k, j, revoke_check, evidence_check=2, extra_rounds=4):
    """Cadence k, jail of j checks. The validator ENTRANT is resigned from the start and revoked at the check
    number `revoke_check` (round revoke_check * k); evidence against SEATED_LAST is listed at the check number
    `evidence_check` (round evidence_check * k, a check round). While ENTRANT is resigned nobody can enter in
    the place of a jailed seated validator."""
    p = scaled(4, election_check_rounds=k, jail_election_checks=j)
    n = (max(revoke_check, evidence_check) + j + extra_rounds) * k
    rounds = [{} for _ in range(n)]
    rounds[0]["resign"] = [ENTRANT]
    rounds[revoke_check * k - 1]["revoke"] = [ENTRANT]
    rounds[evidence_check * k - 1].setdefault("jail", []).append(SEATED_LAST)
    return p, worlds.run_world(p, RANKING, rounds)["log"]


class EvidenceAfterCheck(unittest.TestCase):
    def test_the_check_of_the_evidence_round_does_not_see_it(self):
        # cadence 1: evidence in round 2, an entrant available in round 2: the accused is still seated and
        # eligible at round 2's check, so nothing changes there; the change is at round 3
        p, log = world_for(1, 2, revoke_check=2)
        el = elections(log)
        self.assertEqual([e[1] for e in el][:1], [2])               # round 3 is world index 2, not index 1
        self.assertEqual(el[0][3:], [SEATED_LAST, ENTRANT])
        self.assertEqual([e for e in log if e[0] == "jailed"][0][1], 1)

    def test_the_accused_is_not_eligible_for_exactly_j_checks(self):
        for k in (1, 2, 3):
            for j in (1, 2, 3):
                m = 2
                for c in range(m, m + j + 2):
                    with self.subTest(cadence=k, checks=j, entrant_free_from_check=c):
                        _, log = world_for(k, j, revoke_check=c, evidence_check=m)
                        el = elections(log)
                        first = max(c, m + 1)                        # the first check that can see the jail
                        # The J checks are m+1 .. m+j. A seated accused found guilty in its seat must leave
                        # (section 9.3) also once its jail is over: it leaves at the first check with an entrant.
                        self.assertEqual(el[0][1], first * k - 1)
                        self.assertEqual(el[0][3:], [SEATED_LAST, ENTRANT])
                        if first > m + j:                            # the jail is over: back by its rank later
                            self.assertEqual(el[1][3:], [ENTRANT, SEATED_LAST])

    def test_the_bounds_are_computed_from_the_evidence_round(self):
        p, log = world_for(3, 2, revoke_check=2, evidence_check=2)
        jailed = [e for e in log if e[0] == "jailed"][0]
        self.assertEqual(jailed, ["jailed", 5, SEATED_LAST,
                                  sc.jail_end_round(6, p) - 1, sc.withheld_until_round(6, p) - 1])

    def test_an_accused_entrant_enters_at_the_check_that_does_not_see_the_evidence(self):
        p = scaled(4, election_check_rounds=1, jail_election_checks=2)
        rounds = [{"resign": [SEATED_LAST]}, {"jail": [ENTRANT]}] + [{} for _ in range(3)]
        log = worlds.run_world(p, RANKING, rounds)["log"]
        self.assertEqual([(e[0], e[1]) for e in log][:2], [("jailed", 1), ("election", 1)])
        self.assertEqual(log[1][3:], [SEATED_LAST, ENTRANT])        # the check does not see the evidence

    def test_evidence_in_a_round_that_is_not_a_check_round_is_read_by_the_next_check(self):
        # cadence 3: round 4 is not a check round; the check of round 6 (world index 5) reads the jail
        p = scaled(4, election_check_rounds=3, jail_election_checks=2)
        rounds = [{"resign": [ENTRANT]}] + [{} for _ in range(2)] + [{"jail": [SEATED_LAST], "revoke": [ENTRANT]}] \
            + [{} for _ in range(4)]
        log = worlds.run_world(p, RANKING, rounds)["log"]
        self.assertEqual([e[1] for e in elections(log)][:1], [5])
        self.assertEqual(elections(log)[0][3:], [SEATED_LAST, ENTRANT])

    def test_rankings_resignations_and_revokes_of_round_r_are_read_by_round_rs_check(self):
        p = scaled(4, election_check_rounds=1, jail_election_checks=2)
        rounds = [{}, {"resign": [SEATED_LAST]}, {}, {}]
        el = elections(worlds.run_world(p, RANKING, rounds)["log"])
        self.assertEqual([e[1] for e in el][:1], [1])
        rounds = [{}, {"ranking": [4, 0, 1, 2, 3]}, {}, {}]
        el = elections(worlds.run_world(p, RANKING, rounds)["log"])
        self.assertEqual([(e[1], e[3:]) for e in el][:1], [(1, [SEATED_LAST, ENTRANT])])

    def test_evidence_in_a_round_with_no_opening_block_still_jails(self):
        p = scaled(4, election_check_rounds=1, jail_election_checks=2)
        rounds = [{}, {"jail": [0], "offline": [0, 1, 2, 3]}, {}, {}]
        log = worlds.run_world(p, RANKING, rounds)["log"]
        self.assertEqual(log[0][:3], ["jailed", 1, 0])
        # the effect: the entrant (free, outside the set) takes the accused one's seat at the next check; with
        # the evidence dropped nobody would be jailed and no election would be recorded
        el = elections(log)
        self.assertEqual([(e[1], e[3:]) for e in el][:1], [(2, [0, ENTRANT])])

    def test_the_log_lists_a_rounds_evidence_before_its_effect_and_election_entries(self):
        p = scaled(4, election_check_rounds=1, jail_election_checks=2)
        rounds = [{"resign": [SEATED_LAST]}, {"jail": [0]}, {}, {}]
        log = worlds.run_world(p, RANKING, rounds)["log"]
        self.assertEqual([e[0] for e in log if e[1] == 1], ["jailed", "election"])


class StoredLeaverNotes(unittest.TestCase):
    """The note of a stored set_world record names who leaves and when; the stored log must say the same."""

    def test_the_note_of_two_pieces_of_evidence_and_a_resignation_names_the_stored_elections(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vectors", "vf5.jsonl")
        with open(path) as f:
            recs = [json.loads(line) for line in f]
        hits = [r for r in recs if r["note"].startswith("two pieces of evidence and a resignation")]
        self.assertEqual(len(hits), 1)
        out = hits[0]["output"]
        # the resigned validator 3 leaves at the first check, the lower-ranked jailed one (1) at the next, and
        # the other jailed one (0) stays: nobody outside the set is eligible to take its seat
        self.assertEqual([(e[1], e[3], e[4]) for e in out["log"] if e[0] == "election"], [(1, 3, 4), (3, 1, 5)])
        self.assertIn(0, out["final_seated"])
        self.assertNotIn(1, out["final_seated"])
        self.assertNotIn(3, out["final_seated"])


if __name__ == "__main__":
    unittest.main()
