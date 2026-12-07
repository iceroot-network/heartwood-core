import unittest

from finality_ref import setchange as sc, worlds
from finality_ref.params import ICEROOT, Params


class IneligibleLeavesFirstTests(unittest.TestCase):
    """The leaving seat of an election check when a seated validator is not eligible: a jailed one leaves first,
    else the ineligible one that is last in the full ranking, else the lowest-ranked (tests/test_setchange_jailed_first.py
    has the order of the jailed and the others)."""
    p = ICEROOT

    def check(self, ranking, seated, jailed, resigned, pending=None, rnd=0):
        eligible = [v for v in ranking if v not in jailed and v not in resigned]
        return sc.election_check(rnd, self.p, ranking, seated, list(jailed), eligible, pending)

    def test_resigned_with_high_votes_leaves_before_the_lowest_ranked(self):
        ranking = list(range(60))
        seated = list(range(50)) + [55, 56, 57]       # 55 to 57 are eligible but far down the ranking
        self.assertEqual(self.check(ranking, seated, [], [1]), (1, 50))
        self.assertEqual(self.check(ranking, seated, [], []), (57, 50))     # nobody resigned: the lowest goes

    def test_two_ineligible_the_lower_in_the_full_ranking_leaves_first_and_the_other_next(self):
        ranking = list(range(60))
        seated = list(range(50)) + [55, 56, 57]
        self.assertEqual(self.check(ranking, seated, [], [3, 7]), (7, 50))
        # after the first change took effect: 7 is out, 50 is in, the other still has to go
        seated2 = [v for v in seated if v != 7] + [50]
        self.assertEqual(self.check(ranking, seated2, [], [3, 7]), (3, 51))
        # and then the lowest-ranked eligible one
        seated3 = [v for v in seated2 if v != 3] + [51]
        self.assertEqual(self.check(ranking, seated3, [], [3, 7]), (57, 52))

    def test_no_ineligible_the_lowest_ranked_leaves_as_before(self):
        ranking = list(range(60))
        seated = list(range(50)) + [55, 56, 57]
        self.assertEqual(self.check(ranking, seated, [], []), (57, 50))

    def test_no_ineligible_and_nobody_to_enter(self):
        ranking = list(range(53))
        self.assertIsNone(self.check(ranking, list(range(53)), [], []))

    def test_ineligible_seated_but_no_eligible_candidate_records_nothing(self):
        ranking = list(range(54))
        seated = list(range(53))
        eligible = [v for v in ranking if v not in (2, 53)]                    # 53 is resigned as well
        self.assertIsNone(sc.election_check(0, self.p, ranking, seated, [], eligible, None))

    def test_jailed_and_resigned_together_the_jailed_one_leaves_first_whatever_its_rank(self):
        ranking = list(range(60))
        seated = list(range(53))
        self.assertEqual(self.check(ranking, seated, [10], [20]), (10, 53))    # resigned is lower: the jailed one still goes
        self.assertEqual(self.check(ranking, seated, [30], [20]), (30, 53))    # jailed is lower

    def test_who_enters_is_the_best_ranked_eligible_outside_the_set(self):
        ranking = [60] + list(range(60))                                       # 60 is the highest, unseated
        seated = list(range(1, 54))
        self.assertEqual(self.check(ranking, seated, [], [5]), (5, 60))
        ranking2 = list(range(60))
        seated2 = list(range(53))
        self.assertEqual(self.check(ranking2, seated2, [], [5]), (5, 53))
        # an ineligible validator outside the set never enters
        self.assertEqual(self.check(ranking2, seated2, [], [5, 53]), (5, 54))

    def test_one_seat_per_change_and_none_while_pending(self):
        ranking = list(range(60))
        seated = list(range(53))
        res = self.check(ranking, seated, [], [3, 7, 9])
        self.assertEqual(len(res), 2)
        self.assertIsNone(self.check(ranking, seated, [], [3], pending=sc.Pending(1, 2, 3)))

    def test_a_validator_outside_the_ranking_counts_as_last(self):
        ranking = list(range(60))
        seated = list(range(52)) + [99]               # 99 is not registered: not eligible, last
        self.assertEqual(self.check(ranking, seated, [], []), (99, 52))

    def test_world_resignation_frees_the_seat_at_the_next_check_whatever_the_votes(self):
        p = Params(election_check_rounds=1)
        ranking = list(range(60))
        rounds = [{} for _ in range(8)]
        # the top-ranked seated validator resigns while three seated validators sink to the bottom
        rounds[1] = {"resign": [0], "ranking": [0] + list(range(1, 50)) + list(range(53, 60)) + [50, 51, 52]}
        log = worlds.run_world(p, ranking, rounds)["log"]
        elections = [e for e in log if e[0] == "election"]
        self.assertEqual(elections[0][1], 1)           # the first check after the resignation
        self.assertEqual(elections[0][3:], [0, 53])    # the resigned validator leaves, not the lowest-ranked (52)


if __name__ == "__main__":
    unittest.main()
