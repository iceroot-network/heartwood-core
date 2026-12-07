"""The leaving seat when a jailed and another not eligible seated validator are at the same election check:
a jailed seated validator leaves first (the lowest-ranked of them in the ranking of every registered
validator); only without one does any other not eligible seated validator leave (the last of them in that
ranking); only without one does the lowest-ranked seated validator outside the top eligible leave."""
import unittest

from finality_ref import setchange as sc, worlds
from finality_ref.params import Params


class JailedLeavesFirst(unittest.TestCase):
    p = Params(election_check_rounds=1)
    ranking = list(range(60))
    seated = list(range(50)) + [55, 56, 57]

    def check(self, jailed, resigned, ranking=None, seated=None):
        ranking = self.ranking if ranking is None else ranking
        seated = self.seated if seated is None else seated
        eligible = [v for v in ranking if v not in jailed and v not in resigned]
        return sc.election_check(0, self.p, ranking, seated, [v for v in jailed if v in seated], eligible, None)

    def test_a_jailed_validator_at_a_high_rank_leaves_before_a_resigned_one_at_a_low_rank(self):
        self.assertEqual(self.check([3], [57]), (3, 50))
        self.assertEqual(self.check([3], [56]), (3, 50))

    def test_a_jailed_validator_at_a_low_rank_leaves_before_a_resigned_one_at_a_high_rank(self):
        self.assertEqual(self.check([57], [3]), (57, 50))

    def test_of_several_jailed_validators_the_lowest_ranked_leaves_whatever_is_resigned(self):
        self.assertEqual(self.check([3, 20], [30]), (20, 50))
        self.assertEqual(self.check([3, 20], [57]), (20, 50))
        self.assertEqual(self.check([20, 3], []), (20, 50))

    def test_without_a_jailed_validator_the_last_of_the_resigned_ones_leaves_as_before(self):
        self.assertEqual(self.check([], [3, 7]), (7, 50))
        self.assertEqual(self.check([], [1]), (1, 50))
        self.assertEqual(self.check([], []), (57, 50))        # nobody ineligible: the lowest-ranked leaves

    def test_the_resigned_one_leaves_at_a_later_check_when_the_jailed_one_is_gone(self):
        first = self.check([3], [57])
        seated2 = [v for v in self.seated if v != first[0]] + [first[1]]
        self.assertEqual(self.check([3], [57], seated=seated2), (57, 51))

    def test_a_jailed_validator_with_nobody_eligible_to_enter_records_nothing(self):
        ranking = list(range(53))
        self.assertIsNone(self.check([4], [], ranking=ranking, seated=ranking))
        # a resigned seated validator as well: still nothing, the jailed one keeps its seat
        self.assertIsNone(self.check([4], [9], ranking=ranking, seated=ranking))
        # the only validator outside the set is resigned
        ranking = list(range(54))
        self.assertIsNone(self.check([4], [53], ranking=ranking, seated=list(range(53))))

    def test_a_jailed_validator_is_not_replaced_by_a_resigned_one_when_nobody_can_enter(self):
        # the resigned validator does not leave in the place of the jailed one either
        ranking = list(range(54))
        self.assertIsNone(self.check([2], [53, 7], ranking=ranking, seated=list(range(53))))

    def test_world_the_jailed_validator_leaves_at_the_first_check_and_the_resigned_one_at_the_next(self):
        sp = Params(seats=4, reach=11, round_slots=4, election_check_rounds=1)
        init = [0, 1, 2, 3, 4, 5]
        # the evidence is recorded in the genesis round, so the first check sees it with the resignation
        rounds = [{"jail": [0]}, {"resign": [3], "ranking": [0, 4, 5, 1, 2, 3]}] + [{} for _ in range(10)]
        log = worlds.run_world(sp, init, rounds)["log"]
        elections = [e[3:] for e in log if e[0] == "election"]
        self.assertEqual(elections[:2], [[0, 4], [3, 5]])

    def test_world_evidence_listed_with_the_resignation_is_not_seen_by_that_rounds_check(self):
        sp = Params(seats=4, reach=11, round_slots=4, election_check_rounds=1)
        init = [0, 1, 2, 3, 4, 5]
        rounds = [{}, {"resign": [3], "jail": [0], "ranking": [0, 4, 5, 1, 2, 3]}] + [{} for _ in range(10)]
        log = worlds.run_world(sp, init, rounds)["log"]
        elections = [e[3:] for e in log if e[0] == "election"]
        self.assertEqual(elections[:2], [[3, 4], [0, 5]])


if __name__ == "__main__":
    unittest.main()
