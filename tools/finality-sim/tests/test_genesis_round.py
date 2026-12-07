"""No election check runs in the round the genesis block opens: world round r is round r + 1."""
import unittest

from finality_sim import sets

SEATS = 4


def params(cadence, jail=2, withheld=3):
    return dict(seats=SEATS, reach=3 * SEATS - 1, round_slots=SEATS, election_check_rounds=cadence,
                jail_election_checks=jail, withheld_rounds=withheld, stall_alert_rounds=4, stall_pause_rounds=24)


def world(cadence, rounds, **kw):
    return sets.world(dict(params=params(cadence, **kw), initial_ranking=[0, 1, 2, 3, 4, 5], rounds=rounds))


def checks(out):
    return [e[1] for e in out['log'] if e[0] == 'election']


class GenesisRound(unittest.TestCase):
    due = [{'ranking': [4, 1, 2, 3, 0, 5]}] + [{} for _ in range(30)]

    def test_the_first_check_is_in_the_first_later_round_that_is_a_multiple_of_the_cadence(self):
        self.assertEqual(checks(world(1, self.due))[:1], [1])     # round 2
        self.assertEqual(checks(world(2, self.due))[:1], [1])     # round 2
        self.assertEqual(checks(world(3, self.due))[:1], [2])     # round 3
        self.assertEqual(checks(world(24, self.due))[:1], [23])   # round 24

    def test_nothing_is_logged_for_the_genesis_round(self):
        self.assertTrue(all(e[1] != 0 for e in world(1, self.due)['log']))

    def test_later_checks_follow_the_round_numbers(self):
        rounds = [{'ranking': [4, 1, 2, 3, 0, 5]}] + [{} for _ in range(23)] + [{'ranking': [4, 5, 2, 3, 0, 1]}] + [{} for _ in range(30)]
        self.assertEqual(checks(world(24, rounds))[:2], [23, 47])

    def test_the_bounds_of_evidence_in_the_genesis_round_are_computed_in_round_numbers(self):
        out = world(24, [{'jail': [1]}] + [{} for _ in range(3)], jail=8, withheld=128)
        self.assertEqual(out['log'][0], ['jailed', 0, 1, 215, 128])    # round 1: jail to round 216, withheld to 129
        out = world(24, [{'jail': [1]}] + [{} for _ in range(45)] + [{'jail': [1]}, {'jail': [1]}], jail=1, withheld=3)
        self.assertEqual([e for e in out['log'] if e[0] in ('jailed', 'evidence_refused')],
                         [['jailed', 0, 1, 47, 3], ['evidence_refused', 46, 1], ['jailed', 47, 1, 95, 50]])


if __name__ == '__main__':
    unittest.main()
