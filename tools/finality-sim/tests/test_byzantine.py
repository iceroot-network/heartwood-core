"""The Byzantine-forker configuration: its checks pass for honest rules and fail for weakened ones."""
import unittest
from types import SimpleNamespace

from finality_sim import byzantine
from finality_sim.byzantine import run, accountable, BOUND, ACCOUNTABLE, MIXED, PADDED, row_name, config_number
from finality_sim.tally import Tally, Header, contradicting, threshold


def header(height, producer, mhpf, mhp, tag):
    return Header(height, producer, mhpf, mhp, bytes([tag]))


def weak_tally(reach):
    """A test fixture: a tally whose quorum is one below the specified threshold."""
    t = Tally(reach=reach)
    t.quorum = threshold(53) - 1
    return t


def without_third_condition(a, b):
    """A test fixture: the contradiction predicate without its third condition."""
    if a.producer != b.producer or a.block_id == b.block_id:
        return None
    a, b = sorted((a, b), key=lambda x: (x.previous, x.prevoted, x.height, x.block_id))
    if a.prevoted == b.prevoted and b.height <= a.height:
        return 'DoubleForge'
    if b.previous < a.height:
        return 'OverlappingVotes'
    return None


class Constants(unittest.TestCase):
    def test_bounds_follow_the_threshold(self):
        self.assertEqual((threshold(53), ACCOUNTABLE, BOUND), (36, 19, 18))


class Checker(unittest.TestCase):
    def test_no_agreement_violation_up_to_the_stable_set_bound(self):
        for f in (1, 4, 8, 12, 16, 18):
            for seed in range(25):
                stats = run((f, 7000 + seed))
                self.assertEqual(stats['conflicts'], 0)
                self.assertEqual(stats['f'], f)

    def test_the_schedules_exercise_the_attack(self):
        total = {}
        for seed in range(40):
            for key, value in run((16, 9100 + seed)).items():
                total[key] = total.get(key, 0) + value
        self.assertGreater(total['forks'], 0)
        self.assertEqual(total['forks'], total['releases'])
        self.assertGreater(total['private_blocks'], 0)
        self.assertGreater(total['double_forgers'], 0)
        self.assertGreater(total['public_takes_private'], 0)
        self.assertGreater(total['private_takes_public'], 0)

    def test_a_schedule_is_deterministic(self):
        self.assertEqual(run((12, 424242)), run((12, 424242)))
        self.assertEqual(run((MIXED, 31337)), run((MIXED, 31337)))

    def test_the_mixed_row_draws_f_from_one_to_sixteen(self):
        seen = {run((MIXED, 500 + seed))['f'] for seed in range(60)}
        self.assertTrue(seen <= set(range(1, 17)))
        self.assertGreater(len(seen), 8)

    def test_a_tally_with_the_threshold_lowered_by_one_is_caught_as_an_agreement_violation(self):
        # With a quorum of 35 two sides each holding 17 forkers and 18 honest validators finalize
        # different blocks, so 17 forkers, within the bound of the specified rules, break agreement.
        caught = None
        for seed in range(150):
            try:
                run((17, seed), tally_factory=weak_tally)
            except AssertionError as error:
                caught = str(error)
                break
        self.assertIsNotNone(caught, 'no schedule in 150 broke agreement under the weakened tally')
        self.assertIn('(I-1)', caught)
        self.assertIn('byzantine_f17 seed=', caught)

    def test_the_same_schedules_pass_with_the_specified_tally(self):
        for seed in range(60):
            run((17, seed))

    @classmethod
    def conflicts_at_26(cls):
        if not hasattr(cls, '_found'):
            cls._found = [(seed, stats['guilty']) for seed in range(60000, 60120)
                          for stats in [run((26, seed))] if stats['conflicts']]
        return cls._found

    def test_beyond_the_bound_conflicting_finality_comes_with_at_least_19_guilty_forkers(self):
        found = self.conflicts_at_26()
        self.assertTrue(found, 'no schedule produced conflicting finality at 26 forkers')
        self.assertGreaterEqual(min(guilty for _, guilty in found), ACCOUNTABLE)

    def test_the_accountability_check_can_fail(self):
        # A predicate that finds nobody guilty (a test fixture) leaves the guilty set empty on a
        # schedule that does conflict, and the check refuses it.
        seed = self.conflicts_at_26()[0][0]
        with self.assertRaises(AssertionError) as caught:
            run((26, seed), predicate=lambda a, b: None)
        self.assertIn('accountability (I-2): 0 guilty', str(caught.exception))


class Accountable(unittest.TestCase):
    def chains(self):
        a = SimpleNamespace(blocks=[None, header(1, 3, 0, 0, 1), header(2, 4, 0, 0, 2), header(3, 5, 0, 0, 3)])
        b = SimpleNamespace(blocks=[None, header(1, 3, 0, 0, 11), header(2, 4, 0, 0, 2), header(4, 5, 3, 0, 13)])
        return a, b

    def test_double_forging_is_guilty_and_the_shared_block_is_not(self):
        a, b = self.chains()
        self.assertEqual(accountable(a, b), {3})

    def test_a_claim_that_names_the_other_branch_is_not_evidence(self):
        a, b = self.chains()
        self.assertIsNone(contradicting(a.blocks[3], b.blocks[3]))
        self.assertNotIn(5, accountable(a, b))

    def test_the_weakened_predicate_can_drop_a_validator(self):
        a = SimpleNamespace(blocks=[None, header(10, 7, 0, 5, 1)])
        b = SimpleNamespace(blocks=[None, header(30, 7, 10, 4, 2)])
        self.assertEqual(accountable(a, b), {7})
        self.assertEqual(accountable(a, b, without_third_condition), set())


if __name__ == '__main__':
    unittest.main()


class PaddedTies(unittest.TestCase):
    def test_the_row_names_and_numbers_do_not_collide(self):
        self.assertEqual(row_name(PADDED), 'byzantine_tie')
        numbers = {config_number(f) for f in list(range(1, 27)) + [MIXED, PADDED]}
        self.assertEqual(len(numbers), 28)

    def test_padding_reaches_exact_ties_and_breaks_no_agreement(self):
        total = {}
        for seed in range(300):
            for key, value in run((PADDED, 555000 + seed)).items():
                total[key] = total.get(key, 0) + value
        self.assertEqual(total.get('conflicts', 0), 0)
        self.assertGreater(total['pad_blocks'], 0)
        self.assertGreaterEqual(total['padded_ties'], 1)
        self.assertEqual(total['padded_ties'], total['tie'])

    def test_the_padded_row_is_deterministic_and_draws_one_to_sixteen_forkers(self):
        self.assertEqual(run((PADDED, 41)), run((PADDED, 41)))
        self.assertTrue({run((PADDED, 100 + i))['f'] for i in range(60)} <= set(range(1, 17)))

    def test_rows_without_padding_never_pad(self):
        for f in (1, 16, MIXED):
            stats = run((f, 8800))
            self.assertEqual(stats.get('pad_blocks', 0), 0)
            self.assertEqual(stats.get('padded_ties', 0), 0)
