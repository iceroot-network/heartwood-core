"""The simulator's tip comparison in its two forms: finality enforced and not."""
import unittest

from finality_sim.tally import fork_choice


def tip(mhp, height, received=True, contains=True):
    return dict(max_height_prevoted=mhp, height=height, received_in_slot=received, contains_finalized=contains)


class ForkChoiceModes(unittest.TestCase):
    def test_the_default_is_the_enforced_form(self):
        self.assertEqual(fork_choice(tip(1, 5), tip(3, 4)), 'TakeCandidate')
        self.assertEqual(fork_choice(tip(1, 5), tip(3, 4), 'Enforced'), 'TakeCandidate')

    def test_the_prevoted_height_is_not_read_where_finality_is_not_enforced(self):
        self.assertEqual(fork_choice(tip(1, 5), tip(3, 4), 'NotEnforced'), 'KeepCurrent')
        self.assertEqual(fork_choice(tip(3, 4), tip(1, 5), 'NotEnforced'), 'TakeCandidate')

    def test_a_tie_keeps_the_tip_unless_only_the_candidate_was_received_in_its_slot(self):
        for mode in ('Enforced', 'NotEnforced'):
            for cur in (False, True):
                for cand in (False, True):
                    want = 'TakeCandidate' if (not cur and cand) else 'KeepCurrent'
                    self.assertEqual(fork_choice(tip(2, 3, cur), tip(2, 3, cand), mode), want)
        self.assertEqual(fork_choice(tip(1, 3, False), tip(2, 3, True), 'NotEnforced'), 'TakeCandidate')
        self.assertEqual(fork_choice(tip(1, 3, True), tip(2, 3, True), 'NotEnforced'), 'KeepCurrent')

    def test_a_branch_without_the_protected_block_is_refused_in_both_forms(self):
        for mode in ('Enforced', 'NotEnforced'):
            self.assertEqual(fork_choice(tip(0, 1), tip(9, 9, True, False), mode), 'RefuseConflictsWithFinality')

    def test_an_unknown_mode_is_refused(self):
        with self.assertRaises(ValueError):
            fork_choice(tip(0, 1), tip(0, 1), 'enforced')


if __name__ == '__main__':
    unittest.main()
