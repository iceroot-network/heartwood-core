import unittest
from finality_sim.tally import Tally, Header, best_case, contradicting, fork_choice, demotion, demotion_reselect, reselect_candidates
from finality_sim.sim import run


class TallyTests(unittest.TestCase):
    def test_best_cases(self):
        self.assertEqual(best_case(53), 71)
        self.assertEqual(best_case(101), 135)

    def test_three_seat_hand_count_and_undo(self):
        t = Tally(3, 8)
        initial = t.digest()
        undos = []
        for v in (0, 1, 2):
            undos.append(t.apply(v, 0))
        self.assertEqual(t.prevotes, {1: 3, 2: 2, 3: 1})
        self.assertEqual(t.expected, 1)
        self.assertEqual(t.finalized, 0)
        for v, m in ((0, 1), (1, 2), (2, 3)):
            undos.append(t.apply(v, m))
        self.assertEqual(t.finalized, 1)
        for undo in reversed(undos):
            t.revert(undo)
        self.assertEqual(t.digest(), initial)

    def test_seat_change_and_pruning(self):
        t = Tally(4, 2)
        t.apply(0, 0)
        digest = t.digest()
        undo = t.change_seat(3, 4, 2)
        t.apply(4, 0)
        self.assertEqual(t.prevotes[1], 1)
        self.assertEqual(t.prevotes[2], 1)
        t.revert(undo)
        self.assertEqual(t.digest(), digest)
        for _ in range(10):
            t.apply(0, t.tip)
        self.assertTrue(all(j >= t.tip-2 for j in t.prevotes))

    def test_sticky_expected(self):
        t = Tally(4, 11)
        for i in range(8):
            v = i % 4
            t.apply(v, t.validators[v][3])
        self.assertEqual((t.expected, t.finalized), (6, 3))
        for i in range(30):
            v = i % 2
            t.apply(v, t.validators[v][3])
        self.assertEqual(t.expected, 8)

    def test_evidence_examples(self):
        a = Header(100, 1, 40, 20, b'a')
        for h, m, p, kind in [(100,40,20,'DoubleForge'), (90,80,20,'DoubleForge'),
                               (110,100,25,None), (110,60,20,'OverlappingVotes'),
                               (110,100,19,'PrevotedDecreased'), (100,70,30,'OverlappingVotes')]:
            b = Header(h, 1, m, p, b'b')
            self.assertEqual(contradicting(a,b), kind)
            self.assertEqual(contradicting(b,a), kind)

    def test_campaign_invariants(self):
        for config in range(13):
            run((config, 17))

    def test_tail_rows_pass_at_the_default_reach_and_at_four_rounds(self):
        for reach in (158, 211):
            _, lags, never, produced = run((12, 17, reach))
            self.assertTrue(lags)

    def test_u32_limits(self):
        top = 0xFFFFFFFF
        t = Tally(4, 11, top - 1, range(4), 4)
        t.apply(0, 0)
        self.assertEqual(t.tip, top)
        with self.assertRaises(OverflowError):
            t.apply(1, 0)
        with self.assertRaises(OverflowError):
            Tally(4, 11, top, range(4), 4)
        with self.assertRaises(ValueError):
            Tally(4, 11, 0, range(4), 4).apply(0, 1)       # MHPF equal to the height

    def test_fork_and_demotion(self):
        a = dict(max_height_prevoted=3, height=10, received_in_slot=False, contains_finalized=True)
        b = dict(a, received_in_slot=True)
        self.assertEqual(fork_choice(a,b), 'TakeCandidate')
        self.assertEqual(fork_choice(b,a), 'KeepCurrent')
        self.assertEqual(fork_choice(a,dict(b,contains_finalized=False)), 'RefuseConflictsWithFinality')
        self.assertEqual(demotion(True,False,8,5), 'RevertTip')
        self.assertEqual(demotion(True,False,5,5), 'Keep')

    def test_reselection_after_a_demotion(self):
        parent = dict(max_height_prevoted=1, height=9, received_in_slot=True, contains_finalized=True)

        def leaf(i, mhp, height, received=False, contains=True, valid=True, pair=False):
            return dict(block_id=('%02x' % i) * 32, max_height_prevoted=mhp, height=height, received_in_slot=received,
                        contains_finalized=contains, chain_valid=valid, in_pair=pair)

        def pick(leaves, pair=True, child=False, tip=10, fin=8, par=parent):
            return demotion_reselect(pair, child, tip, fin, par, leaves)

        self.assertEqual(pick([]), dict(action='RevertTip', tip='parent'))
        self.assertEqual(pick([leaf(1, 3, 12)], pair=False), dict(action='Keep', tip='current'))
        self.assertEqual(pick([leaf(1, 3, 12)], child=True), dict(action='Keep', tip='current'))
        self.assertEqual(pick([leaf(1, 5, 11, pair=True)])['tip'], 'parent')
        self.assertEqual(pick([leaf(1, 5, 8)])['tip'], 'parent')                  # at the finalized height
        self.assertEqual(pick([leaf(1, 5, 12, contains=False), leaf(2, 5, 12, valid=False)])['tip'], 'parent')
        self.assertEqual(pick([leaf(1, 3, 11)])['tip'], '01' * 32)
        # by MHP, then height, then receipt, then the lower id, whatever the listed order
        for a, b, winner in ((leaf(2, 3, 11), leaf(1, 2, 20, received=True), 2),
                             (leaf(2, 2, 12), leaf(1, 2, 11, received=True), 2),
                             (leaf(2, 2, 11, received=True), leaf(1, 2, 11), 2),
                             (leaf(2, 2, 11), leaf(1, 2, 11), 1),
                             (leaf(0, 2, 11), leaf(255, 2, 11), 0)):
            self.assertEqual(pick([a, b])['tip'], ('%02x' % winner) * 32)
            self.assertEqual(pick([b, a])['tip'], ('%02x' % winner) * 32)
        # the parent stays on a full tie unless it was not received in its own slot and the leaf was
        self.assertEqual(pick([leaf(1, 1, 9)])['tip'], 'parent')
        late = dict(parent, received_in_slot=False)
        self.assertEqual(pick([leaf(1, 1, 9, received=True)], par=late)['tip'], '01' * 32)
        self.assertEqual(pick([leaf(1, 1, 9)], par=late)['tip'], 'parent')
        self.assertEqual(pick([leaf(1, 0, 30)])['tip'], 'parent')
        with self.assertRaises(ValueError):
            pick([], par=dict(parent, height=5))

    def test_the_candidates_of_the_reselection_over_a_held_tree(self):
        def blk(i, parent, mhp, height, received=False, contains=True, valid=True, pair=False):
            return dict(block_id=i, parent_id=parent, max_height_prevoted=mhp, height=height, received_in_slot=received,
                        contains_finalized=contains, chain_valid=valid, in_pair=pair)

        base = [blk('0f', None, 0, 8, received=True), blk('20', '0f', 1, 9, received=True), blk('21', '20', 1, 10, pair=True)]
        cases = [
            # the only held child is the other pair member: the block is a candidate
            ([blk('30', '0f', 2, 10, received=True), blk('31', '30', 2, 11, pair=True)], ['30']),
            # the only held child failed validation
            ([blk('30', '0f', 2, 10, received=True), blk('31', '30', 2, 11, valid=False)], ['30']),
            # an eligible child makes the child the candidate, not its parent
            ([blk('30', '0f', 2, 10, received=True), blk('31', '30', 2, 11)], ['31']),
            # a descendant of a pair member is an ordinary candidate
            ([blk('30', '0f', 2, 10, pair=True), blk('31', '30', 2, 11)], ['31']),
            # the literal reading: an ancestor whose only child is a pair member is a candidate too
            ([blk('28', '0f', 2, 9, received=True), blk('30', '28', 2, 10, pair=True), blk('31', '30', 2, 11)], ['28', '31']),
            # the parent of the reverted block is the starting tip, even with another eligible child
            ([blk('30', '20', 1, 10, received=True)], ['30']),
            ([], []),
        ]
        for extra, want in cases:
            self.assertEqual(sorted(reselect_candidates(base + extra, '21', 8)), want)

    def test_floor_walk_stops_at_missing_branch_block(self):
        t = Tally(4, 158, anchor=50)
        t.tip = 109
        t.validators[0] = [100, 0, 51, 90, {90: 80}]
        t.prevotes = {j: 3 for j in range(91, 110)}
        t.apply(0, 100)
        self.assertEqual(sorted(t.precommits), list(range(101, 110)))
        self.assertEqual(t.validators[0][1], 109)

    def test_every_validators_own_list_is_pruned(self):
        t = Tally(4, 2)
        t.apply(1, 0)
        self.assertEqual(t.validators[1][4], {1: 0})
        for _ in range(4):
            t.apply(0, t.validators[0][3])
        self.assertEqual(t.validators[1][4], {})
        t.apply(1, 1)
        self.assertEqual(t.validators[1][4], {6: 1})
