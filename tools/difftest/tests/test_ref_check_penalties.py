"""Tests of the penalty and money judge of ref_check.py (the book of penalties, the withheld share, the economics
hash, the supply counters, and the jailed of a round start), on plain values.

Run from tools/difftest:   python3 -B -m unittest discover -s tests -p 'test_ref_check_penalties.py'

docs/finality.md section 9.3: a validator is jailed while the round is below jail_end(r) = (floor(r / C) + 1 + J) * C
and its blocks above the evidence height whose round is below r + R are withheld: the donations are paid from the
reward, the producer's share is burned, the issued counter grows by the reward and the burned counter by the share.
Every input here is a plain number, list or account of 32 bytes: no key, signature or block. The `EVIDENCE` verdicts
themselves are judged on the chains the production builders make (tests/fin_twotip_state.rs).
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "src", "lockstep")))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "idref")))

import ref_check  # noqa: E402
from finality_ref.params import scaled  # noqa: E402
from idref import model as idref_model  # noqa: E402

ONE = 10**18
PRODUCER = bytes([7] * 32)
DONEE = bytes([3] * 32)


def money(withheld, payout, issued, burned, donations=(), total_fee=0, burned_fees=0, burns=0):
    """A block's money as the leader tells it, with the economics hash of the results it names."""
    ds = [(a, x) for a, x in donations]
    return {"donations": [[a.hex(), str(x)] for a, x in ds], "total_fee": str(total_fee),
            "burned_fees": str(burned_fees), "forger_payout": str(payout), "withheld": str(withheld),
            "burns": str(burns),
            "issued": str(issued), "burned": str(burned),
            "economics_hash": idref_model.economics_hash(burned_fees, ds, PRODUCER, payout).hex()}


def judged(block, before, withheld):
    lines = []
    counts = {"withheld_blocks": 0, "money_blocks": 0}
    ref_check.judge_money(block, before, withheld, PRODUCER, lines.append, counts)
    return lines, counts


class TheBook(unittest.TestCase):
    def test_the_jail_ends_after_j_checks_after_the_next_and_the_withheld_bound_is_r_rounds_on(self):
        book = ref_check.PenaltyBook()
        params = scaled(53, election_check_rounds=1, jail_election_checks=1, withheld_rounds=2)
        book.records[11] = {"last_round": 1, "evidence_height": 12, "jail_end": 3, "withheld_until": 3}
        self.assertEqual(ref_check.REF_SETCHANGE.jail_end_round(1, params), 3)
        self.assertEqual(ref_check.REF_SETCHANGE.withheld_until_round(1, params), 3)
        self.assertEqual([book.jailed(r) for r in (1, 2, 3)], [[11], [11], []])
        # the block at the evidence height is not withheld; one above it in round 2 is, and none in round 3
        self.assertFalse(book.withheld(11, 12, 1))
        self.assertTrue(book.withheld(11, 13, 1))
        self.assertTrue(book.withheld(11, 60, 2))
        self.assertFalse(book.withheld(11, 120, 3))
        self.assertFalse(book.withheld(12, 60, 2))

    def test_at_a_cadence_of_24_the_example_of_the_text_holds(self):
        # docs/finality.md 9.3: C = 24, J = 8, R = 128: evidence in round 30 jails until 240 and withholds until 158;
        # in round 23, jails until 216
        params = scaled(53, election_check_rounds=24, jail_election_checks=8, withheld_rounds=128)
        self.assertEqual(ref_check.REF_SETCHANGE.jail_end_round(30, params), 240)
        self.assertEqual(ref_check.REF_SETCHANGE.withheld_until_round(30, params), 158)
        self.assertEqual(ref_check.REF_SETCHANGE.jail_end_round(23, params), 216)


class TheMoney(unittest.TestCase):
    def test_a_withheld_block_burns_the_share_and_credits_only_the_fees(self):
        before = money(0, 2 * ONE, 100 * ONE, 0)
        # reward 2 ROOT, a donation of 0.2 ROOT, fees 0.01 ROOT of which 0.009 burned: the share 1.8 ROOT is burned
        fee, burned_fee = ONE // 100, 9 * ONE // 1000
        block = {"height": 13, "reward": 2 * ONE,
                 "money": money(18 * ONE // 10, fee - burned_fee, 102 * ONE, burned_fee + 18 * ONE // 10,
                                donations=[(DONEE, 2 * ONE // 10)], total_fee=fee, burned_fees=burned_fee)}
        lines, counts = judged(block, before, True)
        self.assertEqual(lines, [])
        self.assertEqual(counts, {"withheld_blocks": 1, "money_blocks": 1})

    def test_a_block_that_is_not_withheld_credits_the_share(self):
        before = money(0, 2 * ONE, 100 * ONE, 0)
        block = {"height": 13, "reward": 2 * ONE, "money": money(0, 2 * ONE, 102 * ONE, 0)}
        self.assertEqual(judged(block, before, False)[0], [])

    def test_a_share_credited_where_the_book_withholds_is_named(self):
        before = money(0, 2 * ONE, 100 * ONE, 0)
        block = {"height": 13, "reward": 2 * ONE, "money": money(0, 2 * ONE, 102 * ONE, 0)}
        lines, _ = judged(block, before, True)
        self.assertTrue(any("withheld share is 0" in line for line in lines), lines)
        self.assertTrue(any("credited" in line for line in lines), lines)
        self.assertTrue(any("economics hash" in line for line in lines), lines)
        self.assertTrue(any("burned counter" in line for line in lines), lines)

    def test_the_issued_counter_grows_by_the_reward(self):
        before = money(0, 2 * ONE, 100 * ONE, 0)
        block = {"height": 13, "reward": 2 * ONE, "money": money(0, 2 * ONE, 101 * ONE, 0)}
        lines, _ = judged(block, before, False)
        self.assertEqual(len(lines), 1)
        self.assertIn("issued counter grows by", lines[0])

    def test_a_burn_grows_the_burned_counter_by_its_amount(self):
        before = money(0, 2 * ONE, 100 * ONE, 0)
        block = {"height": 13, "reward": 2 * ONE, "money": money(0, 2 * ONE, 102 * ONE, 5 * ONE, burns=5 * ONE)}
        self.assertEqual(judged(block, before, False)[0], [])
        block["money"]["burns"] = "0"
        lines, _ = judged(block, before, False)
        self.assertEqual(len(lines), 1)
        self.assertIn("burned counter grows by", lines[0])

    def test_the_first_block_is_judged_without_the_counters(self):
        block = {"height": 2, "reward": 2 * ONE, "money": money(0, 2 * ONE, 5 * ONE, 3 * ONE)}
        self.assertEqual(judged(block, None, False)[0], [])

    def test_the_economics_hash_is_the_rules_models(self):
        ds = [(bytes([9] * 32), 5), (DONEE, 7)]
        self.assertEqual(ref_check.economics_hash(11, ds, PRODUCER, 13),
                         idref_model.economics_hash(11, ds, PRODUCER, 13))
        self.assertNotEqual(ref_check.economics_hash(11, ds, PRODUCER, 13),
                            ref_check.economics_hash(11, ds, PRODUCER, 14))


class TheJailedOfARoundStart(unittest.TestCase):
    def test_the_node_s_jailed_list_must_be_the_book_s(self):
        params = scaled(4, election_check_rounds=1)
        gs = ref_check.GateState((1, 2, 3, 4))
        lines = []
        facts = {"ranking": [1, 2, 3, 4, 5], "jailed": [], "resigned": [], "sequence": 0,
                 "recorded": {"leaving": 2, "entering": 5, "election_height": 54}}
        ref_check.judge_round_start(gs, 2, 54, 1, facts, [1, 2, 3, 4], params, lines.append, want_jailed=[2])
        # the node read no one jailed; the book jails 2, which leaves first for 5
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("the node reads the jailed [], the reference's book says [2]", lines[0])
        self.assertEqual(gs.pending.leaving, 2)

    def test_the_book_s_jailed_leave_first_when_the_node_agrees(self):
        params = scaled(4, election_check_rounds=1)
        gs = ref_check.GateState((1, 2, 3, 4))
        lines = []
        facts = {"ranking": [1, 2, 3, 4, 5], "jailed": [2], "resigned": [], "sequence": 0,
                 "recorded": {"leaving": 2, "entering": 5, "election_height": 54}}
        ref_check.judge_round_start(gs, 2, 54, 1, facts, [1, 2, 3, 4], params, lines.append, want_jailed=[2])
        self.assertEqual(lines, [])


if __name__ == "__main__":
    unittest.main()
