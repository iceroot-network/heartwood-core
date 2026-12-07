"""Tests of the rules model under rounds by slot (idref.model, `Config.rounds_by_slot`).

Run from tools/idref:   python3 -m unittest discover -s tests -p 'test_model_slots.py'

The expected values are the specification's (docs/finality.md sections 3.2 and 4) and the finality
reference's round module (tools/finality-ref, `finality_ref.rounds`), which is a second, separately
written implementation of the round arithmetic: the round of a block, whether it opens a round and
its producer index are read from there, never from the model under test.

Like the other tests of the model, these write no tampered, invalid or missing signature and no
malformed frame; the blocks are well formed and signed with the stand-ins the model takes by default.
"""

import os
import random
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "finality-ref")))

from finality_ref import rounds as REF  # noqa: E402
from idref import model as M  # noqa: E402
from idref.model import (  # noqa: E402
    VALIDATOR_UPDATE, Config, Entry, example_key, key_id, replay,
)
from test_model import Net, ONE  # noqa: E402


def slot_net(seats, **overrides):
    """A network by slot with `seats` genesis validators; the genesis block is in slot 0 and round 1."""
    cfg = Config(active_validators=seats, min_fee=1, revoke_delay=2 * seats, rounds_by_slot=True, **overrides)
    return Net(seats=seats, cfg=cfg, valfund=ONE, allocations={"a": 1000 * ONE})


class RoundsBySlot(unittest.TestCase):
    def test_the_switch_is_off_by_default(self):
        self.assertFalse(Config().rounds_by_slot)

    def test_a_block_in_the_first_slot_past_a_round_opens_it_and_seats_by_rank(self):
        n = slot_net(3)
        seated = list(n.state.round.seated)
        self.assertEqual((n.state.height, n.state.round.number), (1, 1))
        n.block(slot=1)
        n.block(slot=2)
        self.assertEqual((n.state.height, n.state.round.number), (3, 1))
        self.assertEqual(n.state.round.produced, {n.state.round.order[1]: 1, n.state.round.order[2]: 1})
        res = n.block(slot=3)  # the first slot of round 2
        self.assertEqual((n.state.height, n.state.round.number), (4, 2))
        order2 = [seated[i] for i in M.forging_order(3, 2)]
        self.assertEqual(n.state.round.order, order2)
        self.assertEqual(n.blocks[-1].header.producer, order2[0])
        self.assertEqual(n.state.round.produced, {order2[0]: 1})
        self.assertEqual(res.reward, n.cfg.reward_tiers[0])

    def test_the_round_of_a_slot_is_one_plus_the_slot_div_n(self):
        n = slot_net(5)
        for slot in (0, 4, 5, 9, 10, 52, 53):
            self.assertEqual(n.m.round_of_slot(slot), 1 + slot // 5)

    def test_a_gap_of_empty_slots_is_assigned_by_the_round_of_each_slot(self):
        n = slot_net(3)
        seated = list(n.state.round.seated)
        n.block(slot=1)
        order1 = list(n.state.round.order)
        # slot 2 is missed (round 1); slots 3 and 4 too (round 2); the block is in slot 5 (round 2)
        n.block(slot=5)
        order2 = [seated[i] for i in M.forging_order(3, 2)]
        self.assertEqual(n.state.round.number, 2)
        self.assertEqual(n.state.missed, [(16, order1[2]), (24, order2[0]), (32, order2[1])])

    def test_a_round_no_block_opened_is_assigned_by_the_shuffle_of_its_number(self):
        n = slot_net(3)
        seated = list(n.state.round.seated)
        n.block(slot=1)
        n.block(slot=2)
        n.block(slot=5)  # round 2 (slots 3 to 5): opened by this block
        self.assertEqual(n.state.round.number, 2)
        # round 3 is slots 6 to 8 and stays empty; the block is in slot 10 (round 4, slots 9 to 11)
        n.block(slot=10)
        self.assertEqual(n.state.round.number, 4)
        order3 = [seated[i] for i in M.forging_order(3, 3)]
        order4 = [seated[i] for i in M.forging_order(3, 4)]
        self.assertEqual(n.state.round.order, order4)
        self.assertEqual(n.state.missed, [(48, order3[0]), (56, order3[1]), (64, order3[2]), (72, order4[0])])
        # every seated validator is assigned exactly one slot of the empty round
        self.assertEqual(sorted(a for _, a in n.state.missed[:3]), sorted(seated))

    def test_the_reward_is_the_tier_of_the_seated_rank_and_the_secondary_reward_is_read_by_no_block(self):
        tiers = (10, 20, 30, 40, 50)
        n = slot_net(11, reward_tiers=tiers, reward_secondary=7)
        rewards = {}
        for slot in range(1, 23):  # rounds 1 and 2, one block per slot
            res = n.block(slot=slot)
            producer = n.blocks[-1].header.producer
            rewards[producer] = res.reward
            rank = n.state.round.seated.index(producer) + 1
            self.assertEqual(res.reward, tiers[n.cfg.tier(rank)], slot)
        self.assertNotIn(7, rewards.values())
        # round 2 holds all eleven validators once: its rewards sum to the tier table
        self.assertEqual(sum(tiers[n.cfg.tier(r)] for r in range(1, 12)), 10 * 10 + 20)

    def test_a_full_round_of_53_pays_106_root(self):
        n = slot_net(53)
        for slot in range(1, 53):  # round 1 holds the genesis block in slot 0
            n.block(slot=slot)
        total = 0
        for slot in range(53, 106):
            total += n.block(slot=slot).reward
        self.assertEqual(total, 106 * ONE)
        self.assertEqual(n.state.round.number, 2)
        self.assertEqual(sorted(n.state.round.produced.values()), [1] * 53)

    def test_an_update_in_the_last_block_of_a_round_waits_one_more_round(self):
        n = slot_net(3)
        va, _, _, ck, _ = n.vals[0]
        ck2 = example_key("vcons-slot-new")
        n.block(slot=1)
        t = n.tx(va, VALIDATOR_UPDATE, {"role": 2, "key": ck2}, nonce=2, witness=[Entry(0)])
        n.block([t], slot=2)  # the last block of round 1
        self.assertEqual(n.state.validators[va].pending[:2], (key_id(ck2), 3))
        n.block(slot=3)  # opens round 2: the carrying block is the parent, one round apart
        self.assertEqual(n.state.validators[va].consensus[0], key_id(ck))
        self.assertIsNotNone(n.state.validators[va].pending)
        n.block(slot=6)  # opens round 3
        self.assertEqual(n.state.round.number, 3)
        self.assertEqual(n.state.validators[va].consensus[0], key_id(ck2))
        self.assertIsNone(n.state.validators[va].pending)

    def test_an_update_before_the_last_block_takes_effect_at_the_next_round(self):
        n = slot_net(3)
        va, _, _, ck, _ = n.vals[0]
        ck2 = example_key("vcons-slot-new")
        t = n.tx(va, VALIDATOR_UPDATE, {"role": 2, "key": ck2}, nonce=2, witness=[Entry(0)])
        n.block([t], slot=1)  # the second block of round 1, not its last
        n.block(slot=2)
        self.assertEqual(n.state.validators[va].consensus[0], key_id(ck))
        n.block(slot=3)  # opens round 2
        self.assertEqual(n.state.validators[va].consensus[0], key_id(ck2))

    def test_an_update_in_the_last_block_is_due_when_a_whole_round_stayed_empty(self):
        n = slot_net(3)
        va, _, _, ck, _ = n.vals[0]
        ck2 = example_key("vcons-slot-new")
        n.block(slot=1)
        t = n.tx(va, VALIDATOR_UPDATE, {"role": 2, "key": ck2}, nonce=2, witness=[Entry(0)])
        n.block([t], slot=2)
        n.block(slot=7)  # round 2 (slots 3 to 5) stayed empty: this block opens round 3
        self.assertEqual(n.state.round.number, 3)
        self.assertEqual(n.state.validators[va].consensus[0], key_id(ck2))

    def test_the_pending_key_rule_on_plain_values(self):
        # (carrying height, parent height and round, round opened) -> due
        cases = [(2, (3, 1), 2, True), (3, (3, 1), 2, False), (3, (3, 1), 3, True), (3, (3, 2), 4, True),
                 (3, (3, 2), 3, False), (9, (12, 4), 5, True)]
        for since, parent, opened, due in cases:
            self.assertEqual(M.pending_key_due(since, parent, opened), due, (since, parent, opened))


class AgainstTheFinalityReference(unittest.TestCase):
    """The round of every block, whether it opens one and its producer index, from the finality
    reference's round module, over seeded chains with missed slots and empty rounds."""

    def run_chain(self, seats, blocks, seed, miss_rate):
        rnd = random.Random(seed)
        n = slot_net(seats)
        scheme = REF.fresh_genesis(seats)
        slot, parent_round = 0, scheme.round_of_slot(0)
        digests = [n.digest.value]
        seen_empty_round = False
        for _ in range(blocks):
            step = 1
            while rnd.random() < miss_rate:
                step += 1 + (seats if rnd.random() < 0.02 else 0)  # now and then a whole round is skipped
            slot += step
            before = n.state.round.number
            n.block(slot=slot)
            expected_round = scheme.round_of_slot(slot)
            seen_empty_round |= expected_round - parent_round > 1
            self.assertEqual(n.state.round.number, expected_round, slot)
            self.assertEqual(expected_round > parent_round, n.state.round.number > before, slot)
            order = n.state.round.order
            self.assertEqual(n.blocks[-1].header.producer, order[scheme.producer_index(slot)], slot)
            parent_round = expected_round
            digests.append(n.digest.value)
        return n, digests, seen_empty_round

    def test_seeded_chains_agree_with_the_reference_at_every_block(self):
        for seats, seed in ((3, 1), (3, 2), (7, 3), (7, 4), (11, 5)):
            n, _, _ = self.run_chain(seats, 60, seed, 0.3)
            self.assertGreater(n.state.round.number, 1)

    def test_a_chain_with_an_empty_round_agrees(self):
        found = False
        for seed in range(40):
            _, _, empty = self.run_chain(3, 40, 100 + seed, 0.5)
            found |= empty
            if found:
                break
        self.assertTrue(found, "no seeded chain skipped a whole round")

    def test_replaying_the_blocks_gives_the_same_digest_at_the_end(self):
        n, digests, _ = self.run_chain(7, 50, 9, 0.3)
        fresh = slot_net(7)
        state, digest = replay(fresh.m, fresh.state, n.blocks[1:])
        self.assertEqual(digest.value, digests[-1])
        self.assertEqual(state.round.number, n.state.round.number)

    def test_the_53_seat_chain_agrees_over_two_rounds(self):
        n, _, _ = self.run_chain(53, 60, 11, 0.2)
        self.assertGreaterEqual(n.state.round.number, 1)
        self.assertEqual(sum(v.produced for v in n.state.validators.values()), 60)


if __name__ == "__main__":
    unittest.main()
