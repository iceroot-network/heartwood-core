"""No election check runs in the round the genesis block opens (the set change of the specification).

A world is a fresh chain: `rounds[i]` is the round numbered `origin_round + i` (1 + i by default), so the
genesis round is world index 0. Its log is in world indexes."""
import hashlib
import json
import os
import unittest

from finality_ref import setchange as sc, vectors, worlds
from finality_ref.params import ICEROOT, Params


def elections(log):
    return [e for e in log if e[0] == "election"]


class GenesisRound(unittest.TestCase):
    ranking = list(range(60))

    def test_the_rule_itself_still_answers_for_round_one(self):
        # the check rule is about round numbers; the genesis round is excluded by the world, its caller
        self.assertTrue(sc.is_check_round(1, Params(election_check_rounds=1)))
        self.assertFalse(sc.is_check_round(1, ICEROOT))

    def test_cadence_one_first_check_is_one_round_after_the_genesis_round(self):
        p = Params(election_check_rounds=1)
        rounds = [{"resign": [0]}] + [{} for _ in range(5)]      # a change is due from the first moment
        log = worlds.run_world(p, self.ranking, rounds)["log"]
        el = elections(log)
        self.assertEqual([e[1] for e in el][:1], [1])            # world index 1 = round 2, not index 0
        self.assertEqual(el[0][3:], [0, 53])
        self.assertNotIn(0, [e[1] for e in log])                 # nothing at all is logged for the genesis round

    def test_cadence_one_the_effect_waits_for_finality_and_the_next_check_follows_it(self):
        p = Params(election_check_rounds=1)
        rounds = [{"resign": [0, 1]}] + [{} for _ in range(8)]
        log = worlds.run_world(p, self.ranking, rounds)["log"]
        self.assertEqual([(e[0], e[1]) for e in log if e[0] in ("election", "effect")][:3],
                         [("election", 1), ("effect", 3), ("election", 3)])

    def test_cadence_24_the_first_check_is_in_round_24_the_first_multiple_above_the_genesis(self):
        rounds = [{"resign": [0]}] + [{} for _ in range(30)]
        log = worlds.run_world(ICEROOT, self.ranking, rounds)["log"]
        self.assertEqual([e[1] for e in elections(log)][:1], [23])      # round 24 is world index 23
        rounds[24] = {"resign": [1]}
        log = worlds.run_world(ICEROOT, self.ranking, [dict(x) for x in rounds] + [{} for _ in range(30)])["log"]
        self.assertEqual([e[1] for e in elections(log)][:2], [23, 47])  # then every 24 rounds: round 48

    def test_the_index_is_the_round_number_minus_the_origin_round(self):
        p = Params(election_check_rounds=2, origin_round=2)          # genesis in round 2: it is a multiple, skipped
        rounds = [{"resign": [0]}] + [{} for _ in range(6)]
        log = worlds.run_world(p, self.ranking, rounds)["log"]
        self.assertEqual([e[1] for e in elections(log)][:1], [2])       # round 4, the next multiple of 2
        p = Params(election_check_rounds=2)                              # genesis in round 1
        log = worlds.run_world(p, self.ranking, rounds)["log"]
        self.assertEqual([e[1] for e in elections(log)][:1], [1])       # round 2

    def test_cadence_53_the_first_check_is_in_round_53(self):
        p = Params(election_check_rounds=53)
        rounds = [{"resign": [0]}] + [{} for _ in range(60)]
        log = worlds.run_world(p, self.ranking, rounds)["log"]
        self.assertEqual([e[1] for e in elections(log)][:1], [52])      # round 53 is world index 52

    def test_no_cadence_checks_in_the_genesis_round_on_a_fresh_network(self):
        # a fresh network (and the lifted one, which the loader also starts in slot 0, round 1): the genesis block
        # opens round 1; a change is due from the first moment, yet the first election is in the first multiple of
        # the cadence above round 1, whatever the cadence
        for cadence, first in ((1, 2), (2, 2), (3, 3), (24, 24), (53, 53)):
            p = Params(election_check_rounds=cadence)
            self.assertEqual(p.origin_round, 1)
            rounds = [{"resign": [0]}] + [{} for _ in range(first + 2)]
            log = worlds.run_world(p, self.ranking, rounds)["log"]
            el = elections(log)
            self.assertNotIn(0, [e[1] for e in el], cadence)
            self.assertEqual(el[0][1] + p.origin_round, first, cadence)

    def test_the_rule_and_its_caller_on_round_numbers(self):
        # the predicate answers for round numbers, as the node's pure function does; the round start excludes round 1
        for cadence in (1, 2, 53):
            p = Params(election_check_rounds=cadence)
            due = [rnd for rnd in range(1, 2 * cadence + 1) if sc.is_check_round(rnd, p)]
            self.assertEqual(due, [cadence, 2 * cadence] if cadence > 1 else [1, 2])
            self.assertEqual(sc.is_check_round(1, p), cadence == 1)

    def test_jail_and_withheld_bounds_are_computed_from_round_numbers(self):
        # evidence in the genesis round of a cadence-24 world is evidence in round 1
        rounds = [{"jail": [5]}] + [{} for _ in range(3)]
        log = worlds.run_world(ICEROOT, self.ranking, rounds)["log"]
        # jail_end_round(1) = (0 + 1 + 8) * 24 = 216 and withheld_until_round(1) = 1 + 128 = 129, as world indexes 215 and 128
        self.assertEqual(log[0], ["jailed", 0, 5, sc.jail_end_round(1, ICEROOT) - 1, sc.withheld_until_round(1, ICEROOT) - 1])
        self.assertEqual(log[0][3:], [215, 128])


class FirstElectionRecords(unittest.TestCase):
    """The V-F5 `set_world` records of the first election after the genesis block (`vectors.gen_f5_first_election`),
    appended after every earlier record of the file: the earlier bytes are those stored before them."""
    VF5 = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vectors", "vf5.jsonl")
    # The part before these records; re-pinned when 25 earlier `set_world` records were regenerated for the
    # "must leave" rule of section 9.3 (these records kept their bytes).
    EARLIER = (598610, "81f4c23387e207152edcb75bf3d518622300e47ed696f5b8bf08c253032719ae")

    @classmethod
    def setUpClass(cls):
        with open(cls.VF5, "rb") as f:
            cls.data = f.read()
        cls.gen = vectors.gen_f5_first_election()
        cls.stored = [json.loads(line) for line in cls.data.split(b"\n")[:-1]][-len(cls.gen):]

    def test_the_earlier_records_keep_their_bytes_and_the_new_ones_follow_them(self):
        size, digest = self.EARLIER
        self.assertEqual(hashlib.sha256(self.data[:size]).hexdigest(), digest)
        self.assertEqual(self.data[size:], vectors.dumps(self.gen))
        self.assertEqual(self.stored, self.gen)

    def test_no_check_in_the_genesis_round_and_the_first_election_where_the_cadence_puts_it(self):
        want = {1: (1, 3), 53: (52, 54)}               # (first election, its effect) in world rounds
        for r in self.stored:
            log = r["output"]["log"]
            cadence = r["input"]["params"]["election_check_rounds"]
            self.assertEqual(r["input"]["rounds"][0]["resign"][0], 1)  # a change is due from the genesis round
            self.assertNotIn(0, [e[1] for e in log])                   # nothing logged in the genesis round
            first = [e for e in log if e[0] == "election"][0]
            effect = [e for e in log if e[0] == "effect"][0]
            self.assertEqual((first[1], effect[1]), want[cadence], r["note"])
            self.assertTrue(sc.is_check_round(first[1] + 1, Params(election_check_rounds=cadence)))
            self.assertEqual(effect[2:4], first[3:5])                 # the elected change is the one in force
            self.assertTrue(r["output"]["one_seat"])
        self.assertEqual(sorted(r["input"]["params"]["election_check_rounds"] for r in self.stored), [1, 1, 53])

    def test_the_next_check_after_the_effect(self):
        one, two = self.stored[0]["output"]["log"], self.stored[1]["output"]["log"]
        self.assertEqual([(e[0], e[1]) for e in one], [("election", 1), ("effect", 3)])      # then no change
        self.assertEqual([(e[0], e[1]) + tuple(e[-2:]) for e in two],
                         [("election", 1, 2, 4), ("effect", 3, 4, 1), ("election", 3, 1, 5), ("effect", 5, 5, 2)])


if __name__ == "__main__":
    unittest.main()
