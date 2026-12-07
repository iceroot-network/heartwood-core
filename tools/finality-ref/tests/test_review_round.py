"""Regression tests for the review round: each test fails on the behaviour that was reported."""
import json
import os
import unittest

from finality_ref import recovery as rc, setchange as sc, validity as vd, worlds
from finality_ref.header import Header, check_fields_zero
from finality_ref.params import Overflow, U32_MAX, scaled
from finality_ref.tally import Tally, TallyError, TallyOverflow

HERE = os.path.dirname(os.path.abspath(__file__))
VECDIR = os.path.join(HERE, "..", "vectors")


def records(name, op):
    with open(os.path.join(VECDIR, name)) as f:
        return [r for r in map(json.loads, f) if r["op"] == op]


class FieldsZero(unittest.TestCase):
    def test_every_committed_verdict_matches_the_reference_check(self):
        recs = records("vf2.jsonl", "header_encode")
        self.assertEqual(len(recs), 200)
        for r in recs:
            h = Header.decode(bytes.fromhex(r["output"]["bytes"]))
            self.assertEqual(r["output"]["fields_zero"], check_fields_zero(h))

    def test_a_non_zero_set_hash_alone_is_not_zero(self):
        h = Header(height=5, producer=bytes(32), set_hash=bytes([1]) * 32)
        self.assertFalse(check_fields_zero(h))
        self.assertTrue(check_fields_zero(h.with_(set_hash=None)))
        self.assertTrue(check_fields_zero(h.with_(set_hash=bytes(32))))


class EmptyRounds(unittest.TestCase):
    def test_an_empty_round_records_no_election_and_applies_no_effect(self):
        p = scaled(4, election_check_rounds=1)
        res = worlds.run_world(p, [0, 1, 2, 3, 4, 5], [{"ranking": [4, 1, 2, 3, 0, 5], "offline": [0, 1, 2, 3]}])
        self.assertEqual(res["log"], [])
        self.assertEqual(res["rounds"], [[0, 0, 0, 0]])

    def test_the_effect_waits_for_a_round_with_an_opening_block(self):
        p = scaled(4, election_check_rounds=1)
        base = [{} for _ in range(8)]
        base[0]["ranking"] = [4, 1, 2, 3, 0, 5]
        plain = worlds.run_world(p, list(range(6)), base)
        eff = [e[1] for e in plain["log"] if e[0] == "effect"][0]
        rounds = [dict(ev) for ev in base]
        rounds[eff]["offline"] = list(range(6))
        res = worlds.run_world(p, list(range(6)), rounds)
        self.assertEqual([e[1] for e in res["log"] if e[0] == "effect"][0], eff + 1)
        self.assertNotIn(eff, [e[1] for e in res["log"] if e[0] in ("effect", "election")])


class OneSeat(unittest.TestCase):
    def test_a_weakened_gate_is_reported(self):
        # a stall: two of four seated validators are offline for four rounds, so nothing finalizes
        p = scaled(4, election_check_rounds=1)
        rounds = [{"ranking": [4, 5, 2, 3, 0, 1], "offline": [2, 3]}] + [{"offline": [2, 3]} for _ in range(3)]
        rounds += [{} for _ in range(4)]
        good = worlds.run_world(p, list(range(6)), rounds)
        self.assertTrue(good["one_seat"])
        self.assertTrue(all(e[1] >= 4 for e in good["log"] if e[0] == "effect"))
        weak = worlds.run_world(p, list(range(6)), rounds, gate=lambda pend, fin, start: start)
        self.assertEqual([e[1] for e in weak["log"] if e[0] == "effect"][:2], [2, 3])
        self.assertFalse(weak["one_seat"])


class Overflows(unittest.TestCase):
    def test_tally_refuses_heights_past_u32(self):
        p = scaled(4)
        t = Tally.anchored(p, U32_MAX - 1, range(4))
        t.apply(U32_MAX, 0, 0)
        with self.assertRaises(TallyOverflow):
            t.apply(U32_MAX + 1, 1, 0)
        self.assertEqual(t.tip, U32_MAX)
        with self.assertRaises(TallyOverflow):
            Tally.anchored(p, U32_MAX, range(4))

    def test_mhpf_equal_to_the_height_is_refused(self):
        t = Tally.anchored(scaled(4), 0, range(4))
        with self.assertRaises(TallyError):
            t.apply(1, 0, 1)

    def test_penalty_rounds_and_sequence(self):
        p = scaled(4, election_check_rounds=24)
        with self.assertRaises(Overflow):
            sc.jail_end_round(U32_MAX, p)
        with self.assertRaises(Overflow):
            sc.withheld_until_round(U32_MAX, p)
        self.assertEqual(sc.next_sequence(U32_MAX - 1), U32_MAX)
        with self.assertRaises(Overflow):
            sc.next_sequence(U32_MAX)


class RecoveryOvertaken(unittest.TestCase):
    def test_an_overtaken_record_is_void_whatever_its_sequence(self):
        r = rc.RecoveryRecord(100, 3, 1001, bytes(32), ())
        for seq in (0, 2, 3, 9):
            for anc in (True, False):
                self.assertEqual(rc.application_decision(r, parent_finalized=1075, parent_sequence=seq,
                                                         anchor_is_ancestor=anc), "void")

    def test_a_record_at_the_finalized_height_is_not_overtaken(self):
        r = rc.RecoveryRecord(100, 3, 1000, bytes(32), ())
        self.assertEqual(rc.application_decision(r, parent_finalized=1000, parent_sequence=3,
                                                 anchor_is_ancestor=True), "reject")
        self.assertEqual(rc.application_decision(r, parent_finalized=1000, parent_sequence=2,
                                                 anchor_is_ancestor=True), "apply")


class HeaderValidity(unittest.TestCase):
    base = dict(phase=vd.ENFORCED, height=90, mhp=0, set_hash=None, expected_mhp=0, expected_set_hash=None,
                reach=158, set_hash_kept=False)

    def test_rule_3_reads_the_chain_not_the_tally(self):
        # validator 5 forged at 10 and 60, left the seated set and re-entered: the tally record restarted
        t = Tally.anchored(scaled(4), 0, [0, 1, 2, 5])
        for h, v in enumerate([5, 1, 2, 0, 5], start=1):
            t.apply(h, v, {5: 1}.get(h, 0) if v == 5 else 0)
        t.seat_change(5, 3, t.tip + 1)
        t.seat_change(3, 5, t.tip + 1)
        self.assertEqual(t.val[5].last_own, 0)
        chain = [(1, 5), (2, 1), (3, 2), (4, 0), (5, 5)]
        self.assertEqual(vd.latest_own_on_chain(chain, 5), 5)
        res = vd.header_validity(**{**self.base, "height": 6}, mhpf=0, chain_latest_own=vd.latest_own_on_chain(chain, 5))
        self.assertEqual(res["invalid"], [3])
        wrong = vd.header_validity(**{**self.base, "height": 6}, mhpf=0, chain_latest_own=t.val[5].last_own)
        self.assertEqual(wrong["invalid"], [])           # what the tally's own record would have accepted

    def test_boundaries(self):
        b = dict(self.base, height=200)
        self.assertEqual(vd.header_validity(**b, mhpf=41, chain_latest_own=42)["invalid"], [3])
        self.assertEqual(vd.header_validity(**b, mhpf=42, chain_latest_own=42)["invalid"], [])
        self.assertEqual(vd.header_validity(**b, mhpf=0, chain_latest_own=41)["invalid"], [])
        self.assertEqual(vd.header_validity(**{**b, "height": 200}, mhpf=200, chain_latest_own=0)["invalid"], [1])
        shadow = vd.header_validity(**{**b, "phase": vd.SHADOW, "mhp": 5}, mhpf=0, chain_latest_own=150)
        self.assertEqual(shadow, {"invalid": [], "counted_only": [2, 3]})      # rule 3 is counted in the shadow
        low = vd.header_validity(**{**b, "phase": vd.SHADOW}, mhpf=41, chain_latest_own=42)
        self.assertEqual(low, {"invalid": [], "counted_only": [3]})
        for latest, mhpf in ((42, 42), (41, 0), (0, 0)):                       # equal, out of reach, no block: not counted
            self.assertEqual(vd.header_validity(**{**b, "phase": vd.SHADOW}, mhpf=mhpf, chain_latest_own=latest)["counted_only"], [])


class SetHashSequence(unittest.TestCase):
    def test_sequence_is_zero_until_enforcement(self):
        seats = [(bytes([i]) * 32, bytes([i + 100]) * 32) for i in range(5)]
        g = bytes(32)
        a = vd.header_set_hash(1, g, vd.SHADOW, 0, seats)
        self.assertEqual(vd.header_set_hash(1, g, vd.SHADOW, 9, seats), a)      # the count is ignored in the shadow
        self.assertEqual(vd.header_set_hash(1, g, vd.ENFORCED, 0, seats), a)    # sealed as sequence 0
        self.assertNotEqual(vd.header_set_hash(1, g, vd.ENFORCED, 1, seats), a)


if __name__ == "__main__":
    unittest.main()
