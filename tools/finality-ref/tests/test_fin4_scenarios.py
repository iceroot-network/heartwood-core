"""Scenarios of the plan that the first records lacked: simultaneous rotations at 53 seats, elections delayed across several
checks at cadence 24, targets at the boundaries of a rotation's and an election's effect."""
import copy
import unittest

from finality_ref import authchain as ac, proofchain as pc
from finality_ref.params import Params, scaled
from finality_ref.rng import Rng


def full_check(tc, p, ch, trust, target):
    proof = ac.build_proof(ch, trust, target)
    v = pc.verify(proof, p, ch["binding"])
    tc.assertTrue(v["ok"], v)
    tc.assertEqual(v["finalizing_height"], ac.final_height_of(ch, target))
    return proof, v


class SimultaneousRotations(unittest.TestCase):
    def test_two_and_53_rotations_at_53_seats_verify_and_equal_the_full_replay(self):
        p = Params(election_check_rounds=24)
        for count in (2, 53):
            rot = {3: [(a, "a%d.1" % a) for a in range(count)]}
            ch = ac.gen_chain(Rng(0x6740 + count), p, 12, records=True, rotations=rot)
            proof, v = full_check(self, p, ch, ac.initial_trust(p, records=True), 400)
            events = [e for seg in proof["segments"] for h in seg for e in h["events"]]
            self.assertEqual(len(events), count)
            self.assertEqual(len({e["account"] for e in events}), count)
            self.assertEqual(ch["table"][0], "a0.1")

    def test_a_rotation_left_out_of_the_53_is_a_set_hash_mismatch_and_one_unauthorized_is_refused(self):
        p = Params(election_check_rounds=24)
        rot = {3: [(a, "a%d.1" % a) for a in range(53)]}
        ch = ac.gen_chain(Rng(0x6740 + 53), p, 12, records=True, rotations=rot)
        proof, _ = full_check(self, p, ch, ac.initial_trust(p, records=True), 400)
        seg, hi = [(s, i) for s, sg in enumerate(proof["segments"]) for i, h in enumerate(sg) if len(h["events"]) == 53][0]
        q = copy.deepcopy(proof)
        del q["segments"][seg][hi]["events"][17]
        self.assertEqual(pc.verify(q, p, ch["binding"])["reason"], "set_hash_mismatch")
        q = copy.deepcopy(proof)
        q["segments"][seg][hi]["events"][17]["signers"] = ["other"]
        v = pc.verify(q, p, ch["binding"])
        self.assertEqual((v["reason"], v["cause"]), ("event_unauthorized", "authorization"))


DELAYED = {
    "two_checks": ({24: (0, 53), 48: (1, 54)}, {r: list(range(13, 53)) for r in range(24, 50)}, 58, [48]),
    "three_checks": ({24: (0, 53), 48: (1, 54), 72: (2, 55)}, {r: list(range(4, 53)) for r in range(24, 74)}, 84, [48, 72]),
    "in_sequence": ({24: (0, 53), 48: (1, 54)}, {}, 56, []),
}


class DelayedElectionsAtCadence24(unittest.TestCase):
    """An election recorded at a check round that a stall then delays across the next checks: the checks in between find one
    pending and record nothing, and the proof still gives the full replay's finalizing height."""

    def chain(self, name):
        els, stall, rounds, skipped = DELAYED[name]
        p = Params(election_check_rounds=24)
        ch = ac.gen_chain(Rng(0x6750), p, rounds, records=True, elections=els, stall=stall)
        self.assertEqual(ch["skipped"], skipped)
        return p, ch

    def test_a_stall_across_checks_delays_the_effect_and_the_proof_agrees_with_the_full_replay(self):
        for name in ("two_checks", "three_checks"):
            p, ch = self.chain(name)
            eff_round, eff_height = ch["effects"][0][:2]
            self.assertGreater(eff_round, 49 if name == "two_checks" else 73)          # in force only after the stall
            full_check(self, p, ch, ac.initial_trust(p, records=True), eff_height + 60)

    def test_two_elections_in_sequence_at_cadence_24(self):
        p, ch = self.chain("in_sequence")
        self.assertEqual(len(ch["effects"]), 2)
        full_check(self, p, ch, ac.initial_trust(p, records=True), ch["effects"][1][1] + 60)

    def test_the_skipped_check_cannot_be_shown_as_an_election(self):
        p, ch = self.chain("two_checks")
        proof, _ = full_check(self, p, ch, ac.initial_trust(p, records=True), ch["effects"][0][1] + 60)
        q = copy.deepcopy(proof)
        opener = [h for seg in q["segments"] for i, h in enumerate(seg) if h["round"] == 48 and (i == 0 or seg[i - 1]["round"] == 47)][0]
        opener["events"].append({"t": "elect", "leaving": 1, "entering": 54, "key": "a54.0", "auth": True})
        ac.relink(q)
        self.assertEqual(pc.verify(q, p, ch["binding"])["reason"], "election_pending")


def of_round(ch, rnd, last=False):
    hs = [h["height"] for h in ch["headers"] if h["round"] == rnd]
    return hs[-1] if last else hs[0]


class BoundaryTargets(unittest.TestCase):
    """Targets next to the effect of a rotation or an election: the block that carries it, the first block of the round after
    and the first block of the round it takes effect in."""

    def setUp(self):
        self.p = scaled(5, election_check_rounds=2)

    def test_a_rotation_in_a_rounds_first_block_takes_effect_in_the_next_round(self):
        ch = ac.gen_chain(Rng(0x6760), self.p, 16, records=True, rotations={3: [(a, "a%d.1" % a) for a in range(5)]})
        for target, new in ((of_round(ch, 3), False), (of_round(ch, 3, True), False), (of_round(ch, 4), True)):
            proof, _ = full_check(self, self.p, ch, ac.initial_trust(self.p, records=True), target)
            hd = {h["height"]: h for seg in proof["segments"] for h in seg}[target]
            self.assertEqual(hd["key"], "a%d.%d" % (hd["producer"], 1 if new else 0), target)

    def test_a_rotation_in_a_rounds_last_block_takes_effect_in_the_round_after_the_next(self):
        ch = ac.gen_chain(Rng(0x6761), self.p, 16, records=True, rotations_last={3: [(a, "a%d.1" % a) for a in range(5)]})
        for target, new in ((of_round(ch, 3, True), False), (of_round(ch, 4), False), (of_round(ch, 5), True)):
            proof, _ = full_check(self, self.p, ch, ac.initial_trust(self.p, records=True), target)
            hd = {h["height"]: h for seg in proof["segments"] for h in seg}[target]
            self.assertEqual(hd["key"], "a%d.%d" % (hd["producer"], 1 if new else 0), target)

    def test_an_election_effect_round_boundary(self):
        ch = ac.gen_chain(Rng(0x6762), self.p, 16, records=True, elections={2: (0, 5)})
        eff_round, eff_height = ch["effects"][0][:2]
        for target in (eff_height - 1, eff_height, of_round(ch, eff_round + 1)):
            full_check(self, self.p, ch, ac.initial_trust(self.p, records=True), target)
        proof, _ = full_check(self, self.p, ch, ac.initial_trust(self.p, records=True), eff_height)
        hd = {h["height"]: h for seg in proof["segments"] for h in seg}[eff_height]
        self.assertEqual(hd["round"], eff_round)
        self.assertNotEqual(hd["producer"], 0)               # the leaving seat does not forge in the effect round


if __name__ == "__main__":
    unittest.main()
