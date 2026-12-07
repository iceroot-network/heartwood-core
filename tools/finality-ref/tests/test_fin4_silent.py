"""The silent seat (docs/finality.md section 15): an unbound seat (one that entered by election) is judged on its inclusion
and possession flags only, its record changes have no effect, and its headers add no votes while a key update of it is in
force and not yet final. An entrant whose record changed before its election is proven; a forged update of an unbound seat
above the finalized height leaves the finalizing height unchanged or gives `target_not_final`, never an earlier height."""
import copy
import unittest

from finality_ref import authchain as ac, proofchain as pc, silentseat as ss
from finality_ref.params import scaled
from finality_ref.proofchain import addr_key
from finality_ref.rng import Rng
from finality_ref.tally import Tally, TallyError


def entrant_chain():
    """Account 5 changes its record while it holds no seat (round 1), is elected in round 2 and seated in round 4, then
    changes its record again and updates its consensus key, each signed under its record on the chain."""
    p = scaled(4, election_check_rounds=2)
    txs = {1: [("record", 5, ac.rec_key("k5.0"))], 6: [("record", 5, ac.rec_two("k5.0", "s5.0"))], 8: [("rotate", 5, "a5.1")]}
    return p, ac.gen_chain(Rng(3), p, 16, records=True, elections={2: (0, 5)}, txs=txs)


def stalled_chain():
    """Four seats; account 5 replaces 0 by election; then 2, 3 and 5 are offline for three rounds, so that only 1 (the
    prover's seat) produces."""
    p = scaled(4, election_check_rounds=2)
    return p, ac.gen_chain(Rng(1), p, 14, records=True, elections={2: (0, 5)},
                           stall={6: [2, 3, 5], 7: [2, 3, 5], 8: [2, 3, 5]})


class SilentSeat(unittest.TestCase):
    def test_an_entrant_whose_record_changed_before_its_election_is_proven_at_every_target(self):
        p, ch = entrant_chain()
        self.assertEqual(ch["effects"][0][3], 5)
        trust = ac.initial_trust(p, records=True)
        top = ch["vfin"][-1]
        shown = 0
        for target in range(1, top + 1):
            proof = ac.build_proof(ch, trust, target)
            v = pc.verify(proof, p, ch["binding"])
            self.assertTrue(v["ok"], (target, v))
            self.assertEqual(v["finalizing_height"], ac.final_height_of(ch, target))
            shown += sum(1 for s in proof["segments"] for h in s for e in h["events"] if e.get("account") == 5)
        self.assertGreater(shown, 0)
        # the entrant's events are signed under its record on the chain, never its address key
        proof = ac.build_proof(ch, trust, top, successor=False)
        signers = [e["signers"] for s in proof["segments"] for h in s for e in h["events"] if e.get("account") == 5]
        self.assertEqual(signers, [["k5.0"], ["k5.0", "s5.0"]])

    def test_the_entrants_events_are_not_signed_by_its_address_key(self):
        # under a record 00 for the entrant these events would be refused (record_unknown)
        p, ch = entrant_chain()
        trust = ac.initial_trust(p, records=True)
        proof = ac.build_proof(ch, trust, ch["vfin"][-1])
        self.assertTrue(pc.verify(proof, p, ch["binding"])["ok"])
        for seg in proof["segments"]:
            for h in seg:
                for e in h["events"]:
                    if e.get("account") == 5:
                        self.assertNotEqual(e["signers"], [addr_key(5)])

    def test_a_record_change_of_an_unbound_seat_has_no_effect_and_a_change_to_unbound_is_a_shape_error(self):
        p, ch = entrant_chain()
        top = max(t for t in range(1, ch["vfin"][-1] + 1) if ac.final_height_of(ch, t) <= len(ch["headers"]) - 12)
        proof = ac.build_proof(ch, ac.initial_trust(p, records=True), top, successor=True)
        v = pc.verify(proof, p, ch["binding"])
        self.assertTrue(v["ok"], v)
        self.assertEqual(dict((a, r) for a, r in v["successor"]["records"])[5], pc.UNBOUND)
        self.assertTrue(pc.record_ok(pc.UNBOUND))
        q = copy.deepcopy(proof)
        for seg in q["segments"]:
            for h in seg:
                for e in h["events"]:
                    if e["t"] == "record":
                        e["record"] = pc.UNBOUND
        self.assertEqual(pc.verify(q, p, ch["binding"])["reason"], "event_shape")

    def test_a_silent_seat_delays_the_finalizing_header_and_a_proof_cut_at_the_nodes_is_not_final(self):
        p, ch = entrant_chain()
        delayed = [i + 1 for i, (f, g) in enumerate(zip(ch["fin"], ch["vfin"])) if f != g]
        self.assertTrue(delayed, "the entrant's update in force before its block is final delays the verifier's count")
        self.assertTrue(all(g <= f for f, g in zip(ch["fin"], ch["vfin"])), "the verifier never counts ahead of the node")
        node = dict(ch, vfin=ch["fin"])
        trust = ac.initial_trust(p, records=True)
        later = 0
        for target in range(1, ch["vfin"][-1] + 1):
            f_node, f_ver = ac.final_height_of(node, target), ac.final_height_of(ch, target)
            self.assertGreaterEqual(f_ver, f_node)
            if f_ver == f_node:
                continue
            later += 1
            cut = pc.verify(ac.build_proof(node, trust, target), p, ch["binding"])
            self.assertIn(cut["reason"], ("target_not_final", "segment_not_final"), target)
            full = pc.verify(ac.build_proof(ch, trust, target), p, ch["binding"])
            self.assertEqual(full["finalizing_height"], f_ver)
        self.assertGreater(later, 0)

    def test_no_successor_point_while_the_extension_counts_a_silent_seat(self):
        p, ch = entrant_chain()
        node = dict(ch, vfin=ch["fin"])
        trust = ac.initial_trust(p, records=True)
        refused = given = 0
        for target in range(1, ch["vfin"][-1] + 1):
            try:
                short = ac.build_proof(node, trust, target, successor=True)
                full = ac.build_proof(ch, trust, target, successor=True)
            except ValueError:
                continue
            if short == full:
                continue
            v = pc.verify(short, p, ch["binding"])
            w = pc.verify(full, p, ch["binding"])
            self.assertTrue(w["ok"] and w["successor"] is not None, (target, w))
            if v["ok"]:
                self.assertIsNone(v["successor"], target)
                refused += 1
            given += 1
        self.assertGreater(given, 0)
        self.assertGreater(refused, 0)

    def test_the_pass_over_moves_only_the_tip(self):
        p = scaled(4)
        t = Tally.anchored(p, 0, [0, 1, 2, 3])
        t.apply(1, 0, 0)
        before = (dict(t.prevotes), dict(t.precommits), t.finalized, t.expected)
        t.pass_over(2, 1, 0)
        self.assertEqual(t.tip, 2)
        self.assertEqual((dict(t.prevotes), dict(t.precommits), t.finalized, t.expected), before)
        for args in ((2, 1, 0), (3, 1, 3), (3, 9, 0)):
            with self.assertRaises(TallyError):
                t.pass_over(*args)


class ForgedUpdateAboveTheFinalizedHeight(unittest.TestCase):
    """Condition (c): a forged update of the unbound seat 5 in a block of the prover's seat 1, above the finalized height."""

    def cases(self, signers):
        p, ch = stalled_chain()
        trust = ac.trust_at(ch, 15)
        self.assertEqual(dict((a, r) for a, r in trust["records"])[5], pc.UNBOUND)
        for target in range(16, 24):
            honest = ac.final_height_of(ch, target)
            proof = ac.build_proof(ch, trust, target)
            self.assertEqual(pc.verify(proof, p, ch["binding"])["finalizing_height"], honest)
            for x in range(target + 1, honest + 2):
                if ch["vfin"][x - 2] >= x or ch["tables"][x - 2][2]:
                    continue
                if x == honest + 1:
                    proof = ac.build_proof(ch, trust, target)
                q = ss.forged_branch(ch, proof, x, 1, 5, "forged", signers)
                yield p, ch, target, honest, x, q

    def check(self, signers):
        counted = unchanged = not_final = 0
        for p, ch, target, honest, x, q in self.cases(signers):
            v = pc.verify(q, p, ch["binding"])
            if v["ok"]:
                self.assertEqual(v["finalizing_height"], honest, (target, x))
                unchanged += 1
            else:
                self.assertEqual(v["reason"], "target_not_final", (target, x, v))
                not_final += 1
            w = pc.verify(ss.option_one(q, 5, signers), p, ch["binding"])
            if w["ok"] and not v["ok"]:
                counted += 1                       # a carried record counts the forged key
        self.assertGreater(not_final, 0)
        self.assertGreater(unchanged, 0)
        self.assertGreater(counted, 0)

    def test_signed_by_a_key_of_the_provers_choice(self):
        self.check(["forger"])

    def test_signed_under_another_accounts_record(self):
        self.check([addr_key(2)])


if __name__ == "__main__":
    unittest.main()
