"""The successors the verifier's successor rule cannot see, and the recovery the rule for a chained client rests on: a successor
point is held unconfirmed until a proof from it verifies, and when a proof from it is refused `election_pending` or
`set_hash_mismatch` the proof from its predecessor, the point confirmed before, still verifies and gives the right successor.

The model has no chained client (the code that takes a successor as the next trusted point); these tests are the evidence for
the rule that client implementers must follow, as the cases of the findings B-1 (an election moved above the target) and N-1
(an election moved below it when finality catches up)."""
import copy
import unittest

from finality_ref import authchain as ac, proofchain as pc
from finality_ref.params import scaled
from finality_ref.rng import Rng


def normal(trust):
    t = copy.deepcopy(trust)
    t["pending_keys"] = sorted(t["pending_keys"], key=lambda x: (x[1], x[0], x[2]))
    return t


def move_election(ch, proof, h_from, h_to):
    """The proof with its target segment shown from height 1 and the election event moved from header h_from to header h_to."""
    hs = ch["headers"]
    last = proof["segments"][-1][-1]["height"]
    q = copy.deepcopy(proof)
    q["segments"] = [[copy.deepcopy(hs[i - 1]) for i in range(1, last + 1)]]
    seg = q["segments"][0]
    ev = [e for e in seg[h_from - 1]["events"] if e["t"] == "elect"][0]
    seg[h_from - 1]["events"] = [e for e in seg[h_from - 1]["events"] if e is not ev]
    seg[h_to - 1]["events"] = [dict(ev)] + seg[h_to - 1]["events"]
    ac.relink(q)
    return q


class SuccessorRecovery(unittest.TestCase):
    def check(self, p, ch, trust, moved, target, later, reason):
        v = pc.verify(moved, p, ch["binding"])
        self.assertTrue(v["ok"] and v["successor"] is not None, v)
        succ = v["successor"]
        self.assertNotEqual(normal(succ), normal(ac.trust_at(ch, target)))         # a successor the chain does not hold
        # held unconfirmed, the successor is no use: every honest proof from it is refused
        stuck = pc.verify(ac.build_proof(ch, succ, later, successor=True), p, ch["binding"])
        self.assertFalse(stuck["ok"])
        self.assertEqual(stuck["reason"], reason)
        # the predecessor still serves: the proof from it verifies and its successor is the chain's state at the target
        again = ac.build_proof(ch, trust, later, successor=True)
        w = pc.verify(again, p, ch["binding"])
        self.assertTrue(w["ok"], w)
        self.assertEqual(normal(w["successor"]), normal(ac.trust_at(ch, later)))

    def test_an_election_moved_above_the_target_leaves_a_successor_the_predecessor_recovers_from(self):
        # the probe chain of B-1: the election at 11 is shown at 16 (a check-round opener above the target, before the chain's own
        # effect at 21), targets 11..15: the successor lacks the election the chain holds
        p = scaled(5, election_check_rounds=1)
        ch = ac.gen_chain(Rng(1), p, 9, records=True, elections={3: (0, 5)})
        trust = ac.initial_trust(p, records=True)
        self.assertEqual(ch["effects"][0][1], 21)
        for target in range(11, 16):
            self.assertIsNotNone(ac.trust_at(ch, target)["election"], target)
            moved = move_election(ch, ac.build_proof(ch, trust, target, successor=True), 11, 16)
            self.check(p, ch, trust, moved, target, 25, "set_hash_mismatch")

    def test_an_election_moved_below_the_target_when_finality_catches_up_is_recovered_the_same_way(self):
        # the catch-up shape (N-1, the residual of the due rule): three of the five seats are down in rounds 2..4, so finality
        # stalls and then jumps; the chain's election at 8 is shown at 6, a check-round opener at or below the target 6. Both
        # blocks become final before the same round start, so its due start is the chain's own effect header: the proof is
        # accepted and its successor holds the election (height 6) that the chain does not hold at 6; every honest proof from it is
        # refused `election_pending`. The verifier cannot see it; the predecessor recovers.
        p = scaled(5, election_check_rounds=1)
        ch = ac.gen_chain(Rng(1), p, 14, records=True, elections={3: (0, 5)}, stall={r: [1, 2, 3] for r in range(2, 5)})
        trust = ac.initial_trust(p, records=True)
        target, h1, h2 = 6, 6, 8
        self.assertTrue(any(e["t"] == "elect" for e in ch["headers"][h2 - 1]["events"]))
        self.assertIsNone(ac.trust_at(ch, target)["election"])
        moved = move_election(ch, ac.build_proof(ch, trust, target, successor=True), h2, h1)
        self.assertEqual(pc.verify(moved, p, ch["binding"])["successor"]["election"]["height"], h1)
        self.check(p, ch, trust, moved, target, 12, "election_pending")

    def test_a_finality_stall_that_starts_before_the_moved_header_reaches_the_same_limit(self):
        # two of the five seats are down in rounds 1..3, before the moved header and across the chain's own election: both
        # election blocks become final at one header, so the due round start is the chain's own effect header. The check of the
        # finding: target 4, the election at 7 shown at 4. Accepted, with the pending election in the successor; refused after
        p = scaled(5, election_check_rounds=1)
        ch = ac.gen_chain(Rng(1), p, 14, records=True, elections={3: (0, 5)}, stall={r: [2, 3] for r in range(1, 4)})
        trust = ac.initial_trust(p, records=True)
        target, h1, h2 = 4, 4, 7
        self.assertTrue(any(e["t"] == "elect" for e in ch["headers"][h2 - 1]["events"]))
        self.assertIsNone(ac.trust_at(ch, target)["election"])
        moved = move_election(ch, ac.build_proof(ch, trust, target, successor=True), h2, h1)
        self.assertEqual(pc.verify(moved, p, ch["binding"])["successor"]["election"]["height"], h1)
        self.check(p, ch, trust, moved, target, 12, "election_pending")

    def test_an_honest_successor_is_confirmed_by_the_next_proof_from_it(self):
        p = scaled(5, election_check_rounds=2)
        ch = ac.gen_chain(Rng(4), p, 24, records=True, elections={2: (0, 5)})
        point, followed = ac.initial_trust(p, records=True), 0
        for target in (6, 9, 12, 15, 18, 22):
            v = pc.verify(ac.build_proof(ch, point, target, successor=True), p, ch["binding"])
            self.assertTrue(v["ok"], (target, v))
            if v["successor"] is not None:
                self.assertEqual(normal(v["successor"]), normal(ac.trust_at(ch, target)), target)
                point = v["successor"]
                followed += 1
        self.assertGreater(followed, 2)


if __name__ == "__main__":
    unittest.main()
