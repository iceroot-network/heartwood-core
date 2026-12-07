"""Branches an attacker with at most N - T keys of the trusted table can show: the progressive replacement of the keys of
honest accounts (refused for want of authorization, and shown to be accepted by the tally alone), and the fast-change
branches with an election at every round start (refused by the gate, by finality or by the one-election-at-a-time rule)."""
import unittest

from finality_ref import authchain as ac, forged as fg, proofchain as pc
from finality_ref.params import Params, scaled
from finality_ref.rng import Rng


def honest(p, rounds, seed=1):
    ch = ac.gen_chain(Rng(seed), p, rounds, records=True)
    return ch, ac.trust_at(ch, ch["fin"][-1])


class ProgressiveReplacement(unittest.TestCase):
    def check(self, p, attackers, victims):
        self.assertLessEqual(len(attackers), p.seats - p.threshold)             # at most N - T keys held
        self.assertGreaterEqual(len(attackers) + len(victims), p.threshold)     # with the victims' seats a threshold of keys
        ch, trust = honest(p, 6)
        b = fg.progressive_replacement(p, ch["binding"], trust, attackers, victims, 4)
        target = b.headers[0]["height"]
        proof = b.proof(target)
        v = pc.verify(proof, p, ch["binding"])
        self.assertEqual((v["ok"], v["reason"], v.get("cause")), (False, "event_unauthorized", "authorization"))
        # the branch's own tally finalizes its first block, and the verifier would accept it but for the authorization
        fin = b.finalizing_height(target)
        self.assertIsNotNone(fin)
        with fg.authorization_dropped():
            w = pc.verify(proof, p, ch["binding"])
        self.assertTrue(w["ok"], w)
        self.assertEqual(w["finalizing_height"], fin)
        self.assertEqual(pc.verify(proof, p, ch["binding"])["reason"], "event_unauthorized")      # the patch is gone

    def test_at_53_seats_17_keys_replace_19_accounts(self):
        self.check(Params(election_check_rounds=24), list(range(17)), list(range(17, 36)))

    def test_at_7_seats_2_keys_replace_3_accounts(self):
        self.check(scaled(7, election_check_rounds=2), [0, 1], [2, 3, 4])

    def test_one_key_short_of_a_threshold_finalizes_nothing(self):
        p = scaled(7, election_check_rounds=2)
        ch, trust = honest(p, 6)
        b = fg.progressive_replacement(p, ch["binding"], trust, [0, 1], [2, 3], 5)       # 4 keys of 5 needed
        self.assertIsNone(b.finalizing_height(b.headers[0]["height"]))

    def test_the_authorization_check_is_what_refuses_each_update(self):
        p = scaled(7, election_check_rounds=2)
        ch, trust = honest(p, 6)
        b = fg.progressive_replacement(p, ch["binding"], trust, [0, 1], [2, 3, 4], 4)
        proof = b.proof(b.headers[0]["height"])
        for flag in ("inclusion", "possession"):             # the flags are in order: the signers alone refuse
            for ev in proof["segments"][0][0]["events"]:
                self.assertTrue(ev[flag])


class FastChange(unittest.TestCase):
    def run_mode(self, cadence, mode, rounds, cut=False):
        p = Params(election_check_rounds=cadence)
        rounds_honest = 6 if cadence == 1 else 25
        ch = ac.gen_chain(Rng(0x6720 + cadence), p, rounds_honest, records=True)
        top = ch["fin"][-1]
        h = top if cadence == 1 else [x["height"] for x in ch["headers"] if x["round"] == 23 and x["height"] <= top][-1]
        trust = ac.trust_at(ch, h)
        b = fg.fast_change_branch(p, ch["binding"], trust, list(range(17)), rounds, mode)
        self.assertEqual(len(b.headers), 17 * rounds)
        target = b.headers[17 if cut else 0]["height"]
        proof = b.proof(target, cuts={b.headers[16]["height"]} if cut else ())
        self.assertIsNone(b.finalizing_height(b.headers[0]["height"]))       # 17 keys finalize nothing
        return pc.verify(proof, p, ch["binding"]), ch, trust

    def test_an_effect_shown_ahead_of_the_gate_is_read_and_the_entrants_it_seats_give_no_finality(self):
        for cadence in (1, 24):
            v, _, _ = self.run_mode(cadence, "effect_ahead", 3)
            # at cadence 24 the next election, at a round start that is not a check round, is what refuses it
            self.assertEqual(v["reason"], "target_not_final" if cadence == 1 else "election_not_check_round", cadence)

    def test_an_election_at_every_round_start_is_refused_by_the_rules(self):
        v, _, _ = self.run_mode(1, "honest_hash", 3)
        self.assertEqual(v["reason"], "election_pending")
        v, _, _ = self.run_mode(24, "honest_hash", 3)
        self.assertEqual(v["reason"], "election_not_check_round")
        v, _, _ = self.run_mode(24, "check_rounds", 25)
        self.assertEqual(v["reason"], "election_pending")

    def test_a_single_election_waits_for_a_finality_that_17_keys_cannot_give(self):
        for cadence in (1, 24):
            v, _, _ = self.run_mode(cadence, "single", 3)
            self.assertEqual(v["reason"], "target_not_final", cadence)
            v, _, _ = self.run_mode(cadence, "single", 3, cut=True)
            self.assertEqual(v["reason"], "segment_not_final", cadence)

    def test_the_honest_chain_proves_a_later_block_from_the_same_trusted_point(self):
        p = Params(election_check_rounds=1)
        ch, _ = honest(p, 8)
        trust = ac.trust_at(ch, ch["fin"][-1] - 80)
        target = trust["height"] + 10
        v = pc.verify(ac.build_proof(ch, trust, target), p, ch["binding"])
        self.assertTrue(v["ok"], v)


if __name__ == "__main__":
    unittest.main()
