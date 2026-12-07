"""The effect read before the election block is final, and the entrant no one binds (docs/finality.md section 15): an effect
header that names the table after the election ahead of the verifier's own count is accepted; every entrant adds no votes until the
header that seats it is final; a segment that ends before that is `segment_not_final`; a forged election on a real final block
gives nothing the prover's own seat alone does not."""
import copy
import unittest

from finality_ref import authchain as ac, earlyeffect as ee, proofchain as pc
from finality_ref.params import scaled
from finality_ref.rng import Rng


def two_effect_chains(seeds):
    for n in (4, 5):
        for seed in seeds:
            got = ee.gate_chain(n, seed)
            if got is not None:
                yield n, seed, got[0], got[1]


class EarlyEffect(unittest.TestCase):
    def test_every_block_final_for_the_verifier_is_proven_on_chains_with_two_elections(self):
        # the silent seat of a key update near the second election holds its finality a round behind the chain's effect: the
        # chain's honest effect header names the table after it ahead of the verifier's count (a refusal under the earlier gate)
        early = 0
        for n, seed, p, ch in two_effect_chains(range(1, 60)):
            trust = ac.initial_trust(p, records=True)
            top = ch["vfin"][-1]
            early += ch["fin"] != ch["vfin"]
            for target in range(1, top + 1):
                f = ac.final_height_of(ch, target)
                if f is None:
                    continue
                v = pc.verify(ac.build_proof(ch, trust, target), p, ch["binding"])
                self.assertTrue(v["ok"], (n, seed, target, v))
                self.assertEqual(v["finalizing_height"], f, (n, seed, target))
        self.assertGreater(early, 20)

    def test_the_proofs_the_earlier_gate_refused_are_accepted(self):
        # four seats, seed 47: the earlier gate refused the highest final block of this chain as `set_hash_mismatch`
        got = ee.gate_chain(4, 47)
        self.assertIsNotNone(got)
        p, ch = got
        top = ch["vfin"][-1]
        v = pc.verify(ac.build_proof(ch, ac.initial_trust(p, records=True), top), p, ch["binding"])
        self.assertTrue(v["ok"], v)
        self.assertEqual(v["finalizing_height"], ac.final_height_of(ch, top))

    def test_an_entrant_adds_no_votes_until_the_header_that_seats_it_is_final(self):
        p = scaled(4, election_check_rounds=1)
        ch = ac.gen_chain(Rng(2), p, 14, records=True, elections={2: (0, 5)})
        node = dict(ch, vfin=ch["fin"])
        self.assertTrue(all(g <= f for f, g in zip(ch["fin"], ch["vfin"])), "the verifier never counts ahead of the node")
        later = [t for t in range(1, ch["vfin"][-1] + 1) if ac.final_height_of(ch, t) > ac.final_height_of(node, t)]
        self.assertTrue(later, "the entrant's silence delays a finalizing header")
        trust = ac.initial_trust(p, records=True)
        for t in later:
            self.assertEqual(pc.verify(ac.build_proof(ch, trust, t), p, ch["binding"])["finalizing_height"], ac.final_height_of(ch, t))

    def test_a_segment_that_ends_before_the_election_block_is_final_is_segment_not_final(self):
        p, ch = ee.gate_chain(4, 47)
        q = ac.build_proof(ch, ac.initial_trust(p, records=True), ch["vfin"][-1])
        self.assertTrue(pc.verify(q, p, ch["binding"])["ok"])
        q = copy.deepcopy(q)
        del q["segments"][0][-1]
        self.assertEqual(pc.verify(q, p, ch["binding"])["reason"], "segment_not_final")

    def test_a_forged_election_gives_nothing_the_provers_own_seat_does_not(self):
        tried = accepted = 0
        for n in (4, 5):
            for seed in range(1, 25):
                p = scaled(n, election_check_rounds=1)
                ch = ac.gen_chain(Rng(seed), p, 14, records=True, stall={6: [2, 3], 7: [2, 3], 8: [2, 3]})
                for c in ee.forged_elections(ch, p):
                    v, w = pc.verify(c["proof"], p, ch["binding"]), pc.verify(c["control"], p, ch["binding"])
                    tried += 1
                    if v["ok"]:
                        accepted += 1
                        self.assertTrue(w["ok"] and w["finalizing_height"] == v["finalizing_height"], (n, seed, c["target"], v, w))
                    else:
                        self.assertFalse(w["ok"], (n, seed, c["target"], v, w))
        self.assertGreater(tried, 1000)
        self.assertGreater(accepted, 20)


if __name__ == "__main__":
    unittest.main()
