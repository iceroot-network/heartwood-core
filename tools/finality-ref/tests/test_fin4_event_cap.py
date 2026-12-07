"""The most events one header may carry: 256, and every count above a limit is the one code `proof_limit`."""
import unittest

from finality_ref import authchain as ac, proofchain as pc
from finality_ref.params import scaled
from finality_ref.rng import Rng


def chain_with(count):
    p = scaled(5, election_check_rounds=2)
    txs = {3: [("record", 1, ac.rec_key("k1.%d" % i)) for i in range(count)]}
    return p, ac.gen_chain(Rng(3), p, 14, records=True, txs=txs)


class EventCap(unittest.TestCase):
    def test_the_limit_is_256(self):
        self.assertEqual(pc.MAX_EVENTS, 256)
        self.assertIn("proof_limit", pc.REASONS)

    def test_a_header_with_256_events_is_accepted_and_one_with_257_is_proof_limit(self):
        for count, ok in ((255, True), (256, True), (257, False), (300, False)):
            p, ch = chain_with(count)
            self.assertEqual(max(len(h["events"]) for h in ch["headers"]), count)
            proof = ac.build_proof(ch, ac.initial_trust(p, records=True), 40)
            v = pc.verify(proof, p, ch["binding"])
            self.assertEqual(v["ok"], ok, (count, v))
            if ok:
                self.assertEqual(v["finalizing_height"], ac.final_height_of(ch, 40))
            else:
                self.assertEqual(v["reason"], "proof_limit")
                self.assertNotIn("cause", v)

    def test_the_cap_is_judged_before_any_event(self):
        # the over-cap header's first event is itself unauthorized: the count is the reason
        p, ch = chain_with(257)
        proof = ac.build_proof(ch, ac.initial_trust(p, records=True), 40)
        for seg in proof["segments"]:
            for h in seg:
                if len(h["events"]) == 257:
                    h["events"][0]["inclusion"] = False
        self.assertEqual(pc.verify(proof, p, ch["binding"])["reason"], "proof_limit")


if __name__ == "__main__":
    unittest.main()
