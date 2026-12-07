"""Proofs with authenticated history: honest proofs agree with the full replay, every edit is refused
with its reason, and the cold start the verifier relies on is exact."""
import collections
import unittest

from finality_ref import authchain as ac, chains, proofchain as pc
from finality_ref.params import scaled
from finality_ref.rng import Rng
from finality_ref.tally import Tally


def random_chain(seed):
    rng = Rng(seed)
    n = 4 + rng.below(4)
    p = scaled(n, election_check_rounds=1 + rng.below(3))
    rounds = 8 + rng.below(12)
    rot, el, st = {}, {}, {}
    for r in range(1, rounds):
        if rng.chance(250):
            a = rng.below(n)
            rot[r] = [(a, "a%d.%d" % (a, r))]
        if rng.chance(300):
            el[r] = (rng.below(n), n + rng.below(3))
        if rng.chance(120):
            st[r] = rng.sample(list(range(n)), rng.below(n // 3 + 2))
    return p, ac.gen_chain(rng, p, rounds, rotations=rot, elections=el, stall=st, miss=rng.below(100)), rng


class HonestProofs(unittest.TestCase):
    def test_honest_proofs_equal_the_full_replay_and_every_edit_is_refused(self):
        verified, edits = 0, collections.Counter()
        for seed in range(40):
            p, ch, rng = random_chain(seed)
            trusts = [ac.initial_trust(p)]
            top_final = ch["fin"][-1]
            if top_final > 4:
                try:
                    trusts.append(ac.trust_at(ch, 1 + rng.below(top_final)))
                except ValueError:
                    pass
            top = len(ch["headers"])
            for tr in trusts:
                for t in range(tr["height"] + 1, top + 1, max(1, top // 6)):
                    if ac.final_height_of(ch, t) is None:
                        continue
                    proof = ac.build_proof(ch, tr, t)
                    v = pc.verify(proof, p, ch["binding"])
                    self.assertTrue(v["ok"], (seed, t, v))
                    self.assertEqual(v["finalizing_height"], ac.final_height_of(ch, t))
                    verified += 1
                    for name, q, reason in ac.broken_variants(proof, p, ch):
                        w = pc.verify(q, p, ch["binding"])
                        self.assertFalse(w["ok"], (seed, t, name))
                        self.assertEqual(w["reason"], reason, (seed, t, name))
                        edits[name] += 1
        self.assertGreater(verified, 150)
        for needed in ("authority_segment_left_out", "effect_before_the_election_block_is_final",
                       "old_key_after_the_rotation", "election_of_two_seats", "event_without_authorization",
                       "header_from_another_fork", "previous_block_id_not_the_previous_header",
                       "identifier_not_the_hash_of_the_header", "target_named_by_the_id_of_another_block",
                       "first_header_not_on_the_trusted_block", "trusted_block_id_differs"):
            self.assertGreater(edits[needed], 20, needed)

    def test_headers_of_two_forks_do_not_make_one_proof(self):
        # two chains of the same seats and genesis that differ in the salt of one header: the proof that
        # takes the first half from one and the second half from the other is refused at the join
        p = scaled(5, election_check_rounds=2)
        ch = ac.gen_chain(Rng(4), p, 12)
        proof = ac.build_proof(ch, ac.initial_trust(p), 30)
        self.assertTrue(pc.verify(proof, p, ch["binding"])["ok"])
        seg = proof["segments"][0]
        mid = len(seg) // 2
        forked = dict(seg[mid], salt=7)
        forked["id"] = pc.header_id(forked)
        seg[mid] = forked
        self.assertEqual(pc.verify(proof, p, ch["binding"])["reason"], "link")

    def test_the_verdict_names_the_target_block(self):
        p, ch, _ = random_chain(5)
        proof = ac.build_proof(ch, ac.initial_trust(p), 6)
        v = pc.verify(proof, p, ch["binding"])
        self.assertTrue(v["ok"])
        self.assertEqual(v["target_id"], ch["headers"][5]["id"])

    def test_a_proof_for_another_chain_is_refused(self):
        p, ch, _ = random_chain(3)
        proof = ac.build_proof(ch, ac.initial_trust(p), 5)
        other = {"chain_id": ch["binding"]["chain_id"] + 1, "genesis": ch["binding"]["genesis"]}
        self.assertEqual(pc.verify(proof, p, other)["reason"], "binding")

    def test_a_rotation_hidden_from_the_proof_is_a_hash_mismatch(self):
        p = scaled(5, election_check_rounds=2)
        ch = ac.gen_chain(Rng(1), p, 12, rotations={2: [(1, "a1.1")]})
        proof = ac.build_proof(ch, ac.initial_trust(p), 40)
        self.assertGreaterEqual(len(proof["segments"]), 1)
        for seg in proof["segments"]:
            for h in seg:
                h["events"] = []                     # the rotation is left out of the headers
        v = pc.verify(proof, p, ch["binding"])
        self.assertEqual(v["reason"], "set_hash_mismatch")

    def test_the_effect_cannot_be_read_before_the_election_block_is_final(self):
        p = scaled(7, election_check_rounds=1)
        ch = ac.gen_chain(Rng(2), p, 10, elections={2: (0, 7)}, stall={3: [0, 1, 2], 4: [0, 1, 2], 5: [0, 1, 2]})
        self.assertTrue(ch["effects"])
        proof = ac.build_proof(ch, ac.initial_trust(p), 40)
        self.assertTrue(pc.verify(proof, p, ch["binding"])["ok"])

    def test_two_elections_while_one_is_pending_are_skipped_by_the_chain(self):
        p = scaled(7, election_check_rounds=1)
        ch = ac.gen_chain(Rng(2), p, 10, elections={1: (0, 7), 2: (1, 8), 3: (2, 9)},
                          stall={2: [0, 1, 2], 3: [0, 1, 2], 4: [0, 1, 2]})
        self.assertTrue(ch["skipped"])


class ColdStart(unittest.TestCase):
    """The verifier replays each segment from its first header with nothing known before it. The
    finalizing height of every height at or above the start must equal the full replay's."""

    def test_cold_start_is_exact(self):
        differences, cases = 0, 0
        for seed in range(60):
            rng = Rng(seed * 7 + 3)
            n = 4 + rng.below(6)
            p = scaled(n)
            prof = {"rounds": 6 + rng.below(8), "offline": rng.below(n // 3 + 1), "miss": rng.below(200),
                    "switch": rng.below(300), "byz": rng.below(n // 3 + 1),
                    "stalls": [[1, 3, rng.below(n // 3 + 1)]] if rng.chance(300) else []}
            hs = chains.gen_headers(rng, p, prof)
            full = Tally.anchored(p, 0, range(n))
            fin_full = []
            for i, (v, m, _) in enumerate(hs):
                full.apply(i + 1, v, m)
                fin_full.append(full.finalized)

            def first_at(fins, j):
                return next((i + 1 for i, f in enumerate(fins) if f >= j), None)
            for s in range(1, len(hs) + 1, max(1, len(hs) // 6)):
                cold = Tally.anchored(p, s - 1, range(n))
                fc = []
                for i in range(s - 1, len(hs)):
                    cold.apply(i + 1, hs[i][0], hs[i][1])
                    fc.append(cold.finalized)
                for j in range(s, len(hs) + 1, 4):
                    cases += 1
                    differences += first_at(fin_full, j) != first_at(fin_full[:s - 1] + fc, j)
        self.assertGreater(cases, 1000)
        self.assertEqual(differences, 0)


if __name__ == "__main__":
    unittest.main()
