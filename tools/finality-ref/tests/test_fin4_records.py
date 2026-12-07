"""The account-record model of a proof (docs/finality.md section 15, authorization): a trust that carries records, record
changes as events, signers judged against the record before the event, an entrant that is unbound (judged on its flags)."""
import copy
import unittest

from finality_ref import authchain as ac, proofchain as pc
from finality_ref.params import scaled
from finality_ref.proofchain import addr_key
from finality_ref.rng import Rng


def chain5(seed=1, rounds=14, **kw):
    p = scaled(5, election_check_rounds=2)
    return p, ac.gen_chain(Rng(seed), p, rounds, records=True, **kw)


def proof_of(p, ch, target, trust=None):
    return ac.build_proof(ch, trust or ac.initial_trust(p, records=True), target)


def events_of(proof, kind):
    return [(si, hi, ei, e) for si, seg in enumerate(proof["segments"]) for hi, h in enumerate(seg)
            for ei, e in enumerate(h["events"]) if e["t"] == kind]


class RecordsInTheTrust(unittest.TestCase):
    def test_an_honest_chain_with_records_verifies_and_equals_the_full_replay(self):
        p, ch = chain5(rotations={2: [(1, "a1.1")]}, txs={3: [("record", 2, ac.rec_key("k2.1"))], 5: [("rotate", 2, "a2.1")]})
        proof = proof_of(p, ch, 40)
        v = pc.verify(proof, p, ch["binding"])
        self.assertTrue(v["ok"], v)
        self.assertEqual(v["finalizing_height"], ac.final_height_of(ch, 40))
        self.assertNotIn("cause", v)

    def test_a_rotation_is_judged_under_the_record_after_a_record_change(self):
        p, ch = chain5(txs={3: [("record", 1, ac.rec_key("k1.1"))], 5: [("rotate", 1, "a1.1")]})
        proof = proof_of(p, ch, 40)
        self.assertTrue(pc.verify(proof, p, ch["binding"])["ok"])
        (si, hi, ei, ev), = events_of(proof, "rotate")
        self.assertEqual(ev["signers"], ["k1.1"])
        for signers in ([addr_key(1)], ["k1.1", addr_key(1)], [], ["other"]):
            q = copy.deepcopy(proof)
            q["segments"][si][hi]["events"][ei]["signers"] = signers
            v = pc.verify(q, p, ch["binding"])
            self.assertEqual((v["ok"], v["reason"], v.get("cause")), (False, "event_unauthorized", "authorization"), signers)

    def test_a_key_and_a_second_key_both_sign(self):
        p, ch = chain5(txs={3: [("record", 1, ac.rec_two("k1.1", "s1.1"))], 5: [("rotate", 1, "a1.1")]})
        proof = proof_of(p, ch, 40)
        self.assertTrue(pc.verify(proof, p, ch["binding"])["ok"])
        (si, hi, ei, ev), = events_of(proof, "rotate")
        self.assertEqual(sorted(ev["signers"]), ["k1.1", "s1.1"])
        for signers in (["k1.1"], ["s1.1"], ["k1.1", "s1.1", "x"]):
            q = copy.deepcopy(proof)
            q["segments"][si][hi]["events"][ei]["signers"] = signers
            self.assertEqual(pc.verify(q, p, ch["binding"])["cause"], "authorization", signers)

    def test_a_multisig_needs_its_threshold_of_distinct_members(self):
        members = ["m1", "m2", "m3"]
        p, ch = chain5(txs={3: [("record", 1, ac.rec_multi(2, members))], 5: [("rotate", 1, "a1.1")]})
        proof = proof_of(p, ch, 40)
        self.assertTrue(pc.verify(proof, p, ch["binding"])["ok"])
        (si, hi, ei, ev), = events_of(proof, "rotate")
        self.assertEqual(ev["signers"], ["m1", "m2"])
        ok = (["m1", "m2"], ["m3", "m1"], ["m1", "m2", "m3"])
        bad = (["m1"], ["m1", "m1"], ["m1", "x"], [])
        for signers in ok + bad:
            q = copy.deepcopy(proof)
            q["segments"][si][hi]["events"][ei]["signers"] = signers
            v = pc.verify(q, p, ch["binding"])
            if signers in ok:
                self.assertTrue(v["ok"], signers)
            else:
                self.assertEqual((v["reason"], v["cause"]), ("event_unauthorized", "authorization"), signers)

    def test_two_record_changes_and_a_rotation_in_one_block_are_judged_in_block_order(self):
        p, ch = chain5(txs={3: [("record", 1, ac.rec_key("k1.1")), ("record", 1, ac.rec_key("k1.2")),
                                ("rotate", 1, "a1.1")]})
        proof = proof_of(p, ch, 40)
        self.assertTrue(pc.verify(proof, p, ch["binding"])["ok"])
        si, hi = [(si, hi) for si, seg in enumerate(proof["segments"]) for hi, h in enumerate(seg) if len(h["events"]) == 3][0]
        evs = proof["segments"][si][hi]["events"]
        self.assertEqual([e["t"] for e in evs], ["record", "record", "rotate"])
        self.assertEqual([e["signers"] for e in evs], [[addr_key(1)], ["k1.1"], ["k1.2"]])
        q = copy.deepcopy(proof)
        q["segments"][si][hi]["events"] = [evs[2], evs[0], evs[1]]       # the rotation first: the record before it is the old one
        v = pc.verify(q, p, ch["binding"])
        self.assertEqual((v["reason"], v["cause"]), ("event_unauthorized", "authorization"))

    def test_a_seated_entrant_is_unbound_and_judged_on_its_flags_only(self):
        p = scaled(5, election_check_rounds=2)
        ch = ac.gen_chain(Rng(2), p, 16, records=True, elections={2: (0, 5)}, txs={8: [("rotate", 5, "a5.1")]})
        self.assertTrue(ch["effects"] and ch["effects"][0][0] < 8)
        proof = proof_of(p, ch, 60)
        v = pc.verify(proof, p, ch["binding"])
        self.assertTrue(v["ok"], v)
        (si, hi, ei, ev), = events_of(proof, "rotate")
        self.assertEqual(ev["signers"], [addr_key(5)])
        for signers in (["a5.0"], [addr_key(2)], []):                       # its signers are never read
            q = copy.deepcopy(proof)
            q["segments"][si][hi]["events"][ei]["signers"] = signers
            self.assertEqual(pc.verify(q, p, ch["binding"]), v)
        for flag in ("inclusion", "possession"):                             # its two flags are
            q = copy.deepcopy(proof)
            q["segments"][si][hi]["events"][ei][flag] = False
            w = pc.verify(q, p, ch["binding"])
            self.assertEqual((w["reason"], w["cause"]), ("event_unauthorized", flag))

    def test_a_record_change_of_a_seated_entrant_has_no_effect(self):
        p = scaled(5, election_check_rounds=2)
        ch = ac.gen_chain(Rng(2), p, 16, records=True, elections={2: (0, 5)},
                          txs={8: [("record", 5, ac.rec_key("k5.1"))], 9: [("rotate", 5, "a5.1")]})
        proof = ac.build_proof(ch, ac.initial_trust(p, records=True), 60, successor=True)
        v = pc.verify(proof, p, ch["binding"])
        self.assertTrue(v["ok"], v)
        recs = [e["signers"] for _, _, _, e in events_of(proof, "rotate")]
        self.assertEqual(recs, [["k5.1"]])                                    # signed under its record on the chain
        self.assertEqual(dict((a, r) for a, r in v["successor"]["records"])[5], pc.UNBOUND)
        q = copy.deepcopy(proof)
        (si, hi, ei, ev), = events_of(q, "record")
        ev["possession"] = False
        self.assertEqual(pc.verify(q, p, ch["binding"])["cause"], "possession")

    def test_an_account_the_verifier_holds_no_record_for_is_judged_on_the_flags_then_refused(self):
        p, ch = chain5()
        proof = proof_of(p, ch, 10)
        ev = {"t": "rotate", "account": 9999, "key": "x", "inclusion": True, "possession": True, "signers": []}
        for flag, cause in (("inclusion", "inclusion"), ("possession", "possession")):
            q = copy.deepcopy(proof)
            q["segments"][-1][0]["events"] = [dict(ev, **{flag: False})]
            v = pc.verify(q, p, ch["binding"])
            self.assertEqual((v["reason"], v["cause"]), ("event_unauthorized", cause))
        q = copy.deepcopy(proof)
        q["segments"][-1][0]["events"] = [ev]
        self.assertEqual(pc.verify(q, p, ch["binding"])["reason"], "rotation_not_seated")

    def test_a_record_change_in_a_trust_without_records_is_a_shape_error(self):
        p, ch = chain5(txs={3: [("record", 1, ac.rec_key("k1.1"))]})
        proof = proof_of(p, ch, 40)
        old = copy.deepcopy(proof)
        del old["trust"]["records"], old["trust"]["records_from"]
        for seg in old["segments"]:
            for h in seg:
                for e in h["events"]:
                    e["auth"] = True
        self.assertEqual(pc.verify(old, p, ch["binding"])["reason"], "event_shape")

    def test_the_trust_at_a_height_carries_the_records_of_that_height(self):
        p, ch = chain5(txs={3: [("record", 1, ac.rec_key("k1.1"))]})
        top_final = ch["fin"][-1]
        t = ac.trust_at(ch, top_final)
        self.assertEqual(dict((a, r) for a, r in t["records"])[1], ac.rec_key("k1.1"))
        self.assertEqual(t["records_from"], 0)
        proof = ac.build_proof(ch, t, top_final + 1) if ac.final_height_of(ch, top_final + 1) else None
        if proof:
            self.assertTrue(pc.verify(proof, p, ch["binding"])["ok"])

    def test_the_old_form_of_a_trust_is_unchanged(self):
        p = scaled(5, election_check_rounds=2)
        ch = ac.gen_chain(Rng(1), p, 12, rotations={2: [(1, "a1.1")]})
        proof = ac.build_proof(ch, ac.initial_trust(p), 20)
        self.assertNotIn("records", proof["trust"])
        v = pc.verify(proof, p, ch["binding"])
        self.assertEqual(sorted(v), ["finalizing_height", "headers", "ok", "reason", "segments", "target_id"])

    def test_honest_proofs_with_records_equal_the_full_replay_and_every_edit_is_refused(self):
        verified = 0
        for seed in range(12):
            rng = Rng(seed + 500)
            p = scaled(5 + rng.below(3), election_check_rounds=1 + rng.below(3))
            n = p.seats
            txs, rot = {}, {}
            for r in range(2, 12):
                if rng.chance(300):
                    a = rng.below(n)
                    txs.setdefault(r, []).append(("record", a, ac.rec_key("k%d.%d" % (a, r))))
                if rng.chance(300):
                    a = rng.below(n)
                    rot.setdefault(r, []).append((a, "a%d.%d" % (a, r)))
            ch = ac.gen_chain(rng, p, 14, records=True, rotations=rot, txs=txs, elections={3: (0, n)})
            trust = ac.initial_trust(p, records=True)
            for t in range(1, len(ch["headers"]) + 1, max(1, len(ch["headers"]) // 5)):
                if ac.final_height_of(ch, t) is None:
                    continue
                proof = ac.build_proof(ch, trust, t)
                v = pc.verify(proof, p, ch["binding"])
                self.assertTrue(v["ok"], (seed, t, v))
                self.assertEqual(v["finalizing_height"], ac.final_height_of(ch, t))
                verified += 1
                for name, q, reason in ac.broken_variants(proof, p, ch):
                    w = pc.verify(q, p, ch["binding"])
                    self.assertEqual((w["ok"], w["reason"]), (False, reason), (seed, t, name))
        self.assertGreater(verified, 30)


if __name__ == "__main__":
    unittest.main()
