"""The real-header mode: a header is read from its 249 bytes, the identifier is the tagged hash of the bytes, the round comes from
the timestamp, and the rules are the abstract mode's, so that every proof the abstract records hold gives the same verdict over
real headers."""
import json
import os
import unittest

from finality_ref import authchain as ac, proofchain as pc, realproof as rp
from finality_ref.hashing import TAG_BLOCK_ID, th
from finality_ref.header import Header
from finality_ref.params import scaled
from finality_ref.rng import Rng

HERE = os.path.dirname(os.path.abspath(__file__))
VF6 = os.path.join(HERE, "..", "vectors", "vf6.jsonl")


def params_of(inp):
    q = inp["params"]
    return scaled(q["seats"], election_check_rounds=q["election_check_rounds"], reach=q["reach"], round_slots=q["round_slots"])


class RealHeaders(unittest.TestCase):
    def test_a_header_is_read_from_its_bytes(self):
        p = scaled(5, election_check_rounds=2)
        ch = ac.gen_chain(Rng(1), p, 12, rotations={2: [(1, "a1.1")]})
        proof = rp.from_abstract(ac.build_proof(ch, ac.initial_trust(p), 20), p, block_time=5)
        entry = proof["segments"][0][3]
        raw = bytes.fromhex(entry["header"])
        self.assertEqual(len(raw), 249)
        h = Header.decode(raw)
        a = rp.to_abstract(proof)["segments"][0][3]
        self.assertEqual((a["height"], a["mhpf"], a["producer"]), (h.height, h.mhpf, int.from_bytes(h.producer, "big")))
        self.assertEqual(a["set_hash"], h.set_hash.hex())
        self.assertEqual(a["prev"], h.previous_block.hex())
        self.assertEqual(a["id"], th(TAG_BLOCK_ID, raw).hex())            # the identifier is computed from the bytes
        self.assertEqual(a["round"], 1 + (h.timestamp // 5) // 5)

    def test_the_round_of_a_timestamp(self):
        self.assertEqual([rp.round_of(t, 5, 53) for t in (0, 264, 265, 529, 530)], [1, 1, 2, 2, 3])

    def test_the_set_hash_is_over_real_accounts_and_key_ids(self):
        binding = {"chain_id": 7, "genesis": "11" * 32}
        table = {a: rp.key_id("k%d" % a) for a in (3, 1)}
        want = pc.hash_of_set(7, bytes.fromhex("11" * 32), 4, [(bytes(31) + b"\x03", bytes.fromhex(table[3])),
                                                              (bytes(31) + b"\x01", bytes.fromhex(table[1]))]).hex()
        self.assertEqual(rp.real_table_hash(binding, 4, table), want)

    def test_honest_proofs_equal_the_abstract_verdict_and_the_full_replay(self):
        for seed in range(6):
            rng = Rng(seed + 90)
            p = scaled(5 + rng.below(3), election_check_rounds=1 + rng.below(3))
            ch = ac.gen_chain(rng, p, 14, rotations={2: [(1, "a1.1")]}, elections={3: (0, p.seats)})
            for t in range(2, len(ch["headers"]), 17):
                if ac.final_height_of(ch, t) is None:
                    continue
                proof = ac.build_proof(ch, ac.initial_trust(p), t)
                real = rp.from_abstract(proof, p)
                v = rp.verify_real(real, p, ch["binding"])
                self.assertTrue(v["ok"], (seed, t, v))
                self.assertEqual(v["finalizing_height"], ac.final_height_of(ch, t))
                self.assertEqual(v["target_id"], real["target_id"])

    def test_every_stored_honest_proof_of_the_old_form_gives_the_same_verdict_over_real_headers(self):
        # honest proofs only: a refused proof edited in one field and encoded as a header is a crafted header, which the
        # cross-check does not build (the list of security tests names it)
        same = 0
        with open(VF6) as f:
            for line in f:
                r = json.loads(line)
                if r["op"] != "verify_proof" or not r["output"]["ok"] or "records" in r["input"]["proof"]["trust"] \
                        or r["input"]["proof"].get("successor"):
                    continue
                p, proof, binding = params_of(r["input"]), r["input"]["proof"], r["input"]["binding"]
                v = rp.verify_real(rp.from_abstract(proof, p), p, binding)
                self.assertEqual((v["ok"], v["finalizing_height"]), (True, r["output"]["finalizing_height"]), r["note"])
                self.assertEqual(v["finalizing_height"], r["output"]["full_replay_height"])
                same += 1
        self.assertGreater(same, 14)

    def test_a_proof_for_another_chain_is_refused(self):
        p = scaled(5, election_check_rounds=2)
        ch = ac.gen_chain(Rng(1), p, 12)
        real = rp.from_abstract(ac.build_proof(ch, ac.initial_trust(p), 6), p)
        other = {"chain_id": ch["binding"]["chain_id"] + 1, "genesis": ch["binding"]["genesis"]}
        self.assertEqual(rp.verify_real(real, p, other)["reason"], "binding")


if __name__ == "__main__":
    unittest.main()

    def test_every_stored_honest_proof_with_records_gives_the_same_verdict_over_real_headers(self):
        """A trust with records (the point of the genesis block has them): the entrants of elections and the seats whose key
        updates are not final yet are silent, as the Rust verifier counts them, so the real mode gives the abstract mode's
        finalizing height for every honest proof that shows no record change (that event has no real form)."""
        same, silent = 0, 0
        with open(VF6) as f:
            for line in f:
                r = json.loads(line)
                proof = r["input"]["proof"]
                if r["op"] != "verify_proof" or not r["output"]["ok"] or "records" not in proof["trust"]:
                    continue
                if any(e["t"] == "record" for seg in proof["segments"] for h in seg for e in h["events"]):
                    continue
                p, binding = params_of(r["input"]), r["input"]["binding"]
                v = rp.verify_real(rp.from_abstract(proof, p), p, binding)
                self.assertEqual((v["ok"], v["finalizing_height"]), (True, r["output"]["finalizing_height"]), r["note"])
                same += 1
                silent += "silent" in r["note"] or "entrant" in r["note"]
        self.assertGreater(same, 50)
        self.assertGreater(silent, 5)

    def test_the_old_form_counts_an_entrants_headers_and_the_form_with_records_does_not(self):
        """The same chain and target, with and without the account records in the trust: the gate chains of the silent seat
        (an entrant whose election block is held final late) finalize at another height for the old form."""
        from finality_ref import earlyeffect as ee
        differ = 0
        for n in (4, 5):
            for seed in range(1, 40):
                made = ee.gate_chain(n, seed)
                if made is None:
                    continue
                p, ch = made
                for t in range(2, len(ch["headers"]), 3):
                    if ac.final_height_of(ch, t) is None:
                        continue
                    trust = ac.initial_trust(p, records=True)
                    proof = ac.build_proof(ch, trust, t)
                    if any(e["t"] == "record" for seg in proof["segments"] for h in seg for e in h["events"]):
                        continue
                    with_records = rp.verify_real(rp.from_abstract(proof, p), p, ch["binding"])
                    self.assertEqual((with_records["ok"], with_records["finalizing_height"]), (True, ac.final_height_of(ch, t)), (n, seed, t))
                    old = dict(proof, trust={k: v for k, v in proof["trust"].items() if k not in ("records", "records_from")})
                    again = rp.verify_real(rp.from_abstract(old, p), p, ch["binding"])
                    differ += (again["ok"], again["finalizing_height"]) != (True, ac.final_height_of(ch, t))
        self.assertGreater(differ, 0)

