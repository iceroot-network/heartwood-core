"""A node's answer of /finality/proof judged by the real-header mode: the converter reads the proof's bytes (docs/finality.md
section 15), and the verdict is the one realproof gives the same proof as fields."""
import io
import json
import unittest

from finality_ref import authchain as ac, realanswer as ra, realproof as rp
from finality_ref.cli import main as cli_main
from finality_ref.hashing import th
from finality_ref.params import scaled
from finality_ref.rng import Rng


def encode(real, binding, trusted_height):
    """The proof bytes of a real proof without updates (the dictionary empty, every witness zero)."""
    out = bytearray([1]) + binding["chain_id"].to_bytes(8, "little") + bytes.fromhex(binding["genesis"])
    out += trusted_height.to_bytes(4, "little") + bytes.fromhex(real["trust"]["id"])
    out += real["target"].to_bytes(4, "little") + bytes.fromhex(real["target_id"])
    out += (0).to_bytes(2, "little") + bytes([len(real["segments"])])
    for seg in real["segments"]:
        out += len(seg).to_bytes(2, "little")
        for entry in seg:
            out += bytes.fromhex(entry["header"]) + bytes(3312) + bytes([len(entry["events"])])
            for ev in entry["events"]:
                assert ev["t"] == "elect"
                out += b"\x02" + bytes.fromhex(ev["leaving"]) + bytes.fromhex(ev["entering"]) + bytes.fromhex(ev["key"])
    return bytes(out)


def answer_doc(real, p, binding, block_time=5):
    trusted_height = real["trust"]["height"]
    doc = {"answer": {"proof": encode(real, binding, trusted_height).hex(),
                      "target": {"index": real["target"], "hash": real["target_id"]},
                      "trusted": {"index": trusted_height, "hash": real["trust"]["id"]}},
           "successor": False, "binding": binding,
           "params": {"seats": p.seats, "threshold": p.threshold, "reach": p.reach, "round_slots": p.round_slots,
                      "election_check_rounds": p.election_check_rounds, "block_time": block_time},
           "trust": real["trust"],
           "verdicts": {"signed_by": [[e["signed_by"] for e in seg] for seg in real["segments"]],
                        "auth": [[[] for _ in seg] for seg in real["segments"]]}}
    return doc


def honest(seed):
    rng = Rng(seed + 300)
    p = scaled(5 + rng.below(3), election_check_rounds=1 + rng.below(3))
    ch = ac.gen_chain(rng, p, 14, elections={3: (0, p.seats)})
    return p, ch


class RealAnswers(unittest.TestCase):
    def test_an_answer_gets_the_verdict_of_its_proof_as_fields(self):
        judged = 0
        for seed in range(4):
            p, ch = honest(seed)
            for t in range(2, len(ch["headers"]), 13):
                if ac.final_height_of(ch, t) is None:
                    continue
                real = rp.from_abstract(ac.build_proof(ch, ac.initial_trust(p), t), p)
                want = rp.verify_real(real, p, ch["binding"])
                got = ra.judge(answer_doc(real, p, ch["binding"]))
                self.assertTrue(want["ok"], want)
                self.assertEqual((got["ok"], got["finalizing_height"]), (True, want["finalizing_height"]), (seed, t))
                judged += 1
        self.assertGreater(judged, 10)

    def test_the_command_reads_one_answer_per_line(self):
        p, ch = honest(1)
        t = next(t for t in range(2, len(ch["headers"])) if ac.final_height_of(ch, t) is not None)
        doc = answer_doc(rp.from_abstract(ac.build_proof(ch, ac.initial_trust(p), t), p), p, ch["binding"])
        out = io.StringIO()
        self.assertEqual(ra.main(io.StringIO(json.dumps(doc) + "\n\n" + json.dumps(doc) + "\n"), out), 0)
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(all(json.loads(x)["ok"] for x in lines))
        self.assertTrue(callable(cli_main))

    def test_another_chain_trusted_block_or_target_is_refused(self):
        p, ch = honest(2)
        t = next(t for t in range(2, len(ch["headers"])) if ac.final_height_of(ch, t) is not None)
        real = rp.from_abstract(ac.build_proof(ch, ac.initial_trust(p), t), p)
        doc = answer_doc(real, p, ch["binding"])
        other = dict(doc, binding=dict(ch["binding"], chain_id=ch["binding"]["chain_id"] + 1))
        self.assertEqual(ra.judge(other)["reason"], "binding")
        moved = dict(doc, trust=dict(doc["trust"], height=doc["trust"]["height"] + 1))
        self.assertEqual(ra.judge(moved)["reason"], "trust_mismatch")
        named = dict(doc, answer=dict(doc["answer"], target={"index": t, "hash": "00" * 32}))
        self.assertEqual(ra.judge(named)["reason"], "target_id")

    def test_bytes_the_converter_cannot_read_are_event_shape(self):
        p, ch = honest(3)
        t = next(t for t in range(2, len(ch["headers"])) if ac.final_height_of(ch, t) is not None)
        doc = answer_doc(rp.from_abstract(ac.build_proof(ch, ac.initial_trust(p), t), p), p, ch["binding"])
        for proof in (doc["answer"]["proof"] + "00", doc["answer"]["proof"][:-2], "02" + doc["answer"]["proof"][2:]):
            self.assertEqual(ra.judge(dict(doc, answer=dict(doc["answer"], proof=proof)))["reason"], "event_shape")

    def test_an_update_is_read_from_its_transaction(self):
        sender, key = bytes(range(32)), bytes([7]) * 1952
        tx = (bytes([1]) + (2).to_bytes(4, "little") + (4).to_bytes(2, "little") + (9).to_bytes(8, "little") + sender
              + bytes(16) + bytes([0]) + bytes([2]) + bytes([2]) + (1952).to_bytes(2, "little") + key + bytes(3311))
        self.assertEqual(ra.update_of(tx), (sender.hex(), th(b"heartwood/key-id/v1", b"\x02" + key).hex()))
        with self.assertRaises(ra.Shape):
            ra.update_of(tx[:1] + (5).to_bytes(4, "little") + tx[5:])


if __name__ == "__main__":
    unittest.main()
