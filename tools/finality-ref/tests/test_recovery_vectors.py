"""The records of the recovery record in vectors/: they follow every earlier record of V-F3 and V-F7, which stay byte
for byte where they were, they hold the operations and counts written, and the generator gives them again."""
import hashlib
import json
import os
import unittest

from finality_ref import vectors
from finality_ref import vectors_recovery as vr

HERE = os.path.dirname(os.path.abspath(__file__))
VECDIR = os.path.normpath(os.path.join(HERE, "..", "vectors"))

# The files as they were before the recovery records were appended: bytes, records, SHA-256.
EARLIER = {
    "vf3.jsonl": (5735088, 1388, "635291f0c43464174d1925efe535fc8e8ea87fbae2d607736dd164c2da9f2b52"),
    "vf7.jsonl": (352156, 265, "d21de75a698ebb12a4e1834ca9845b920a2f404167f8bf40ecc4163c0d204de9"),
}

COUNTS = {
    ("vf3.jsonl", "V-F3", "tally_undo_recovery"): 37,
    ("vf7.jsonl", "V-F7", "crossing"): 32,
    ("vf7.jsonl", "V-F7", "install_listed"): 16,
    ("vf7.jsonl", "V-F7", "recovery_chain"): 37,
    ("vf7.jsonl", "V-F7", "recovery_decide"): 48,
    ("vf7.jsonl", "V-F7", "recovery_world"): 52,
    ("vf7.jsonl", "V-F7", "restart_check"): 152,
}


def read(name):
    with open(os.path.join(VECDIR, name), "rb") as f:
        return f.read()


def tail(name):
    return [json.loads(line) for line in read(name)[EARLIER[name][0]:].splitlines()]


class RecoveryVectors(unittest.TestCase):
    def test_every_earlier_record_is_where_it_was_byte_for_byte(self):
        for name, (size, records, digest) in EARLIER.items():
            head = read(name)[:size]
            self.assertEqual(hashlib.sha256(head).hexdigest(), digest, name)
            self.assertEqual(head.count(b"\n"), records, name)
            self.assertTrue(head.endswith(b"\n"), name)
            for (file, _, op) in COUNTS:
                if file == name:
                    self.assertNotIn(('"op":"%s"' % op).encode(), head)

    def test_the_new_records_are_the_generators_and_follow_every_earlier_record(self):
        self.assertEqual(read("vf3.jsonl")[EARLIER["vf3.jsonl"][0]:], vectors.dumps(vr.gen_f3_recovery()))
        self.assertEqual(read("vf7.jsonl")[EARLIER["vf7.jsonl"][0]:], vectors.dumps(vr.gen_f7_recovery()))

    def test_operations_and_counts(self):
        seen = {}
        for name in EARLIER:
            for r in tail(name):
                self.assertEqual(sorted(r), ["class", "input", "note", "op", "output"])
                key = (name, r["class"], r["op"])
                seen[key] = seen.get(key, 0) + 1
        self.assertEqual(seen, COUNTS)

    def test_the_directory_holds_the_seven_files_and_the_manifest(self):
        with open(os.path.join(VECDIR, "manifest.json")) as f:
            listed = sorted(json.load(f)["files"])
        self.assertEqual(listed, ["vf%d.jsonl" % i for i in range(1, 8)])
        self.assertEqual(sorted(os.listdir(VECDIR)), sorted(listed + ["manifest.json"]))

    def test_every_restart_case_but_the_agreeing_one_is_refused(self):
        rows = [r for r in tail("vf7.jsonl") if r["op"] == "restart_check"]
        self.assertEqual(len(rows) % 4, 0)
        for i in range(0, len(rows), 4):
            agree, changed, vanished, late = rows[i:i + 4]
            self.assertIn("the release's records;", agree["note"])
            self.assertEqual(agree["output"]["refusals"], [], agree["note"])
            for r, first in ((changed, "changed"), (vanished, "changed"), (late, "not_decided")):
                self.assertNotEqual(r["input"]["configured"], agree["input"]["configured"], r["note"])
                self.assertTrue(r["output"]["refusals"], r["note"])
                self.assertEqual(r["output"]["refusals"][0][0], first, r["note"])

    def test_every_chain_reverts_and_replays(self):
        chains = [r for r in tail("vf7.jsonl") if r["op"] == "recovery_chain"]
        self.assertTrue(chains)
        for r in chains:
            self.assertTrue(r["output"]["revert_ok"] and r["output"]["replay_ok"], r["note"])
            self.assertTrue(r["output"]["form2_bytes"], r["note"])


if __name__ == "__main__":
    unittest.main()
