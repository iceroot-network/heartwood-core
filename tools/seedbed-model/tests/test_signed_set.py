"""The signed set (`seedbed/signed.py`, vectors/ac-signed): the twins of the `apply` and `replay` records of ac-rules and
ac-swap under another key provider, and the check that pairs them with the stored set."""

import json
import os
import pathlib
import tempfile
import unittest

from seedbed import keys as K, signed as S

from tests.test_keys import fixture_of


def setUpModule():
    if os.environ.get("AC_VECTORS_NO_STANDIN") == "1":
        raise unittest.SkipTest("the signed set pairs with the committed vectors/ac, not with a set written without the stand-in "
                                "records (AC_VECTORS_NO_STANDIN=1)")


def edited(files, name, change):
    """`files` with one record of `name` changed by `change(records)`, and the manifest left as it is."""
    lines = [json.loads(x) for x in files[name].decode().splitlines()]
    change(lines)
    return {**files, name: ("\n".join(S.dumps(x) for x in lines) + "\n").encode()}


class FakeTwin(unittest.TestCase):
    """The signed build under the fake provider: every key and signature differs from the stored set's, and the records pair."""

    @classmethod
    def setUpClass(cls):
        cls.fake = K.Fake()
        cls.built = S.build(cls.fake)
        cls.stored = S.read_files(S.STORED, S.TWIN_FILES)
        cls.files = S.render(cls.built, cls.fake.handed_out(), cls.stored, None, "the fake streams of the tests")
        cls.manifest = json.loads(cls.files["manifest.json"])

    def test_the_set_pairs_with_the_stored_set(self):
        self.assertEqual(S.twin_problems(self.files, self.stored), [])

    def test_the_counts(self):
        ops = {f["class"]: f["operations"] for f in self.manifest["files"]}
        self.assertEqual(ops, {"ac-rules": {"apply": 769, "replay": 14}, "ac-swap": {"apply": 107, "replay": 4}})
        self.assertEqual(self.manifest["total_records"], 894)
        self.assertEqual(self.manifest["setups"]["records"], 67)
        left = self.manifest["left_out"]
        self.assertEqual((left["records"], len(left["ids"]["ac-rules"]), len(left["ids"]["ac-swap"])), (46, 25, 21))

    def test_a_record_keeps_the_id_of_its_twin_and_a_left_out_record_leaves_a_gap(self):
        ids = [json.loads(x)["id"] for x in self.files["ac-rules.jsonl"].decode().splitlines()[1:]]
        self.assertIn("ac-rules:16", ids)
        self.assertNotIn("ac-rules:17", ids)             # "ASSET_CREATE: bad signature", a `valid: false` entry
        self.assertIn("ac-rules:18", ids)                # "signed by another key": a genuine signature by another label
        self.assertEqual(self.manifest["left_out"]["ids"]["ac-rules"][0], "ac-rules:17")
        self.assertEqual(ids[-1], "ac-rules:807")

    def test_the_records_left_out_are_the_model_level_ones_and_no_other(self):
        for cls in S.CLASSES:
            _, stored = S._records(self.stored[cls + ".jsonl"])
            self.assertEqual([r["id"] for r in stored if r["op"] in S.OPS and S.model_level(r)], self.manifest["left_out"]["ids"][cls])
        kept = [json.loads(x) for name in ("ac-rules.jsonl", "ac-swap.jsonl") for x in self.files[name].decode().splitlines()[1:]]
        self.assertFalse([r["id"] for r in kept if S.model_level(r)])

    def test_the_refusals_about_a_signature_that_stay_are_signed_by_another_label(self):
        kept = [json.loads(x) for x in self.files["ac-rules.jsonl"].decode().splitlines()[1:]]
        bad = [r for r in kept if r["op"] == "apply" and r["output"]["result"].get("error") == "bad_signature"]
        self.assertEqual(len(bad), 22)
        for r in bad:
            signers = r["input"]["transaction"]["signers"]
            self.assertTrue(any("key" in s for s in signers), r["id"])
            self.assertTrue(all(isinstance(s.get("key", ""), str) and s.get("valid", True) for s in signers), r["id"])

    def test_no_stored_key_or_signature_is_in_the_set(self):
        stand = K.StandIn()
        for label in ("account/alice", "account/bob", "account/zed"):
            head = stand.key(label)[:48].hex().encode()
            self.assertIn(head, self.stored["ac-rules.jsonl"] + self.stored["ac-setups.jsonl"])
            for name in S.TWIN_FILES:
                self.assertNotIn(head, self.files[name], name)

    def test_the_key_table_names_every_key_handed_out(self):
        table = json.loads(self.files["ac-keys.json"])
        self.assertEqual(sorted(table["keys"]), sorted(self.fake.keys))
        from seedbed import base
        alice = table["keys"]["account/alice"]
        self.assertEqual(alice["address"], base.address_of(self.fake.keys["account/alice"]).hex())
        self.assertEqual(alice["seed_label"], "ac/account/alice")

    def test_a_changed_code_fails_the_check(self):
        def change(lines):
            r = next(x for x in lines if x.get("id") == "ac-rules:18")
            r["output"]["result"] = {"error": "witness_members"}
        self.assertTrue(any(p.startswith("ac-rules:18:") for p in S.twin_problems(edited(self.files, "ac-rules.jsonl", change), self.stored)))

    def test_a_changed_amount_fails_the_check(self):
        def change(lines):
            r = next(x for x in lines if x["op"] == "apply" and x["output"]["result"].get("ok") and x["output"]["balance_changes"])
            label = sorted(r["output"]["balance_changes"])[0]
            asset = sorted(r["output"]["balance_changes"][label])[0]
            r["output"]["balance_changes"][label][asset] = "+1"
        self.assertEqual(len(S.twin_problems(edited(self.files, "ac-rules.jsonl", change), self.stored)), 1)

    def test_a_changed_fee_a_changed_length_and_a_changed_description_fail_the_check(self):
        def fee(lines):
            next(x for x in lines if x["op"] == "apply" and x["output"]["result"].get("ok"))["output"]["fee"] = "1"

        def length(lines):
            next(x for x in lines if x["op"] == "apply")["output"]["tx_length"] += 1

        def nonce(lines):
            next(x for x in lines if x["op"] == "apply")["input"]["transaction"]["nonce"] += 1

        def verdict_in_replay(lines):
            r = next(x for x in lines if x["op"] == "replay")
            r["output"]["blocks"][0]["results"][0] = {"error": "bad_nonce", "tx_hex": r["output"]["blocks"][0]["results"][0]["tx_hex"]}
        for change in (fee, length, nonce, verdict_in_replay):
            self.assertEqual(len(S.twin_problems(edited(self.files, "ac-swap.jsonl", change), self.stored)), 1, change.__name__)

    def test_a_missing_record_and_a_record_that_should_be_left_out_fail_the_check(self):
        def drop(lines):
            del lines[5]
        self.assertTrue(S.twin_problems(edited(self.files, "ac-rules.jsonl", drop), self.stored))

        def add(lines):
            lines.append({**lines[-1], "id": "ac-rules:17"})
        self.assertTrue(S.twin_problems(edited(self.files, "ac-rules.jsonl", add), self.stored))

        def unknown(lines):
            lines.append({**lines[-1], "id": "ac-rules:99999"})
        self.assertTrue(any("no stored record" in p for p in S.twin_problems(edited(self.files, "ac-rules.jsonl", unknown), self.stored)))

    def test_a_changed_setup_fails_the_check(self):
        def change(lines):
            lines[1]["transactions_hex"].append("00")
        self.assertEqual(len(S.twin_problems(edited(self.files, "ac-setups.jsonl", change), self.stored)), 1)

    def test_a_changed_stored_set_makes_the_signed_set_stale(self):
        stored = {**self.stored, "ac-swap.jsonl": self.stored["ac-swap.jsonl"] + b"\n"}
        problems = S.twin_problems(self.files, stored)
        self.assertEqual(len(problems), 1)
        self.assertIn("stale", problems[0])

    def test_the_stand_in_build_is_untouched_by_a_signed_build(self):
        from seedbed import vectors_rules as VR
        self.assertFalse(VR.signed())
        self.assertEqual((VR.SETUPS, VR.OMITTED, VR.FAILURES), ({}, [], []))
        self.assertIsInstance(K.current(), K.StandIn)


class Commands(unittest.TestCase):
    def test_nothing_is_written_while_a_key_or_a_signature_is_missing(self):
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            out = pathlib.Path(d)
            self.assertEqual(S.write(out), 3)                      # no fixture at all
            self.assertEqual(S.check(out), 3)
            self.assertEqual(S.plan(out), 3)
            self.assertEqual(sorted(p.name for p in out.rglob("*")), ["fixtures", "sign-requests.json"])
            requests = json.loads((out / "fixtures" / "sign-requests.json").read_text())
            self.assertEqual((requests["format"], len(requests["seeds"])), ("heartwood-sign-requests/1", 535))
            # a fixture that answers the first plan lacks the signatures of the real messages: still nothing is written
            (out / "fixtures" / "signatures.json").write_text(json.dumps(fixture_of(requests)))
            self.assertEqual(S.write(out), 3)
            self.assertEqual(sorted(p.name for p in out.rglob("*")), ["fixtures", "sign-requests.json", "signatures.json"])


class Committed(unittest.TestCase):
    """The committed set against the generator, the committed fixture and the stored set: `vectors --signed --check`."""

    def test_the_committed_set_is_current_and_pairs_with_its_twin(self):
        if not (S.OUT / "manifest.json").exists():
            self.skipTest("vectors/ac-signed is not in this tree")
        import contextlib
        import io
        text = io.StringIO()
        with contextlib.redirect_stdout(text):
            code = S.check()
        self.assertEqual(code, 0, text.getvalue())
        manifest = json.loads((S.OUT / "manifest.json").read_text())
        self.assertEqual(manifest["total_records"], 894)
        self.assertTrue(manifest["signatures"].startswith("real ML-DSA-65"))
        fixture = json.loads((S.OUT / "fixtures" / "signatures.json").read_text())
        self.assertEqual((fixture["format"], fixture["scheme"], fixture["signing"]),
                         ("heartwood-sign-fixture/1", "ML-DSA-65", "deterministic (FIPS 204, rnd = 0)"))
        self.assertEqual(len(fixture["keys"]), manifest["keys"]["keys"])


if __name__ == "__main__":
    unittest.main()
