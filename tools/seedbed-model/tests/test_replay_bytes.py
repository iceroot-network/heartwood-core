"""Transactions given to the driver as stored bytes (`apply` and `replay` with {"hex": ...}): decoded strictly, judged by the rules of
a built transaction, every signature judged by the key provider in use."""

import json
import os
import pathlib
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from seedbed import base, driver, keys as K  # noqa: E402
from seedbed.scenario import World  # noqa: E402
from tests.test_keys import Caller, pooled  # noqa: E402

ROOT_DIR = pathlib.Path(__file__).resolve().parents[3]
STORED = pathlib.Path(os.environ.get("AC_VECTORS_DIR") or ROOT_DIR / "vectors" / "ac")
SIGNED = ROOT_DIR / "vectors" / "ac-signed"
ROOT = 10 ** 18
FUND = [{"fund": {"account": n, "amount": str(1000 * ROOT)}} for n in ("alice", "bob")] \
    + [{"auth": {"account": n, "kind": "key", "nonce": 3}} for n in ("alice", "bob")]


def create(nonce, name="Gold", supply="1000"):
    return {"kind": "asset_create", "sender": "alice", "nonce": nonce, "fee": "auto",
            "body": {"name": name, "symbol": "GLD", "decimals": 0, "supply": supply, "metadata": None}}


def records(base_dir, name):
    return [json.loads(x) for x in (base_dir / name).read_text().splitlines()[1:]]


def setups(base_dir):
    return {s["id"]: s for s in records(base_dir, "ac-setups.jsonl")}


class OnTheStoredRecords(unittest.TestCase):
    """The bytes a stored record holds, given to the model as bytes, are judged as the record says."""

    def judged(self, base_dir, name, step, provider):
        sets = setups(base_dir)
        chosen = [r for r in records(base_dir, name) if r["op"] == "apply"][::step]
        self.assertGreater(len(chosen), 10)
        refused = 0
        for r in chosen:
            with K.use(provider() if callable(provider) else provider):
                w = World().setup(sets[r["input"]["setup"]]["steps"])
                if "params_for_transaction" in r["input"]:
                    w.step({"params": r["input"]["params_for_transaction"]})
                out = w.run_bytes(bytes.fromhex(r["output"]["tx_hex"]), r["input"]["context"])
            self.assertEqual(out["result"], r["output"]["result"], r["id"])
            self.assertEqual(out["digest"], r["output"]["digest"], r["id"])
            self.assertEqual(out["tx_hex"], r["output"]["tx_hex"], r["id"])
            refused += "error" in out["result"]
        return len(chosen), refused

    def test_the_stand_in_records_of_the_rules_class(self):
        n, refused = self.judged(STORED, "ac-rules.jsonl", 40, K.StandIn)
        self.assertGreater(n, refused)

    def test_the_stand_in_records_of_the_swap_class(self):
        self.judged(STORED, "ac-swap.jsonl", 8, K.StandIn)

    def test_the_signed_twins_under_the_fixture_that_signed_them(self):
        fixture = json.loads((SIGNED / "fixtures" / "signatures.json").read_text())
        n, refused = self.judged(SIGNED, "ac-rules.jsonl", 40, lambda: K.Fixture(fixture))
        self.assertGreater(n, refused)
        self.judged(SIGNED, "ac-swap.jsonl", 8, lambda: K.Fixture(fixture))

    def test_a_stand_in_signature_is_not_accepted_by_the_fixture(self):
        fixture = json.loads((SIGNED / "fixtures" / "signatures.json").read_text())
        r = next(r for r in records(STORED, "ac-rules.jsonl") if r["op"] == "apply" and r["output"]["result"].get("ok"))
        with K.use(K.Fixture(fixture)):
            w = World().setup(setups(STORED)[r["input"]["setup"]]["steps"])
            out = w.run_bytes(bytes.fromhex(r["output"]["tx_hex"]), r["input"]["context"])
        self.assertFalse(out["result"].get("ok"))            # another address, so no account: the fixture knows no key for the stand-in sender

    def test_the_signed_twins_of_the_replay_records_as_a_chain_of_bytes(self):
        """Each replay record of the signed set without a milestone file, as blocks of the bytes its descriptions build under the
        fixture: the answer is the stored one, block by block, and so is the answer to the descriptions."""
        fixture = json.loads((SIGNED / "fixtures" / "signatures.json").read_text())
        sets = setups(SIGNED)
        chosen = [r for name in ("ac-rules.jsonl", "ac-swap.jsonl") for r in records(SIGNED, name) if r["op"] == "replay" and "milestones" not in r["input"]]
        self.assertGreaterEqual(len(chosen), 10)
        for r in chosen:
            with K.use(K.Fixture(fixture)):
                sessions = [driver.Session() for _ in range(3)]
                for s in sessions:
                    s.handle({"op": "setup", "steps": sets[r["input"]["setup"]]["steps"]})
                blocks = r["input"]["blocks"]
                raw = [{**b, "txs": [{"hex": sessions[0].handle({"op": "encode", "transaction": t})["hex"]} for t in b["txs"]]} for b in blocks]
                as_bytes = sessions[1].handle({"op": "replay", "blocks": raw})
                as_descriptions = sessions[2].handle({"op": "replay", "blocks": blocks})
            self.assertEqual(as_bytes, as_descriptions, r["id"])
            self.assertEqual([[t["hex"] for t in b["txs"]] for b in raw], [[x["tx_hex"] for x in b["results"]] for b in r["output"]["blocks"]], r["id"])
            for ours, stored in zip(as_bytes["blocks"], r["output"]["blocks"]):
                self.assertEqual(ours["digest"], stored["digest"], r["id"])
                self.assertEqual(ours["results"], [{k: x[k] for k in ("ok", "error") if k in x} for x in stored["results"]], r["id"])
            self.assertEqual(sessions[1].handle({"op": "digest"}), sessions[2].handle({"op": "digest"}), r["id"])


class OnTheDriver(unittest.TestCase):
    def sessions(self):
        a, b = driver.Session(), driver.Session()
        for s in (a, b):
            s.handle({"op": "setup", "steps": FUND})
        return a, b

    def test_a_replay_of_bytes_is_the_replay_of_the_descriptions(self):
        a, b = self.sessions()
        txs = [create(4), create(5, "Silver", "9")]
        blocks = lambda items: [{"height": 10, "slot": 10, "txs": items[:1]}, {"height": 11, "slot": 11, "txs": items[1:]}]
        raw = [{"hex": a.handle({"op": "encode", "transaction": t})["hex"]} for t in txs]
        self.assertEqual(a.handle({"op": "replay", "blocks": blocks(raw)}), b.handle({"op": "replay", "blocks": blocks(txs)}))
        self.assertEqual(a.handle({"op": "digest"}), b.handle({"op": "digest"}))
        self.assertEqual(a.world.blocks, b.world.blocks)

    def test_the_apply_of_bytes_answers_as_the_apply_of_the_description(self):
        a, b = self.sessions()
        hexed = a.handle({"op": "encode", "transaction": create(4)})["hex"]
        got = a.handle({"op": "apply", "transaction": {"hex": hexed}, "context": {"height": 10}})
        self.assertEqual(got, b.handle({"op": "apply", "transaction": create(4), "context": {"height": 10}}))
        self.assertTrue(got["result"]["ok"])

    def test_a_description_beside_the_bytes_is_compared_with_them(self):
        a, _ = self.sessions()
        hexed = a.handle({"op": "encode", "transaction": create(4)})["hex"]
        same = a.handle({"op": "apply", "transaction": {"hex": hexed, "transaction": create(4)}, "context": {"height": 10}})
        self.assertIs(same["matches_description"], True)
        a2, _ = self.sessions()
        other = a2.handle({"op": "apply", "transaction": {"hex": hexed, "transaction": create(4, "Other")}, "context": {"height": 10}})
        self.assertIs(other["matches_description"], False)
        self.assertTrue(other["result"]["ok"])                       # the bytes are what is judged
        a3, _ = self.sessions()
        plain = a3.handle({"op": "apply", "transaction": {"hex": hexed}, "context": {"height": 10}})
        self.assertNotIn("matches_description", plain)

    def test_bytes_that_do_not_decode_are_refused_with_the_decoder_s_code_and_change_nothing(self):
        a, b = self.sessions()
        out = a.handle({"op": "apply", "transaction": {"hex": "00"}, "context": {"height": 10}})
        self.assertEqual(out["result"], {"error": "format_unlisted"})
        self.assertIsNone(out["unsigned_hex"])
        self.assertEqual(a.handle({"op": "digest"}), b.handle({"op": "digest"}))

    def test_a_refused_transaction_of_a_block_is_not_in_the_block(self):
        a, _ = self.sessions()
        t = create(4)
        hexed = a.handle({"op": "encode", "transaction": t})["hex"]
        out = a.handle({"op": "replay", "blocks": [{"height": 10, "slot": 10, "txs": [{"hex": hexed}, {"hex": hexed}]}]})
        self.assertEqual([r.get("ok") or r["error"] for r in out["blocks"][0]["results"]], [True, "asset_already_exists"])
        rec = a.handle({"op": "view", "view": "block", "height": 10})["view"]
        self.assertEqual((len(rec["transactions"]), rec["refused"]), (1, 1))

    def test_bytes_under_the_pool_are_judged_by_the_signatures_the_pool_made(self):
        caller = Caller()
        a = pooled(caller)
        a.handle({"op": "setup", "steps": FUND})
        hexed = a.handle({"op": "encode", "transaction": create(4)})["hex"]
        out = a.handle({"op": "apply", "transaction": {"hex": hexed}, "context": {"height": 10}})
        self.assertTrue(out["result"]["ok"], out)
        # the same bytes in a session whose pool never signed them: the pool accepts only its own signatures
        other = pooled(Caller())
        other.handle({"op": "setup", "steps": FUND})
        refused = other.handle({"op": "apply", "transaction": {"hex": hexed}, "context": {"height": 10}})
        self.assertEqual(refused["result"], {"error": "bad_signature"})

    def test_a_pool_session_replays_its_own_bytes_as_a_sibling_session_replays_the_descriptions(self):
        a, b = pooled(Caller()), pooled(Caller())
        for s in (a, b):
            s.handle({"op": "setup", "steps": FUND})
        txs = [create(4), create(5, "Silver", "9")]
        raw = [{"hex": a.handle({"op": "encode", "transaction": t})["hex"]} for t in txs]
        blocks = lambda items: [{"height": 10, "slot": 10, "txs": items}]
        self.assertEqual(a.handle({"op": "replay", "blocks": blocks(raw)}), b.handle({"op": "replay", "blocks": blocks(txs)}))


class Recorded(unittest.TestCase):
    """`"signatures": "recorded"`: the stored bytes of a chain another tool signed."""

    def foreign(self):
        """Bytes signed in a pool session, and a session that knows nothing of that pool."""
        a = pooled(Caller())
        a.handle({"op": "setup", "steps": FUND})
        raw = [{"hex": a.handle({"op": "encode", "transaction": t})["hex"]} for t in (create(4), create(5, "Silver", "9"))]
        b = driver.Session()
        b.handle({"op": "setup", "steps": FUND})
        return a, b, raw

    def test_the_default_refuses_what_the_provider_did_not_make_and_recorded_takes_it(self):
        a, _, raw = self.foreign()
        stand = driver.Session()
        stand.handle({"op": "setup", "steps": FUND})
        plain = stand.handle({"op": "apply", "transaction": raw[0], "context": {"height": 10}})
        self.assertFalse(plain["result"].get("ok"))
        self.assertNotIn("unchecked_signatures", plain)
        self.assertEqual(stand.handle({"op": "apply", "transaction": raw[0], "context": {"height": 10}, "signatures": "provider"})["result"], plain["result"])

    def test_a_signature_the_provider_made_is_not_counted_as_recorded(self):
        a, _, raw = self.foreign()
        want = a.handle({"op": "replay", "blocks": [{"height": 10, "slot": 10, "txs": raw}]})
        c = pooled(Caller())
        c.handle({"op": "setup", "steps": FUND})
        for t in (create(4), create(5, "Silver", "9")):
            c.handle({"op": "encode", "transaction": t})                  # c's pool makes these very signatures
        got = c.handle({"op": "replay", "blocks": [{"height": 10, "slot": 10, "txs": raw}], "signatures": "recorded"})
        self.assertEqual(got["blocks"], want["blocks"])
        self.assertEqual(got["unchecked_signatures"], 0)

    def test_recorded_counts_the_signatures_it_took(self):
        a, _, raw = self.foreign()
        c = pooled(Caller())
        c.handle({"op": "setup", "steps": FUND})
        other = pooled(Caller())
        other.handle({"op": "setup", "steps": FUND})
        self.assertEqual(c.world.state.accounts.keys(), other.world.state.accounts.keys())         # both pools give the same keys: the same accounts
        out = other.handle({"op": "apply", "transaction": raw[0], "context": {"height": 10}, "signatures": "recorded"})
        self.assertTrue(out["result"]["ok"], out)
        self.assertEqual(out["unchecked_signatures"], 1)
        self.assertEqual(other.handle({"op": "apply", "transaction": raw[1], "context": {"height": 11}, "signatures": "recorded"})["unchecked_signatures"], 1)

    def test_recorded_still_judges_everything_else(self):
        _, _, raw = self.foreign()
        c = pooled(Caller())
        c.handle({"op": "setup", "steps": FUND})
        first = c.handle({"op": "apply", "transaction": raw[0], "context": {"height": 10}, "signatures": "recorded"})
        again = c.handle({"op": "apply", "transaction": raw[0], "context": {"height": 11}, "signatures": "recorded"})
        self.assertTrue(first["result"]["ok"])
        self.assertEqual(again["result"], {"error": "asset_already_exists"})                   # the rules still judge the replayed bytes
        self.assertEqual(again["unchecked_signatures"], 1)
        wrong = pooled(Caller())          # a world in which the sender has another key: the key must still match the address
        wrong.handle({"op": "setup", "steps": [{"fund": {"account": "zed", "amount": str(1000 * ROOT)}}]})
        out = wrong.handle({"op": "apply", "transaction": raw[0], "context": {"height": 10}, "signatures": "recorded"})
        self.assertFalse(out["result"].get("ok"))

    def test_a_signature_of_the_wrong_length_is_not_taken(self):
        rec = K.Recorded(K.StandIn())
        key = K.StandIn().key("account/a")
        self.assertTrue(rec.verify(key, b"m", bytes(base.SIGNATURE_LEN)))
        self.assertFalse(rec.verify(key, b"m", bytes(base.SIGNATURE_LEN - 1)))
        self.assertFalse(rec.verify(None, b"m", bytes(base.SIGNATURE_LEN)))
        self.assertFalse(rec.verify(key[:-1], b"m", bytes(base.SIGNATURE_LEN)))
        self.assertEqual(rec.unchecked, 1)

    def test_an_unknown_mode_is_a_fault(self):
        with self.assertRaises(ValueError):
            driver.Session().handle({"op": "apply", "transaction": {"hex": "00"}, "context": {}, "signatures": "trust"})

    def test_the_mode_does_not_outlast_the_request(self):
        c = pooled(Caller())
        c.handle({"op": "setup", "steps": FUND})
        raw = c.handle({"op": "encode", "transaction": create(4)})["hex"]
        c.handle({"op": "apply", "transaction": {"hex": raw}, "context": {"height": 10}, "signatures": "recorded"})
        self.assertIsInstance(K.current(), K.StandIn)


if __name__ == "__main__":
    unittest.main()


class Judge(Caller):
    """A caller that also answers `verify` calls: from its own streams, or `False` for every one when `accept` is false."""

    def __init__(self, accept=True):
        super().__init__()
        self.accept = accept

    def __call__(self, name, args):
        if name == "verify":
            self.log.append((name, args))
            key, message, signature = (bytes.fromhex(args[m]) for m in ("key", "message", "signature"))
            return {"ok": self.accept and self.stream.verify(key, message, signature)}
        return super().__call__(name, args)


class Verified(unittest.TestCase):
    """`"signatures": "verified"`: the signatures of stored bytes are judged by the caller's verifier."""

    def foreign(self):
        a = pooled(Caller())
        a.handle({"op": "setup", "steps": FUND})
        return [{"hex": a.handle({"op": "encode", "transaction": t})["hex"]} for t in (create(4), create(5, "Silver", "9"))]

    def test_the_caller_judges_what_the_provider_did_not_make(self):
        raw = self.foreign()
        judge = Judge()
        c = pooled(judge)
        c.handle({"op": "setup", "steps": FUND})
        out = c.handle({"op": "replay", "blocks": [{"height": 10, "slot": 10, "txs": raw}], "signatures": "verified"})
        self.assertFalse([r for b in out["blocks"] for r in b["results"] if "error" in r], out)
        self.assertEqual(out["caller_verified_signatures"], 2)
        self.assertEqual(len(judge.calls("verify")), 2)
        self.assertNotIn("unchecked_signatures", out)

    def test_a_signature_the_caller_refuses_is_refused(self):
        raw = self.foreign()
        judge = Judge(accept=False)
        c = pooled(judge)
        c.handle({"op": "setup", "steps": FUND})
        out = c.handle({"op": "apply", "transaction": raw[0], "context": {"height": 10}, "signatures": "verified"})
        self.assertFalse(out["result"].get("ok"), out)
        self.assertEqual(out["caller_verified_signatures"], 1)

    def test_a_signature_the_provider_made_is_not_sent_to_the_caller(self):
        raw = self.foreign()
        judge = Judge()
        c = pooled(judge)
        c.handle({"op": "setup", "steps": FUND})
        for t in (create(4), create(5, "Silver", "9")):
            c.handle({"op": "encode", "transaction": t})                  # c's pool makes these very signatures
        out = c.handle({"op": "replay", "blocks": [{"height": 10, "slot": 10, "txs": raw}], "signatures": "verified"})
        self.assertEqual(out["caller_verified_signatures"], 0)
        self.assertEqual(judge.calls("verify"), [])

    def test_a_session_with_no_caller_cannot_verify(self):
        s = driver.Session()
        s.handle({"op": "setup", "steps": FUND})
        with self.assertRaises(K.PipeError):
            s.handle({"op": "apply", "transaction": self.foreign()[0], "context": {"height": 10}, "signatures": "verified"})

    def test_a_malformed_answer_is_a_fault(self):
        raw = self.foreign()

        class Odd(Judge):
            def __call__(self, name, args):
                return {"ok": "yes"} if name == "verify" else super().__call__(name, args)

        c = pooled(Odd())
        c.handle({"op": "setup", "steps": FUND})
        with self.assertRaises(K.PipeError):
            c.handle({"op": "apply", "transaction": raw[0], "context": {"height": 10}, "signatures": "verified"})
