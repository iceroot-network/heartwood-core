"""The key provider (`seedbed/keys.py`): every key and signature of a built transaction or offer comes through it."""

import json
import os
import pathlib
import subprocess
import sys
import unittest

from seedbed import base, desc as D, driver, keys as K
from seedbed.params import Params
from seedbed.scenario import World
from seedbed.vectors_rules import CTX, GOLD, T, base_setup

P = Params()
VECTORS = pathlib.Path(os.environ.get("AC_VECTORS_DIR") or pathlib.Path(__file__).resolve().parents[3] / "vectors" / "ac")
MINI = {"name": "A", "symbol": "A", "decimals": 0, "supply": "1", "metadata": None}
OFFER = {"maker": "bob", "give_asset": GOLD, "give_amount": "500", "want_asset": "ROOT", "want_amount": str(7 * 10 ** 18),
         "expiry_height": 100, "maker_nonce": 5}


class Seam(unittest.TestCase):
    def test_the_default_provider_is_the_stand_in(self):
        self.assertIsInstance(K.current(), K.StandIn)
        self.assertEqual(base.synth_key("account/alice"), base.stream(b"idref/synthetic-key/account/alice", base.PUBLIC_KEY_LEN))
        key = base.account_key("alice")
        self.assertEqual(base.synth_sig(key, b"m"), base.stream(b"idref/synthetic-signature/" + base.sha256(key) + b"m", base.SIGNATURE_LEN))

    def test_use_puts_a_provider_in_and_takes_it_out_again(self):
        fake = K.Fake()
        with K.use(fake):
            self.assertIs(K.current(), fake)
            with K.use(K.StandIn()) as inner:
                self.assertIs(K.current(), inner)
            self.assertIs(K.current(), fake)
        self.assertIsInstance(K.current(), K.StandIn)
        with self.assertRaises(RuntimeError):
            with K.use(fake):
                raise RuntimeError("x")
        self.assertIsInstance(K.current(), K.StandIn)

    def test_a_signature_verifies_only_for_its_key_and_message(self):
        for provider in (K.StandIn(), K.Fake()):
            with K.use(provider):
                a, b = base.account_key("alice"), base.account_key("bob")
                sig = base.synth_sig(a, b"message")
                self.assertTrue(base.signature_ok(a, b"message", sig))
                self.assertFalse(base.signature_ok(b, b"message", sig))
                self.assertFalse(base.signature_ok(a, b"another", sig))
                self.assertFalse(base.signature_ok(None, b"message", sig))
                self.assertFalse(base.signature_ok(a, b"message", K.current().sign_other(a, b"message")))

    def test_the_filler_is_the_stand_in_stream_under_every_provider(self):
        key = K.StandIn().key("account/bob")
        want = K.StandIn().sign(key, b"x")
        self.assertEqual(base.filler_sig(key, b"x"), want)
        with K.use(K.Fake()) as fake:
            self.assertEqual(base.filler_sig(key, b"x"), want)
            self.assertEqual(fake.signed, [])

    def test_the_fake_streams_are_not_the_stand_in_streams(self):
        self.assertNotEqual(K.Fake().key("account/alice"), K.StandIn().key("account/alice"))
        key = K.StandIn().key("account/alice")
        self.assertNotEqual(K.Fake().sign(key, b"m"), K.StandIn().sign(key, b"m"))


class EveryKeyAndSignatureComesThroughTheProvider(unittest.TestCase):
    def test_a_transaction_s_sender_key_and_signature(self):
        with K.use(K.Fake()) as fake:
            tx = D.build_tx(T("asset_create", "zed", 1, MINI), P)
            self.assertEqual(tx.witness[0].key, fake.keys["account/zed"])
            self.assertEqual(tx.sender, base.address_of(fake.keys["account/zed"]))
            message = base.sm(base.SIGNING_TAGS["tx"], P.chain_id, P.genesis_hash, tx.txid())
            self.assertEqual([(k, m) for k, m, _ in fake.signed], [(fake.keys["account/zed"], message)])
            self.assertEqual(tx.witness[0].sig, fake.signed[0][2])

    def test_every_member_of_a_multi_signature_witness(self):
        signers = [{"member": 0, "key": "m0"}, {"member": 2, "key": "m2"}]
        with K.use(K.Fake()) as fake:
            tx = D.build_tx(T("asset_create", "alice", 8, MINI, signers=signers), P)
            self.assertEqual([k for k, _, _ in fake.signed], [fake.keys["account/m0"], fake.keys["account/m2"]])
            self.assertEqual([e.sig for e in tx.witness], [s for _, _, s in fake.signed])
            self.assertEqual(len({m for _, m, _ in fake.signed}), 1)

    def test_an_offer_s_maker_key_and_signature_under_the_offer_s_own_message(self):
        with K.use(K.Fake()) as fake:
            tx = D.build_tx(T("swap", "carol", 6, {"offer": OFFER}), P)
            offer = tx.body["offer"]
            (ok, om, osig), (tk, tm, tsig) = fake.signed
            self.assertEqual((ok, tk), (fake.keys["account/bob"], fake.keys["account/carol"]))
            self.assertEqual(offer["witness"][0].sig, osig)
            self.assertEqual(tx.witness[0].sig, tsig)
            self.assertTrue(om.startswith(bytes([len(base.SIGNING_TAGS["offer"])]) + base.SIGNING_TAGS["offer"].encode()))
            self.assertTrue(tm.startswith(bytes([len(base.SIGNING_TAGS["tx"])]) + base.SIGNING_TAGS["tx"].encode()))

    def test_the_keys_of_a_setup_and_the_verdict_of_the_rules(self):
        with K.use(K.Fake()) as fake:
            w = World().setup(base_setup())
            self.assertTrue(w.run_tx(T("asset_create", "alice", 8, MINI), CTX)["result"].get("ok"))
            self.assertEqual(w.state.account(base.address_of(fake.keys["account/alice"])).auth, ("key", fake.keys["account/alice"]))
            w = World().setup(base_setup())
            out = w.run_tx(T("asset_create", "alice", 8, MINI, signers=[{"member": 0, "key": "bob"}]), CTX)
            self.assertEqual(out["result"]["error"], "bad_signature")
            w = World().setup(base_setup())
            out = w.run_tx(T("asset_create", "alice", 8, MINI, signers=[{"member": 0, "valid": False}]), CTX)
            self.assertEqual(out["result"]["error"], "bad_signature")

    def test_no_stand_in_byte_is_in_a_transaction_built_under_another_provider(self):
        with K.use(K.Fake()):
            raw = D.build_tx(T("swap", "carol", 1, {"offer": {**OFFER, "signers": [{"member": 0, "carry": True}]}}), P).encode(validate=False)
        stand = K.StandIn()
        for label in ("account/carol", "account/bob"):
            key = stand.key(label)
            self.assertNotIn(key[:64], raw)
        self.assertEqual(raw.count(K.Fake().key("account/carol")), 1)
        self.assertEqual(raw.count(K.Fake().key("account/bob")), 1)


def fixture_of(provider):
    """A fixture in the file's form that answers every request of `provider` (or of a request document), with bytes of the right lengths. It stands
    in for the signing tool in these tests only: no set is written from it."""
    doc = provider if isinstance(provider, dict) else provider.request_document()
    keys = {label: base.stream(b"test-key/" + bytes.fromhex(seed), base.PUBLIC_KEY_LEN).hex() for label, seed in doc["seeds"].items()}
    sigs = [{"seed": r["seed"], "message": r["message"],
             "signature": base.stream(b"test-signature/" + r["seed"].encode() + bytes.fromhex(r["message"]), base.SIGNATURE_LEN).hex()}
            for r in doc["requests"]]
    return {"format": K.FIXTURE_FORMAT, "keys": keys, "signatures": sigs}


class FixtureProvider(unittest.TestCase):
    TX = T("asset_create", "alice", 8, MINI)

    def settled(self, build):
        """Plan, answer, plan again until nothing is missing; returns the last provider and the number of plans."""
        fixture = None
        for rounds in range(1, 9):
            provider = K.Fixture(fixture)
            with K.use(provider):
                build()
            if provider.complete:
                return provider, rounds
            fixture = fixture_of(provider)
        self.fail("the plan did not settle")

    def test_a_seed_is_the_hash_of_a_fixed_prefix_and_the_key_label(self):
        import hashlib
        self.assertEqual(K.seed_of("account/alice"), hashlib.sha256(b"heartwood ac vector seed/account/alice").hexdigest())
        self.assertNotEqual(K.seed_of("account/alice"), K.seed_of("account/bob"))

    def test_a_miss_is_recorded_and_answered_with_a_placeholder_that_verifies_as_itself(self):
        p = K.Fixture()
        with K.use(p):
            key = base.account_key("alice")
            self.assertEqual(len(key), base.PUBLIC_KEY_LEN)
            sig = base.synth_sig(key, b"m")
            self.assertEqual(len(sig), base.SIGNATURE_LEN)
            self.assertTrue(base.signature_ok(key, b"m", sig))
            self.assertFalse(base.signature_ok(base.account_key("bob"), b"m", sig))
            self.assertFalse(base.signature_ok(key, b"n", sig))
        self.assertFalse(p.complete)
        self.assertEqual(p.missing_keys, {"ac/account/alice", "ac/account/bob"})
        self.assertEqual(p.missing_sigs, {("ac/account/alice", b"m")})
        self.assertEqual(p.handed_out(), {})

    def test_the_request_document_is_sorted_and_stable(self):
        def run():
            p = K.Fixture()
            with K.use(p):
                for label in ("carol", "alice", "bob"):
                    k = base.account_key(label)
                    base.synth_sig(k, b"2")
                    base.synth_sig(k, b"1")
                    base.synth_sig(k, b"1")
            return p.request_document()
        doc = run()
        self.assertEqual(doc, run())
        self.assertEqual(doc["format"], "heartwood-sign-requests/1")
        self.assertEqual(list(doc["seeds"]), ["ac/account/alice", "ac/account/bob", "ac/account/carol"])
        self.assertEqual(doc["seeds"]["ac/account/bob"], K.seed_of("account/bob"))
        self.assertEqual([(r["seed"], r["message"]) for r in doc["requests"]],
                         [("ac/account/" + n, m) for n in ("alice", "bob", "carol") for m in ("31", "32")])

    def test_the_plan_settles_and_the_final_run_reads_only_the_fixture(self):
        provider, rounds = self.settled(lambda: D.build_tx(T("swap", "carol", 1, {"offer": OFFER}), P))
        self.assertEqual(rounds, 4)            # keys; the offer's signature; the swap's own, whose id covers the offer's; none missing
        self.assertEqual(sorted(provider.handed_out()), ["account/alice", "account/bob", "account/carol"])
        self.assertEqual(provider.unused(), ([], []))
        with K.use(provider):
            tx = D.build_tx(T("swap", "carol", 1, {"offer": OFFER}), P)
        raw = tx.encode(validate=False)
        self.assertNotIn(b"seedbed/pending", raw)
        for label in ("ac/account/carol", "ac/account/bob"):
            pending_key = base.stream(b"seedbed/pending-key/" + label.encode(), base.PUBLIC_KEY_LEN)
            self.assertNotIn(pending_key[:64], raw)
        self.assertEqual(tx.witness[0].key, provider.keys["ac/account/carol"])

    def test_verify_accepts_only_a_signature_the_fixture_holds_for_that_key_and_message(self):
        provider, _ = self.settled(lambda: D.build_tx(self.TX, P))
        key = provider.keys["ac/account/alice"]
        (label, message), = provider.requests
        sig = provider.sigs[(label, base.sha256(message))]
        self.assertTrue(provider.verify(key, message, sig))
        self.assertFalse(provider.verify(key, message + b"\x00", sig))
        self.assertFalse(provider.verify(K.StandIn().key("account/alice"), message, sig))
        self.assertFalse(provider.verify(key, message, K.StandIn().sign(key, message)))
        self.assertFalse(provider.verify(None, message, sig))

    def test_a_signature_by_another_label_is_a_real_request_and_is_refused_by_the_rules(self):
        def run():
            w = World().setup(base_setup())
            return w.run_tx(T("asset_create", "alice", 8, MINI, signers=[{"member": 0, "key": "bob"}]), CTX)
        provider, _ = self.settled(run)
        with K.use(provider):
            out = run()
        self.assertEqual(out["result"], {"error": "bad_signature"})
        self.assertIn("ac/account/bob", {label for label, _ in provider.requests})

    def test_a_valid_false_entry_stops_the_signed_mode(self):
        with K.use(K.Fixture()):
            with self.assertRaises(K.SignedModeError):
                D.build_tx(T("asset_create", "alice", 8, MINI, signers=[{"member": 0, "valid": False}]), P)

    def test_a_raw_hex_key_cannot_sign_in_the_signed_mode(self):
        raw = {"hex": K.StandIn().key("account/zed").hex()}
        with K.use(K.Fixture()):
            with self.assertRaises(K.SignedModeError):
                D.build_tx(T("asset_create", "alice", 8, MINI, signers=[{"member": 0, "key": raw}]), P)
        D.build_tx(T("asset_create", "alice", 8, MINI, signers=[{"member": 0, "key": raw}]), P)       # the stand-in signs with any key

    def test_another_format_is_not_read(self):
        with self.assertRaises(K.SignedModeError):
            K.Fixture({"format": "something/1", "keys": {}, "signatures": []})


class Caller:
    """The caller of the key pool, scripted: it answers the model's `key` and `sign` calls from the `Fake` streams and logs every call."""

    def __init__(self):
        self.log = []
        self.stream = K.Fake()
        self.keys = {}

    def __call__(self, name, args):
        self.log.append((name, args))
        if name == "key":
            self.keys[args["index"]] = self.stream.key("pool/%d" % args["index"])
            return {"key": self.keys[args["index"]].hex()}
        if name == "sign":
            return {"sig": self.stream.sign(self.keys[args["key"]], bytes.fromhex(args["message"])).hex()}
        raise AssertionError(name)

    def calls(self, name):
        return [a for n, a in self.log if n == name]


def pooled(caller, size=None):
    """A session with the pool on, straight after a reset."""
    sess = driver.Session(caller)
    sess.handle({"op": "reset"})
    ans = sess.handle({"op": "pool"} if size is None else {"op": "pool", "size": size})
    assert ans["ok"], ans
    return sess


class PipeProvider(unittest.TestCase):
    def test_every_key_and_signature_of_a_transaction_comes_over_the_pipe(self):
        caller = Caller()
        pipe = K.Pipe(caller)
        with K.use(pipe):
            tx = D.build_tx(T("asset_create", "zed", 1, MINI), P)
        self.assertEqual(caller.calls("key"), [{"index": 0}])
        (args,) = caller.calls("sign")
        message = base.sm(base.SIGNING_TAGS["tx"], P.chain_id, P.genesis_hash, tx.txid())
        self.assertEqual(args, {"key": 0, "message": message.hex()})
        self.assertEqual(tx.witness[0].key, caller.keys[0])
        self.assertEqual(tx.sender, base.address_of(caller.keys[0]))
        self.assertEqual(tx.witness[0].sig, caller.stream.sign(caller.keys[0], message))
        self.assertEqual(pipe.calls, {"key": 1, "sign": 1})

    def test_labels_take_pool_indexes_in_the_order_they_are_first_asked_for(self):
        caller = Caller()
        pipe = K.Pipe(caller)
        with K.use(pipe):
            D.build_tx(T("swap", "carol", 6, {"offer": OFFER}), P)
        labels = list(pipe.handed_out())
        self.assertEqual(sorted(labels), ["account/alice", "account/bob", "account/carol"])
        self.assertEqual(caller.calls("key"), [{"index": i} for i in range(3)])            # one call per label, in the order of the indexes
        self.assertEqual([pipe.index_of_label[label] for label in labels], [0, 1, 2])
        signed = caller.calls("sign")
        self.assertEqual([a["key"] for a in signed], [pipe.index_of_label["account/bob"], pipe.index_of_label["account/carol"]])   # the maker signs the offer first
        self.assertTrue(bytes.fromhex(signed[0]["message"]).startswith(bytes([len(base.SIGNING_TAGS["offer"])]) + base.SIGNING_TAGS["offer"].encode()))
        self.assertTrue(bytes.fromhex(signed[1]["message"]).startswith(bytes([len(base.SIGNING_TAGS["tx"])]) + base.SIGNING_TAGS["tx"].encode()))

    def test_a_key_and_a_signature_are_asked_for_once(self):
        caller = Caller()
        with K.use(K.Pipe(caller)):
            a = D.build_tx(T("asset_create", "zed", 1, MINI), P)
            b = D.build_tx(T("asset_create", "zed", 1, MINI), P)
        self.assertEqual(a.encode(validate=False), b.encode(validate=False))
        self.assertEqual((len(caller.calls("key")), len(caller.calls("sign"))), (1, 1))

    def test_every_member_of_a_multi_signature_witness(self):
        caller = Caller()
        signers = [{"member": 0, "key": "m0"}, {"member": 2, "key": "m2"}]
        pipe = K.Pipe(caller)
        with K.use(pipe):
            tx = D.build_tx(T("asset_create", "alice", 8, MINI, signers=signers), P)
        self.assertEqual({a["key"] for a in caller.calls("sign")}, {pipe.index_of_label["account/m0"], pipe.index_of_label["account/m2"]})
        self.assertEqual(len(caller.calls("sign")), 2)
        self.assertEqual({a["message"] for a in caller.calls("sign")}, {a["message"] for a in caller.calls("sign")[:1]})
        self.assertEqual(len({a["key"] for a in caller.calls("sign")}), 2)
        self.assertEqual(len(tx.witness), 2)

    def test_a_sign_for_a_key_the_pipe_did_not_hand_out_stops_the_model(self):
        caller = Caller()
        pipe = K.Pipe(caller)
        with self.assertRaises(K.PipeError):
            pipe.sign(K.StandIn().key("account/zed"), b"m")
        raw = {"hex": K.StandIn().key("account/zed").hex()}
        with K.use(pipe), self.assertRaises(K.PipeError):
            D.build_tx(T("asset_create", "alice", 8, MINI, signers=[{"member": 0, "key": raw}]), P)
        self.assertEqual(caller.calls("sign"), [])

    def test_no_signature_over_another_message_is_asked_for(self):
        caller = Caller()
        with K.use(K.Pipe(caller)), self.assertRaises(K.PipeError):
            D.build_tx(T("asset_create", "alice", 8, MINI, signers=[{"member": 0, "valid": False}]), P)
        self.assertEqual(caller.calls("sign"), [])

    def test_verify_accepts_only_what_the_caller_signed_for_that_key_and_message(self):
        caller = Caller()
        pipe = K.Pipe(caller)
        with K.use(pipe):
            key = base.account_key("alice")
            other = base.account_key("bob")
            sig = base.synth_sig(key, b"m")
            self.assertTrue(base.signature_ok(key, b"m", sig))
            self.assertFalse(base.signature_ok(other, b"m", sig))
            self.assertFalse(base.signature_ok(key, b"n", sig))
            self.assertFalse(base.signature_ok(None, b"m", sig))
            self.assertFalse(base.signature_ok(key, b"m", K.StandIn().sign(key, b"m")))
            self.assertFalse(base.signature_ok(key, b"m", bytes(base.SIGNATURE_LEN)))

    def test_the_pool_is_used_up(self):
        pipe = K.Pipe(Caller(), 2)
        with K.use(pipe):
            base.account_key("a")
            base.account_key("b")
            base.account_key("a")
            with self.assertRaises(K.PipeError):
                base.account_key("c")
        with self.assertRaises(K.PipeError):
            K.Pipe(Caller(), 0)
        with self.assertRaises(K.PipeError):
            K.Pipe(Caller(), K.POOL_MAX + 1)

    def test_a_caller_that_answers_badly_stops_the_model(self):
        for name, answer in (("short key", {"key": "00" * 31}), ("not hex", {"key": "zz"}), ("no key", {"sig": "00"}), ("an error", {"error": "x"})):
            def call(n, a, answer=answer):
                return answer
            with self.subTest(name), K.use(K.Pipe(call)), self.assertRaises(K.PipeError):
                base.account_key("alice")
        caller = Caller()
        pipe = K.Pipe(lambda n, a: caller(n, a) if n == "key" else {"sig": "00" * 5})
        with K.use(pipe), self.assertRaises(K.PipeError):
            D.build_tx(T("asset_create", "zed", 1, MINI), P)
        same = K.Pipe(lambda n, a: {"key": K.StandIn().key("account/x").hex()})
        with K.use(same):
            base.account_key("a")
            with self.assertRaises(K.PipeError):
                base.account_key("b")

    def test_the_provider_in_use_is_the_stand_in_again_after_a_pipe_block(self):
        with K.use(K.Pipe(Caller())):
            pass
        self.assertIsInstance(K.current(), K.StandIn)


class PoolOnTheDriver(unittest.TestCase):
    TX = {"kind": "asset_create", "sender": "alice", "nonce": 1, "fee": "auto",
          "body": {"name": "G", "symbol": "G", "decimals": 0, "supply": "5", "metadata": None}}
    FUND = [{"fund": {"account": "alice", "amount": str(100 * 10 ** 18)}}]
    OWN = FUND + [{"auth": {"account": "alice", "kind": "key", "nonce": 5}}]

    def test_a_transaction_the_driver_builds_in_pool_mode_has_the_pool_s_keys_and_signatures(self):
        caller = Caller()
        sess = pooled(caller)
        sess.handle({"op": "setup", "steps": self.FUND})
        out = sess.handle({"op": "apply", "transaction": self.TX, "context": {"height": 9}})
        self.assertTrue(out["result"]["ok"], out)
        self.assertIn(caller.keys[0].hex(), out["tx_hex"])
        self.assertEqual(len(caller.calls("sign")), 1)
        self.assertEqual(sess.handle({"op": "view", "view": "wallet", "id": "alice"})["view"]["address"], base.address_of(caller.keys[0]).hex())

    def test_a_signature_by_another_pool_key_is_refused_by_the_rules(self):
        caller = Caller()
        sess = pooled(caller)
        sess.handle({"op": "setup", "steps": self.OWN})
        out = sess.handle({"op": "apply", "transaction": {**self.TX, "nonce": 6, "signers": [{"member": 0, "key": "bob"}]}, "context": {"height": 9}})
        self.assertEqual(out["result"], {"error": "bad_signature"})

    def test_pool_after_a_setup_an_apply_or_a_replay_is_refused(self):
        for req in ({"op": "setup", "steps": []}, {"op": "apply", "transaction": self.TX, "context": {}}, {"op": "replay", "blocks": []}):
            sess = driver.Session(Caller())
            try:
                sess.handle(req)
            except Exception:
                pass
            with self.subTest(req["op"]), self.assertRaises(K.PipeError):
                sess.handle({"op": "pool"})

    def test_pool_is_accepted_on_a_fresh_session_and_after_a_reset_and_is_refused_twice(self):
        sess = driver.Session(Caller())
        self.assertEqual(sess.handle({"op": "pool", "size": 7}), {"ok": True, "size": 7})
        with self.assertRaises(K.PipeError):
            sess.handle({"op": "pool"})
        sess.handle({"op": "setup", "steps": self.FUND})
        sess.handle({"op": "reset"})
        self.assertEqual(sess.handle({"op": "pool"}), {"ok": True, "size": K.POOL_MAX})

    def test_a_reset_puts_the_pool_off_and_starts_the_indexes_again(self):
        caller = Caller()
        sess = pooled(caller)
        sess.handle({"op": "setup", "steps": self.FUND})
        asked = len(caller.log)
        sess.handle({"op": "reset"})
        self.assertIsNone(sess.pipe)
        sess.handle({"op": "setup", "steps": self.FUND})
        self.assertEqual(len(caller.log), asked)              # the stand-in again: nothing asked of the caller
        sess.handle({"op": "reset"})
        sess.handle({"op": "pool"})
        sess.handle({"op": "setup", "steps": self.FUND})
        self.assertEqual(caller.log[asked:], [("key", {"index": 0})])      # the indexes start again at 0

    def test_a_session_without_a_caller_has_no_pool(self):
        with self.assertRaises(K.PipeError):
            driver.Session().handle({"op": "pool"})

    def test_without_pool_the_answers_are_the_stand_in_answers(self):
        def run(sess):
            sess.handle({"op": "reset"})
            sess.handle({"op": "setup", "steps": self.FUND})
            return sess.handle({"op": "apply", "transaction": self.TX, "context": {"height": 9}})
        caller = Caller()
        self.assertEqual(run(driver.Session(caller)), run(driver.Session()))
        self.assertEqual(caller.log, [])
        self.assertEqual(run(driver.Session()), run(driver.Session()))

    def test_the_pool_does_not_change_the_replay_of_a_description_except_for_the_keys(self):
        # the same account labels in pool mode give a state whose accounts are the pool's keys, and the verdicts are the same
        blocks = [{"height": 9, "slot": 9, "txs": [self.TX]}]
        plain = driver.Session()
        plain.handle({"op": "setup", "steps": self.FUND})
        want = plain.handle({"op": "replay", "blocks": blocks})["blocks"][0]["results"]
        sess = pooled(Caller())
        sess.handle({"op": "setup", "steps": self.FUND})
        self.assertEqual(sess.handle({"op": "replay", "blocks": blocks})["blocks"][0]["results"], want)

    def talk(self, proc, lines):
        """Send request lines, answer the model's calls from the scripted caller, and return the answers to the requests."""
        caller = Caller()
        answers, calls = [], []
        for line in lines:
            proc.stdin.write(json.dumps(line) + "\n")
            proc.stdin.flush()
            while True:
                got = json.loads(proc.stdout.readline())
                if "call" in got:
                    calls.append(got)
                    proc.stdin.write(json.dumps(caller(got["call"], got["args"])) + "\n")
                    proc.stdin.flush()
                    continue
                answers.append(got)
                break
        return answers, calls

    def test_the_protocol_on_the_real_pipe(self):
        cmd = [sys.executable, "-B", "-m", "seedbed", "driver"]
        with subprocess.Popen(cmd, cwd=pathlib.Path(__file__).resolve().parents[1], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
            try:
                answers, calls = self.talk(proc, [
                    {"op": "reset", "id": 1}, {"op": "pool", "id": 2, "size": 8}, {"op": "setup", "id": 3, "steps": self.FUND},
                    {"op": "apply", "id": 4, "transaction": self.TX, "context": {"height": 9}}, {"op": "pool", "id": 5}])
            finally:
                proc.stdin.close()
                proc.wait(timeout=30)
        self.assertEqual(answers[1], {"ok": True, "size": 8})
        self.assertTrue(answers[3]["result"]["ok"], answers[3])
        self.assertIn("PipeError", answers[4]["fault"])
        self.assertEqual([(c["call"], c["id"]) for c in calls], [("key", 3), ("sign", 4), ("key", 4)])   # alice's key at the setup, her signature and the producer's key at the apply
        self.assertEqual([c["args"]["index"] for c in calls if c["call"] == "key"], [0, 1])
        self.assertEqual(sorted(calls[1]["args"]), ["key", "message"])


class StoredBytes(unittest.TestCase):
    """The stand-in provider gives the stored bytes of a sample of records of each class with a signed transaction."""

    def sample(self, name, step):
        recs = [json.loads(x) for x in (VECTORS / name).read_text().splitlines()[1:]]
        setups = {s["id"]: s for s in (json.loads(x) for x in (VECTORS / "ac-setups.jsonl").read_text().splitlines()[1:])}
        chosen = [r for r in recs if r["op"] == "apply"][::step]
        self.assertGreater(len(chosen), 10)
        for r in chosen:
            w = World().setup(setups[r["input"]["setup"]]["steps"])
            if "params_for_transaction" in r["input"]:
                w.step({"params": r["input"]["params_for_transaction"]})
            out = w.run_tx(r["input"]["transaction"], r["input"]["context"])
            self.assertEqual(out["tx_hex"], r["output"]["tx_hex"], r["id"])
            self.assertEqual(out["result"], r["output"]["result"], r["id"])

    def test_rules(self):
        self.sample("ac-rules.jsonl", 40)

    def test_swap(self):
        self.sample("ac-swap.jsonl", 8)


if __name__ == "__main__":
    unittest.main()
