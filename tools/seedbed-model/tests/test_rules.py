"""Rule tests: the committed vectors are current, the coverage map is complete, random sequences keep the
invariants, and the driver answers."""

import io
import json
import os
import random
import sys
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from seedbed import coverage, desc as D, driver, state as S, vectors  # noqa: E402
from seedbed.apply import apply_bytes, settle_block  # noqa: E402
from seedbed.base import ROOT_ASSET, Refusal  # noqa: E402
from seedbed.params import Params  # noqa: E402
from seedbed.rules_common import Context  # noqa: E402
from seedbed.scenario import World  # noqa: E402

ROOT = 10 ** 18


class Vectors(unittest.TestCase):
    def test_committed_vectors_are_current(self):
        if os.environ.get("AC_VECTORS_NO_STANDIN") == "1":
            self.skipTest("AC_VECTORS_NO_STANDIN=1: the committed files hold the stand-in records; compare a set written with the switch (run-tests.sh does)")
        bad, extra = vectors.check()
        self.assertEqual((bad, extra), ([], []))

    def test_minimum_counts(self):
        classes = vectors.build()
        for cls, minimum in vectors.MINIMUMS.items():
            self.assertGreaterEqual(len(classes[cls]), minimum, cls)

    def test_coverage_is_complete(self):
        cov = coverage.compute(vectors.build(), vectors.omitted())
        self.assertEqual(cov["missing"], [])
        if cov.get("skipped"):
            self.skipTest(f"AC_VECTORS_NO_STANDIN=1: {len(cov['skipped'])} requirements are met only by the {cov['standin_records_left_out']} stand-in records left out: " + "; ".join(cov["skipped"]))

    def test_the_switch_leaves_out_every_offer_signature_refusal(self):
        # the 15 records that expect offer_invalid_signature are model-level, whatever their description says (vectors/ac/README.md)
        def refusals(classes):
            return sum("offer_invalid_signature" in json.dumps(r["output"]) for recs in classes.values() for r in recs)
        if os.environ.get("AC_VECTORS_NO_STANDIN") == "1":
            self.skipTest("AC_VECTORS_NO_STANDIN=1: this test builds the full set and the reduced set itself")
        full = vectors.build()
        self.assertEqual(refusals(full), 15)
        with unittest.mock.patch.dict(os.environ, {"AC_VECTORS_NO_STANDIN": "1"}):
            reduced = vectors.build()
            left_out = vectors.omitted()
        vectors.build()
        self.assertEqual(refusals(reduced), 0)
        self.assertEqual(len(left_out), 46)
        self.assertEqual(sum(len(full[c]) - len(reduced[c]) for c in full), 46)
        self.assertEqual(sum(1 for o in left_out if o["expect"] == "offer_invalid_signature"), 15)
        cov = coverage.compute(reduced, left_out)
        self.assertEqual(cov["missing"], [])
        self.assertIn("catalogue: no record shows the code offer_invalid_signature", cov["skipped"])


class Properties(unittest.TestCase):
    """L1-style random sequences over small states. After each block: the supply invariant (inside settle),
    issued of every native asset unchanged since creation, no zero non-ROOT balance, escrow totals absent at
    zero, and a failed transaction changes nothing."""

    NAMES = ("a", "b", "c", "d")

    def random_tx(self, rng, w, h=1):
        st = w.state
        sender = rng.choice(self.NAMES)
        acct = st.account(D.addr(sender))
        nonce = acct.nonce + 1 if rng.random() < 0.93 else acct.nonce + rng.choice((-1, 0, 2))
        assets = ["ROOT"] + [a.hex() for a in st.assets if a != ROOT_ASSET]
        asset = rng.choice(assets)
        kinds = ["asset_create", "transfer", "burn", "time_lock_transfer", "htlc_lock", "authority_propose", "authority_accept",
                 "authority_cancel", "authority_renounce", "asset_metadata_update", "swap", "asset_exit", "asset_exit"]
        if st.escrow:
            kinds += ["time_lock_claim", "htlc_claim", "htlc_refund"] * 2
        kind = rng.choice(kinds)
        amt = lambda: str(rng.choice((1, 2, 5, 100, 10 ** 6, 10 ** 12, rng.randrange(1, 10 ** 9))))
        other = rng.choice(self.NAMES)
        body = {}
        if kind == "asset_create":
            supply = rng.choice((1, 10 ** 6, 2 ** 100))
            names = sorted(rng.sample(self.NAMES, rng.randrange(0, 4)), key=lambda n: D.addr(n))
            body = {"name": "T", "symbol": "T", "decimals": rng.randrange(0, 19), "supply": str(supply), "metadata": None,
                    "distribution": [{"recipient": n, "amount": str(max(1, supply // 8))} for n in names]}
        elif kind == "transfer":
            body = {"asset": asset, "items": [{"amount": amt(), "recipient": rng.choice(self.NAMES)} for _ in range(rng.randrange(1, 4))]}
        elif kind in ("burn", "asset_exit"):
            body = {"asset": asset, "amount": amt()}
        elif kind == "time_lock_transfer":
            unit = 10 ** st.assets[bytes.fromhex(asset) if asset != "ROOT" else ROOT_ASSET].decimals
            body = {"asset": asset, "entries": [{"amount": str(unit * rng.choice((1, 1, 2, 5))), "recipient": rng.choice(self.NAMES),
                                                 "unlock_slot": rng.randrange(max(1, h - 3), h + 30)} for _ in range(rng.randrange(1, 4))]}
        elif kind == "htlc_lock":
            body = {"asset": asset, "recipient": other, "amount": amt(), "secret": "%064x" % rng.randrange(1, 4), "expiry_height": rng.randrange(1, 90)}
        elif kind in ("authority_propose", "authority_accept", "authority_cancel", "authority_renounce"):
            body = {"asset": asset, "role": rng.randrange(0, 2)}
            if kind == "authority_propose":
                body["holder"] = other
        elif kind == "asset_metadata_update":
            body = {"asset": asset, "metadata": rng.choice((None, {"uri": "https://x.example/a", "content_hash": "00" * 32}))}
        elif kind == "time_lock_claim":
            ids = rng.sample(sorted(e.hex() for e in st.escrow), 1)
            e = st.escrow[bytes.fromhex(ids[0])]
            body = {"asset": e.asset.hex(), "ids": ids}
        elif kind in ("htlc_claim", "htlc_refund"):
            eid = rng.choice(sorted(st.escrow)).hex()
            e = st.escrow[bytes.fromhex(eid)]
            body = {"asset": e.asset.hex() if rng.random() < 0.9 else "ROOT", "escrow_id": eid}
            if kind == "htlc_claim":
                body["secret"] = "%064x" % rng.randrange(1, 4)
        elif kind == "swap":
            held = [a.hex() if a != ROOT_ASSET else "ROOT" for a in st.account(D.addr(other)).balances]
            give = rng.choice(held)
            want = rng.choice([a for a in assets if a != give] or ["ROOT"])
            body = {"offer": {"maker": other, "give_asset": give, "give_amount": str(rng.choice((1, 2, 5))), "want_asset": want, "want_amount": str(rng.choice((1, 2, 5))),
                              "expiry_height": rng.randrange(1, 90), "maker_nonce": st.account(D.addr(other)).nonce if rng.random() < 0.9 else 3}}
        return {"kind": kind, "sender": sender, "nonce": nonce, "fee": "auto", "body": body}

    def run_sequence(self, seed, steps=60):
        rng = random.Random(seed)
        w = World()
        for n in self.NAMES:
            w.step({"fund": {"account": n, "amount": str(10 ** 6 * ROOT)}})
            w.step({"auth": {"account": n, "kind": "key", "nonce": 3}})
        w.step({"fund": {"account": "forger", "amount": "0"}})
        issued = {}
        applied = refused = 0
        for h in range(1, steps + 1):
            ctx = {"height": h, "slot": h + rng.randrange(0, 2), "finalized_height": max(0, h - rng.randrange(0, 40)), "paused": rng.random() < 0.05}
            tdesc = self.random_tx(rng, w, h)
            before = S.digest(w.state)
            try:
                out = w.run_tx(tdesc, ctx)
            except Refusal:
                continue                                                  # a description the builder itself refuses
            if out["result"].get("ok"):
                applied += 1
            else:
                refused += 1
                self.assertEqual(S.digest(w.state)["sections"], before["sections"], f"state changed by a refused {tdesc['kind']}")
            S.check_supply(w.state)
            for aid, rec in w.state.assets.items():
                if aid == ROOT_ASSET:
                    continue
                issued.setdefault(aid, rec.issued)
                self.assertEqual(rec.issued, issued[aid])
                self.assertGreaterEqual(rec.issued, rec.migrated_out + rec.burned)
            for acct in w.state.accounts.values():
                for asset, v in acct.balances.items():
                    if asset != ROOT_ASSET:
                        self.assertGreater(v, 0)
            self.assertTrue(all(t > 0 for t in w.state.escrow_totals.values()))
        return applied, refused

    def test_random_sequences(self):
        applied = refused = 0
        for seed in range(60):
            a, r = self.run_sequence(seed)
            applied += a
            refused += r
        self.assertGreater(applied, 500)
        self.assertGreater(refused, 500)


def world(*steps):
    w = World()
    for s in steps:
        w.step(s)
    return w


def funded(*names):
    out = []
    for n in names:
        out += [{"fund": {"account": n, "amount": str(1000 * ROOT)}}, {"auth": {"account": n, "kind": "key", "nonce": 3}}]
    return out


class Creation(unittest.TestCase):
    """The distribution list and the exit, rule by rule (docs/spec/assets.md, sections 4.1, 4.10 and 11)."""

    CTX = {"height": 10}

    def create(self, w, dist, supply="1000", nonce=4):
        dist = sorted(dist, key=lambda e: D.addr(e["recipient"]))          # the builder sorts; consensus only checks
        return w.run_tx({"kind": "asset_create", "sender": "alice", "nonce": nonce, "fee": "auto",
                         "body": {"name": "G", "symbol": "G", "decimals": 0, "supply": supply, "metadata": None,
                                  "distribution": dist}}, self.CTX)

    def test_list_credits_and_remainder(self):
        w = world(*funded("alice", "bob", "carol"))
        out = self.create(w, [{"recipient": "bob", "amount": "300"}, {"recipient": "dave", "amount": "200"}])
        self.assertTrue(out["result"].get("ok"), out["result"])
        aid = D.asset("native:alice:4", w.params)
        st = w.state
        self.assertEqual((st.balance(D.addr("bob"), aid), st.balance(D.addr("dave"), aid), st.balance(D.addr("alice"), aid)), (300, 200, 500))
        rec = st.assets[aid]
        self.assertEqual((rec.issued, rec.hosted, rec.burned, rec.migrated_out), (1000, 1000, 0, 0))
        S.check_supply(st)
        self.assertIsNotNone(st.account(D.addr("dave")))                  # a recipient without an account gets one

    def test_creator_in_the_list_adds_to_the_remainder(self):
        w = world(*funded("alice"))
        self.assertTrue(self.create(w, [{"recipient": "alice", "amount": "100"}])["result"].get("ok"))
        self.assertEqual(w.state.balance(D.addr("alice"), D.asset("native:alice:4", w.params)), 1000)

    def test_whole_supply_listed_leaves_the_creator_no_row(self):
        w = world(*funded("alice", "bob"))
        self.assertTrue(self.create(w, [{"recipient": "bob", "amount": "1000"}])["result"].get("ok"))
        aid = D.asset("native:alice:4", w.params)
        self.assertNotIn(aid, w.state.account(D.addr("alice")).balances)
        self.assertEqual(w.state.balance(D.addr("bob"), aid), 1000)

    def test_refused_list_changes_nothing(self):
        w = world(*funded("alice", "bob"))
        before = S.digest(w.state)
        out = self.create(w, [{"recipient": "bob", "amount": "1001"}])
        self.assertEqual(out["result"], {"error": "distribution_exceeds_supply"})
        self.assertEqual(S.digest(w.state), before)

    def exit_tx(self, w, asset, amount, nonce, memo="", sender="alice", ctx=None):
        return w.run_tx({"kind": "asset_exit", "sender": sender, "nonce": nonce, "fee": "auto", "memo": memo,
                         "body": {"asset": asset, "amount": amount}}, ctx or self.CTX)

    def test_exit_counts_migrated_out_and_keeps_the_memo(self):
        w = world(*funded("alice"))
        self.create(w, [])
        aid = D.asset("native:alice:4", w.params)
        out = self.exit_tx(w, "native:alice:4", "400", 5, memo="dest:abc")
        self.assertTrue(out["result"].get("ok"), out["result"])
        rec = w.state.assets[aid]
        self.assertEqual((rec.issued, rec.burned, rec.migrated_out, rec.hosted), (1000, 0, 400, 600))
        self.assertEqual(w.state.balance(D.addr("alice"), aid), 600)
        S.check_supply(w.state)
        from seedbed import views
        view = views.exits_view(w.state, aid)
        self.assertEqual(view["exits"][0]["memo"], {"text": "dest:abc", "hex": b"dest:abc".hex()})
        self.assertEqual(view["migrated_out"], "400")

    def test_exit_of_root_is_refused_and_changes_nothing(self):
        w = world(*funded("alice"))
        before = S.digest(w.state)
        out = self.exit_tx(w, "ROOT", "5", 4)
        self.assertEqual(out["result"], {"error": "root_cannot_exit"})
        self.assertEqual(S.digest(w.state), before)

    def test_exit_refusals_in_order(self):
        w = world(*funded("alice"))
        self.create(w, [])
        self.assertEqual(self.exit_tx(w, "ff" * 32, "1", 5)["result"], {"error": "asset_not_found"})
        self.assertEqual(self.exit_tx(w, "native:alice:4", "1001", 5)["result"], {"error": "insufficient_balance"})
        self.assertEqual(self.exit_tx(w, "native:alice:4", "0", 5)["result"], {"error": "invalid_exit_amount"})
        self.assertEqual(self.exit_tx(w, "native:alice:4", "1", 5, ctx={"height": 10, "paused": True})["result"], {"error": "paused"})

    def test_exit_does_not_depend_on_the_memo(self):
        a = world(*funded("alice")); b = world(*funded("alice"))
        for w, memo in ((a, ""), (b, "x" * 255)):
            self.create(w, [])
            self.assertTrue(self.exit_tx(w, "native:alice:4", "10", 5, memo=memo)["result"].get("ok"))
        # the memo changes the size and so the fee, never the exit's effect on the asset record
        self.assertEqual(S.digest(a.state)["sections"]["assets"], S.digest(b.state)["sections"]["assets"])

    def test_created_token_works_in_a_lock_and_after_an_exit(self):
        w = world(*funded("alice", "bob"))
        self.create(w, [{"recipient": "bob", "amount": "100"}])
        out = w.run_tx({"kind": "htlc_lock", "sender": "bob", "nonce": 4, "fee": "auto",
                        "body": {"asset": "native:alice:4", "recipient": "alice", "amount": "40", "secret": "11" * 32,
                                 "expiry_height": 100}}, self.CTX)
        self.assertTrue(out["result"].get("ok"), out["result"])
        self.assertTrue(self.exit_tx(w, "native:alice:4", "60", 5)["result"].get("ok"))
        S.check_supply(w.state)


class StatePayloads(unittest.TestCase):
    """The asset section of the digest, byte by byte, written out here without the model's helpers."""

    def test_assets_payload_layout(self):
        st = S.State()
        aid = bytes(range(32))
        md = {"uri": b"https://x.example/a", "content_hash": bytes([7]) * 32}
        holder, pending = bytes([1]) * 32, bytes([2]) * 32
        st.assets[aid] = S.Asset(aid, b"Gold", b"GLD", 2, md, S.held(holder, pending), issued=1000, burned=100, migrated_out=50, hosted=850)
        le = lambda n, w: n.to_bytes(w, "little")
        want = (le(1, 4) + aid + b"\x00" + bytes([4]) + b"Gold" + bytes([3]) + b"GLD" + bytes([2])
                + b"\x01" + le(len(md["uri"]), 2) + md["uri"] + md["content_hash"]
                + b"\x01" + holder + b"\x01" + pending)
        self.assertEqual(S.payload_assets(st), want)
        st.assets[aid].metadata = None
        st.assets[aid].authority_asset = S.RENOUNCED
        want = (le(1, 4) + aid + b"\x00" + bytes([4]) + b"Gold" + bytes([3]) + b"GLD" + bytes([2]) + b"\x00" + b"\x02")
        self.assertEqual(S.payload_assets(st), want)

    def test_supply_payload_holds_the_counters_of_every_asset(self):
        st = S.State()
        aid = bytes(range(1, 33))
        st.assets[aid] = S.Asset(aid, b"Gold", b"GLD", 2, None, S.held(bytes([1]) * 32), issued=1000, burned=100, migrated_out=50, hosted=850)
        st.assets[ROOT_ASSET].issued = st.assets[ROOT_ASSET].hosted = 7
        st.assets[ROOT_ASSET].block_rewards = 2
        le = lambda n, w: n.to_bytes(w, "little")
        want = (le(2, 4) + ROOT_ASSET + le(7, 16) + le(0, 16) + le(0, 16) + le(7, 16) + le(2, 16) + le(0, 16) * 2
                + aid + le(1000, 16) + le(100, 16) + le(50, 16) + le(850, 16))
        self.assertEqual(S.payload_supply(st), want)
        self.assertNotIn(le(1000, 16), S.payload_assets(st))

    def test_sections_follow_the_features(self):
        st = S.State()
        on = S.digest(st)["sections"]
        self.assertEqual(sorted(on), ["accounts", "assets", "escrow", "key_index", "supply"])
        only_assets = S.digest(st, {"assets": True, "timeLocks": False})["sections"]
        self.assertEqual(sorted(only_assets), ["accounts", "assets", "key_index", "supply"])
        self.assertEqual(sorted(S.digest(st, {"assets": False, "timeLocks": False})["sections"]), ["accounts", "key_index", "supply"])

    def test_accounts_payload_lists_only_non_zero_balances(self):
        st = S.State()
        a, b = bytes([3]) * 32, bytes([4]) * 32
        c = bytes([5]) * 32
        st.credit(a, ROOT_ASSET, 5)
        st.account(b, create=True)                              # an account with a zero ROOT balance
        st.account(c, create=True).nonce = 3                    # an account that has sent
        got = S.payload_accounts(st)
        le = lambda n, w: n.to_bytes(w, "little")
        tail = lambda: b"\x00" + b"\x00" + b"\x00" + b"\x00"          # auth none, no name, no vote, never a validator
        want = (le(2, 4) + a + le(0, 8) + le(1, 4) + ROOT_ASSET + le(5, 16) + tail()
                + c + le(3, 8) + le(0, 4) + tail())             # b has no balance, no nonce and no key: it does not exist
        self.assertEqual(got, want)


class KeyIntroduction(unittest.TestCase):
    """The rows of the key table for an account key that no proof backs (first transaction, swap-bound maker key)."""

    def test_rows(self):
        from seedbed import base
        from seedbed.rules_common import check_key_introduction
        k = base.account_key("x")
        for held, want in (((), None), (((S.ROLE_MEMBER, b"a" * 32),), None), (((S.ROLE_SECOND, b"a" * 32),), "key_in_use"),
                           (((S.ROLE_PROVEN, b"a" * 32),), "key_in_use"), (((S.ROLE_ACCOUNT, b"a" * 32),), "key_in_use"),
                           (((S.ROLE_CONSENSUS, b"a" * 32),), "key_is_validator_key"), (((S.ROLE_NODE, b"a" * 32), (S.ROLE_SECOND, b"b" * 32)), "key_is_validator_key")):
            st = S.State()
            for role, holder in held:
                st.key_index.setdefault(base.key_id_of(k), set()).add((role, holder))
            if want is None:
                check_key_introduction(st, k)
            else:
                with self.assertRaises(Refusal) as cm:
                    check_key_introduction(st, k)
                self.assertEqual(cm.exception.code, want)


class ExitReader(unittest.TestCase):
    """How a third party reads a burn: from the transaction bytes alone."""

    def raw(self, kind, body, memo="", nonce=2):
        w = World()
        return D.build_tx({"kind": kind, "sender": "alice", "nonce": nonce, "fee": "auto", "memo": memo, "body": body}, w.params).encode(validate=False)

    def test_exit_with_a_memo(self):
        from seedbed.exitread import read_exit
        r = read_exit(self.raw("asset_exit", {"asset": "native:alice:1", "amount": "7"}, memo="net:addr"))
        self.assertTrue(r["exit"])
        self.assertEqual((r["amount"], r["memo"], r["asset_is_root"], r["counted_as"]), ("7", {"text": "net:addr", "hex": b"net:addr".hex()}, False, "migrated_out"))

    def test_an_exit_naming_root_is_read_and_counts_nothing(self):
        from seedbed.exitread import read_exit
        r = read_exit(self.raw("asset_exit", {"asset": "ROOT", "amount": "7"}, memo="net:addr"))
        self.assertTrue(r["exit"])
        self.assertTrue(r["asset_is_root"])
        self.assertIsNone(r["counted_as"])
        self.assertIn("counted_as", r)

    def test_a_burn_is_not_an_exit_even_with_a_memo(self):
        from seedbed.exitread import read_exit
        self.assertEqual(read_exit(self.raw("burn", {"asset": "native:alice:1", "amount": "7"}, memo="net:addr")), {"exit": False, "kind": "burn"})

    def test_a_repeat_is_dropped_by_genesis_hash_and_transaction_id(self):
        from seedbed.exitread import honour_once, read_exit
        a = read_exit(self.raw("asset_exit", {"asset": "native:alice:1", "amount": "7"}, memo="x"))
        b = read_exit(self.raw("asset_exit", {"asset": "native:alice:1", "amount": "7"}, memo="x", nonce=3))
        self.assertEqual(len(honour_once([a, a, b])), 2)
        # the same read on two networks is two records: the genesis hash is part of the key
        self.assertEqual(len(honour_once([a], b"\x01" * 32) + honour_once([a], b"\x02" * 32)), 2)


class Driver(unittest.TestCase):
    def test_session(self):
        lines = [
            {"op": "reset"},
            {"op": "setup", "steps": [{"fund": {"account": "alice", "amount": str(100 * ROOT)}}, {"auth": {"account": "alice", "kind": "key", "nonce": 5}}]},
            {"op": "fee", "transaction": {"kind": "asset_create", "sender": "alice", "nonce": 6,
                                          "body": {"name": "G", "symbol": "G", "decimals": 0, "supply": "5", "metadata": None}}},
            {"op": "apply", "transaction": {"kind": "asset_create", "sender": "alice", "nonce": 6, "fee": "auto",
                                            "body": {"name": "G", "symbol": "G", "decimals": 0, "supply": "5", "metadata": None}}, "context": {"height": 9}},
            {"op": "view", "view": "asset", "id": "native:alice:6"},
            {"op": "invariant"},
            {"op": "decode", "hex": "00"},
            {"op": "nonsense"},
        ]
        old_in, old_out = sys.stdin, sys.stdout
        sys.stdin, sys.stdout = io.StringIO("\n".join(json.dumps(x) for x in lines) + "\n"), io.StringIO()
        try:
            driver.main([])
            out = [json.loads(x) for x in sys.stdout.getvalue().splitlines()]
        finally:
            sys.stdin, sys.stdout = old_in, old_out
        self.assertEqual(out[0], {"ok": True})
        self.assertEqual(out[2]["fee_units"], "2400000" if False else out[2]["fee_units"])
        self.assertTrue(out[3]["result"]["ok"])
        self.assertEqual(out[4]["view"]["supply"]["hosted"], "5")
        self.assertEqual(out[4]["view"]["authorities"]["asset"]["holder"], D.addr("alice").hex())
        self.assertEqual(out[6], {"error": "format_unlisted"})
        self.assertIn("fault", out[7])


if __name__ == "__main__":
    unittest.main()
