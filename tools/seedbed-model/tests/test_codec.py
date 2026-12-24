"""Codec, id and fee tests: every size and fee figure of the specification is recomputed here."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from seedbed import codec, fields, ids  # noqa: E402
from seedbed.base import PUBLIC_KEY_LEN, SIGNATURE_LEN, Reader, Refusal, ROOT_ASSET, account_address  # noqa: E402
from seedbed.desc import addr, asset, build_tx  # noqa: E402
from seedbed.fees import fee_floor, fee_floor_parts  # noqa: E402
from seedbed.params import Params  # noqa: E402

P = Params()
ROOT = 10 ** 18
A = bytes.fromhex("aa" * 32)
B = bytes.fromhex("bb" * 32)


def body_len(kind, b):
    return len(codec.encode_body(kind, b))


def refusal(fn, *a):
    try:
        fn(*a)
    except Refusal as r:
        return r.code
    return None


class Sizes(unittest.TestCase):
    def test_asset_create_bounds(self):
        small = {"name": b"a", "symbol": b"A", "decimals": 0, "supply": 1, "metadata": None}
        big = {"name": b"a" * 32, "symbol": b"A" * 12, "decimals": 18, "supply": 2 ** 128 - 1,
               "metadata": {"uri": b"https://" + b"a" * 248, "content_hash": bytes(32)}}
        self.assertEqual(body_len("asset_create", small), 24)
        self.assertEqual(body_len("asset_create", big), 356)
        listed = {**big, "distribution": [{"recipient": bytes([i // 256, i % 256]) + bytes(30), "amount": 1} for i in range(256)]}
        self.assertEqual(body_len("asset_create", listed), 354 + 2 + 48 * 256)
        self.assertEqual(body_len("asset_create", listed), 12644)
        self.assertEqual(body_len("asset_exit", {"asset": A, "amount": 1}), 48)

    def test_other_bodies(self):
        md = {"uri": b"https://x", "content_hash": bytes(32)}
        self.assertEqual(body_len("asset_metadata_update", {"asset": A, "metadata": None}), 33)
        big = {"asset": A, "metadata": {"uri": b"https://" + b"a" * 248, "content_hash": bytes(32)}}
        self.assertEqual(body_len("asset_metadata_update", big), 323)
        self.assertEqual(body_len("authority_propose", {"asset": A, "role": 0, "holder": B}), 65)
        for k in ("authority_accept", "authority_cancel", "authority_renounce"):
            self.assertEqual(body_len(k, {"asset": A, "role": 0}), 33)
        self.assertEqual(body_len("htlc_lock", {"asset": A, "recipient": B, "amount": 1, "hash_lock": A,
                                               "expiry_height": 9}), 116)
        self.assertEqual(body_len("htlc_claim", {"asset": A, "escrow_id": B, "secret": A}), 96)
        self.assertEqual(body_len("htlc_refund", {"asset": A, "escrow_id": B}), 64)
        entries = [{"amount": 1, "recipient": B, "unlock_slot": 5}] * 256
        self.assertEqual(body_len("time_lock_transfer", {"asset": A, "entries": entries}), 13346)
        self.assertEqual(body_len("time_lock_transfer", {"asset": A, "entries": entries[:1]}), 34 + 52)
        ids256 = [bytes([i]) * 32 for i in range(256)]
        self.assertEqual(body_len("time_lock_claim", {"asset": A, "ids": ids256}), 34 + 32 * 256)

    def test_256_entry_transaction_with_five_signatures(self):
        entries = [{"amount": 1, "recipient": B, "unlock_slot": 5}] * 256
        w = [codec.WitnessEntry(m, b"", bytes(SIGNATURE_LEN)) for m in range(5)]
        tx = codec.Transaction("time_lock_transfer", 2, A, 0, b"m" * 255, {"asset": A, "entries": entries}, w)
        self.assertEqual(len(tx.encode()), 30241)
        self.assertLessEqual(len(tx.encode()), P.max_tx_bytes)

    def test_swap_sizes(self):
        def offer(n, key):
            w = [codec.WitnessEntry(m, PUBLIC_KEY_LEN * b"k" if (key and m == 0) else b"", bytes(SIGNATURE_LEN))
                 for m in range(n)]
            return {"version": 1, "maker": A, "give_asset": A, "give_amount": 1, "want_asset": B, "want_amount": 1,
                    "expiry_height": 5, "maker_nonce": 0, "witness": w}

        self.assertEqual(len(codec.encode_offer_unsigned(offer(1, False))), 141)
        self.assertEqual(len(codec.encode_offer(offer(1, False))), 3457)
        self.assertEqual(len(codec.encode_offer(offer(1, True))), 5409)

        def swap(n_maker, n_taker, memo=b""):
            w = [codec.WitnessEntry(m, b"", bytes(SIGNATURE_LEN)) for m in range(n_taker)]
            return len(codec.Transaction("swap", 2, A, 0, memo, {"offer": offer(n_maker, False)}, w).encode(False))

        self.assertEqual(swap(1, 1), 6837)
        self.assertEqual(swap(5, 5), 33357)
        self.assertEqual(swap(5, 5) - P.max_tx_bytes, 589)
        self.assertEqual(swap(5, 5, b"m" * 255) - P.max_tx_bytes, 844)
        self.assertEqual(swap(5, 4), 30042)


class Distribution(unittest.TestCase):
    """The distribution list of an asset creation and the exit body: every bound at, below and above its limit."""

    def create(self, dist, supply=1000):
        body = {"name": b"a", "symbol": b"A", "decimals": 0, "supply": supply, "metadata": None, "distribution": dist}
        return codec.encode_body("asset_create", body, validate=False)

    def decode(self, raw):
        r = Reader(raw)
        return codec.decode_body("asset_create", r, P), r

    def e(self, i, amount=1):
        return {"recipient": bytes([i]) * 32, "amount": amount}

    def test_bounds(self):
        for n in (0, 1, 256):
            entries = [{"recipient": i.to_bytes(32, "big"), "amount": 1} for i in range(1, n + 1)]
            body, r = self.decode(self.create(entries, supply=1000))
            r.done()
            self.assertEqual(len(body["distribution"]), n)
        entries = [{"recipient": i.to_bytes(32, "big"), "amount": 1} for i in range(1, 258)]
        self.assertEqual(refusal(self.decode, self.create(entries)), "count_out_of_range")

    def test_order_amount_and_sum(self):
        self.assertEqual(refusal(self.decode, self.create([self.e(2), self.e(1)])), "invalid_distribution")
        self.assertEqual(refusal(self.decode, self.create([self.e(1), self.e(1)])), "invalid_distribution")
        self.assertEqual(refusal(self.decode, self.create([self.e(1, 0)])), "invalid_distribution")
        self.assertEqual(refusal(self.decode, self.create([self.e(1, 600), self.e(2, 401)])), "distribution_exceeds_supply")
        self.assertIsNone(refusal(self.decode, self.create([self.e(1, 600), self.e(2, 400)])))
        # the first refusal in reading order wins: the sum is judged as each entry is read
        self.assertEqual(refusal(self.decode, self.create([self.e(1, 2000), self.e(1, 0)])), "distribution_exceeds_supply")
        self.assertEqual(refusal(self.decode, self.create([self.e(2, 5), self.e(1, 2000)])), "invalid_distribution")

    def test_truncated_and_trailing(self):
        raw = self.create([self.e(1)])
        self.assertEqual(refusal(self.decode, raw[:-1]), "truncated")
        self.assertEqual(refusal(self.decode, raw[:-1 - 48]), "truncated")
        body, r = self.decode(raw + b"\x00")
        self.assertEqual(refusal(r.done), "trailing_bytes")

    def test_exit_body(self):
        raw = codec.encode_body("asset_exit", {"asset": A, "amount": 7})
        self.assertEqual(len(raw), 48)
        self.assertEqual(refusal(codec.decode_body, "asset_exit", Reader(raw), P), None)
        zero = codec.encode_body("asset_exit", {"asset": A, "amount": 0})
        self.assertEqual(refusal(codec.decode_body, "asset_exit", Reader(zero), P), "invalid_exit_amount")
        self.assertEqual(refusal(codec.decode_body, "asset_exit", Reader(raw[:47]), P), "truncated")

    def test_role_byte(self):
        for kind in ("authority_accept", "authority_cancel", "authority_renounce"):
            ok = codec.encode_body(kind, {"asset": A, "role": 0})
            self.assertIsNone(refusal(codec.decode_body, kind, Reader(ok), P))
            for role in (1, 2, 255):
                bad = codec.encode_body(kind, {"asset": A, "role": role})
                self.assertEqual(refusal(codec.decode_body, kind, Reader(bad), P), "invalid_role")


class Fees(unittest.TestCase):
    def fee(self, kind, body, nonce=2, signers=None, **kw):
        d = {"kind": kind, "sender": "alice", "nonce": nonce, "fee": "auto", "body": body, "signers": signers}
        tx = build_tx(d, P)
        units, floor = fee_floor(tx, P)
        return len(tx.encode()), units, floor / ROOT

    def test_plan_examples(self):
        n, units, root = self.fee("asset_create", {"name": "x" * 10, "symbol": "ABCD", "decimals": 3, "supply": "7",
                                  "metadata": {"uri": "https://" + "a" * 32, "content_hash": "00" * 32}})
        self.assertEqual((n, units), (3490, 2_400_245))
        self.assertAlmostEqual(root, 75.0077, places=4)
        listed = [{"recipient": f"{i:064x}", "amount": "1"} for i in range(256)]
        n, units, root = self.fee("asset_create", {"name": "x" * 10, "symbol": "ABCD", "decimals": 3, "supply": "7000",
                                  "metadata": {"uri": "https://" + "a" * 32, "content_hash": "00" * 32},
                                  "distribution": listed})
        self.assertEqual((n, units), (15778, 2_406_389))
        self.assertAlmostEqual(root, 75.1997, places=4)
        n, units, root = self.fee("asset_exit", {"asset": "native:alice:1", "amount": "5"})
        self.assertEqual((n, units), (3428, 214))
        self.assertAlmostEqual(root, 0.0067, places=4)
        n, units, root = self.fee("htlc_lock", {"asset": "ROOT", "recipient": "bob", "amount": "5",
                                  "secret": "11" * 32, "expiry_height": 100})
        self.assertEqual(n, 3496)
        self.assertAlmostEqual(root, 1.0078, delta=6e-5)
        n, units, root = self.fee("htlc_claim", {"asset": "ROOT", "escrow_id": "22" * 32, "secret": "11" * 32})
        self.assertEqual(n, 3476)
        self.assertAlmostEqual(root, 0.0074, places=4)
        n, units, root = self.fee("time_lock_claim", {"asset": "ROOT", "ids": ["22" * 32]})
        self.assertAlmostEqual(root, 0.0070, places=4)

    def test_swap_fee_counts_both_signatures(self):
        d = {"kind": "swap", "sender": "alice", "nonce": 2, "fee": "auto",
             "body": {"offer": {"maker": "bob", "give_asset": "ROOT", "give_amount": "1", "want_asset": "native:bob:1",
                                "want_amount": "1", "expiry_height": 9, "maker_nonce": 3}}}
        tx = build_tx(d, P)
        self.assertEqual(len(tx.encode()), 6837)
        units, floor = fee_floor(tx, P)
        self.assertEqual(units, 419)
        self.assertAlmostEqual(floor / ROOT, 0.0131, places=4)

    def test_a_schedule_of_sixteen_entries(self):
        two = [{"member": 0, "key": "alice"}, {"member": 1, "key": "alice"}]
        n, units, root = self.fee("time_lock_transfer", {"asset": "ROOT", "entries": [
            {"amount": "1000000000000000000000", "recipient": "bob", "unlock_slot": 99}]}, signers=two)
        self.assertEqual(n, 6781)
        self.assertAlmostEqual(root, 1.0122, places=4)
        self.assertAlmostEqual(16 * root, 16.196, delta=6e-4)
        n, units, root = self.fee("time_lock_transfer", {"asset": "ROOT", "entries": [
            {"amount": "1000000000000000000000", "recipient": "bob", "unlock_slot": 99 + i} for i in range(16)]},
            signers=two)
        self.assertAlmostEqual(root, 16.024, places=3)

    def test_overflow_is_a_typed_refusal(self):
        self.assertEqual(refusal(fee_floor_parts, "x", 2 ** 127, 2, 100, 1, P), "amount_overflow")
        p = Params(min_fee=2 ** 127, addon={"x": 1})
        self.assertEqual(refusal(fee_floor_parts, "x", 3, 1, 100, 1, p), "amount_overflow")

    def test_surcharges_are_exact(self):
        self.assertEqual(P.addon["assetCreate"], 2_400_000)
        self.assertEqual(P.addon["htlcLock"], 32_000)
        self.assertEqual(Params(min_fee=62_500_000_000_000).addon["assetCreate"], 1_200_000)
        with self.assertRaises(ValueError):
            Params(min_fee=7)


class Fields(unittest.TestCase):
    def test_name(self):
        for ok in (b"a", "Gold \u00e9".encode(), b"x" * 32, "\u0410".encode()):
            self.assertTrue(fields.parse_name(ok))
        for bad in (b"", b"x" * 33, b"a\x00", b"a\x7f", "a\u202eb".encode(), "a\u200bb".encode(), "\u2800".encode(),
                    "a\u2028".encode(), "\ufff9".encode(), b"\xff", b"\xed\xa0\x80", b"\xc0\x80", "\U000e0001".encode()):
            self.assertEqual(refusal(fields.parse_name, bad), "invalid_asset_name", bad)

    def test_name_spaces(self):
        for ok in (b"Gold Coin", b"a b c", "e\u0301".encode(), "\u00e9".encode(), "A\u0600B".encode()):
            self.assertTrue(fields.parse_name(ok), ok)
        for bad in (b" ", b"  ", b" GOLD", b"GOLD ", b"GO  LD", "GOLD\u00a0".encode(), "\u3000\u2003".encode(), "A\u1680B".encode(),
                    "A\u202fB".encode(), "A\u205fB".encode(), "A\u2005B".encode(), "A\u180eB".encode()):
            self.assertEqual(refusal(fields.parse_name, bad), "invalid_asset_name", bad)

    def test_symbol(self):
        self.assertEqual(fields.parse_symbol(b"AB09"), "AB09")
        for bad in (b"", b"a", b"A" * 13, "\u0410".encode(), b"A B", b"A-B"):
            self.assertEqual(refusal(fields.parse_symbol, bad), "invalid_asset_symbol")

    def test_uri(self):
        self.assertTrue(fields.parse_uri(b"https://a"))
        self.assertTrue(fields.parse_uri(b"ipfs://abc"))
        for bad in (b"https://", b"ipfs://", b"http://abcdef", b"https://a b", b"https://\xc3\xa9x",
                    b"https://" + b"a" * 249, b"ftp://abcdefg", b"HTTPS://abc"):
            self.assertEqual(refusal(fields.parse_uri, bad), "invalid_metadata_uri", bad)

    def test_last_slot(self):
        self.assertEqual(fields.LAST_SLOT, 536_870_911)
        self.assertEqual(refusal(fields.check_unlock_slot, fields.LAST_SLOT), None)
        self.assertEqual(refusal(fields.check_unlock_slot, fields.LAST_SLOT + 1), "invalid_unlock_slot")


class Ids(unittest.TestCase):
    def test_distinct_and_deterministic(self):
        g = bytes(range(32))
        a = ids.native_asset_id(27668, g, A, 1)
        self.assertEqual(a, ids.native_asset_id(27668, g, A, 1))
        self.assertNotEqual(a, ids.native_asset_id(27668, g, A, 2))
        self.assertNotEqual(a, ids.native_asset_id(17668, g, A, 1))
        self.assertNotEqual(a, ids.native_asset_id(27668, bytes(32), A, 1))
        self.assertNotEqual(a, ids.native_asset_id(27668, g, B, 1))
        self.assertNotEqual(ids.time_lock_entry_id(A, 0), ids.time_lock_entry_id(A, 1))

    def test_offer_signing_message_shape(self):
        m = ids.offer_signing_message(27668, bytes(range(32)), B)
        self.assertEqual(m[0], 23)
        self.assertEqual(m[1:24], b"heartwood/sign/offer/v1")
        self.assertEqual(len(m), 1 + 23 + 8 + 32 + 32)
        self.assertTrue(m.startswith(bytes([23]) + b"heart"))


class Decode(unittest.TestCase):
    def test_round_trip_and_trailing(self):
        d = {"kind": "htlc_claim", "sender": "alice", "nonce": 2, "fee": "auto",
             "body": {"asset": "ROOT", "escrow_id": "22" * 32, "secret": "11" * 32}}
        tx = build_tx(d, P)
        data = tx.encode()
        self.assertEqual(codec.decode_transaction(data, P).encode(), data)
        self.assertEqual(refusal(codec.decode_transaction, data + b"\x00", P), "trailing_bytes")
        self.assertEqual(refusal(codec.decode_transaction, data[:-1], P), "truncated")

    def test_inactive_type_is_reserved(self):
        p = Params(features={"assets": False, "timeLocks": False, "htlc": False, "swaps": False})
        d = {"kind": "htlc_claim", "sender": "alice", "nonce": 2, "fee": "auto",
             "body": {"asset": "ROOT", "escrow_id": "22" * 32, "secret": "11" * 32}}
        data = build_tx(d, P).encode()
        self.assertEqual(refusal(codec.decode_transaction, data, p), "reserved_type")
        d2 = {"kind": "transfer", "sender": "alice", "nonce": 2, "fee": "auto",
              "body": {"asset": "native:alice:1", "items": [{"amount": "1", "recipient": "bob"}]}}
        self.assertEqual(refusal(codec.decode_transaction, build_tx(d2, P).encode(), p), "asset_not_accepted")


if __name__ == "__main__":
    unittest.main()
