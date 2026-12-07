"""The audit of the decode bounds: the declared list against the model's decoder and the specification's field
table, and the audit itself on small record lists built with the model's own encoders."""

import contextlib
import dataclasses
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from seedbed import bounds, codec, fields, milestones, offerfile  # noqa: E402
from seedbed.base import PUBLIC_KEY_LEN, SIGNATURE_LEN, U32, U64, U128  # noqa: E402
from seedbed.params import Params  # noqa: E402

A = bytes.fromhex("aa" * 32)
B = bytes.fromhex("bb" * 32)
P = Params()


def rec(rid, op, inp):
    """A record in the stored form whose output is the model's own answer for the input."""
    out = bounds.model_outcome({"op": op, "input": inp})
    assert out is not None, op
    return {"id": rid, "op": op, "input": inp, "output": {"ok": True} if out == "ok" else {"error": out}}


def body(rid, kind, d):
    return rec(rid, "body.decode", {"kind": kind, "hex": codec.encode_body(kind, d, validate=False).hex()})


def create(**kw):
    d = {"name": b"Gold", "symbol": b"GLD", "decimals": 2, "supply": 5, "metadata": None}
    d.update(kw)
    return d


def offer(**kw):
    wit = kw.pop("witness", [codec.WitnessEntry(0, b"", bytes(SIGNATURE_LEN))])
    o = {"version": 1, "maker": A, "give_asset": A, "give_amount": 5, "want_asset": B, "want_amount": 7,
         "expiry_height": 100, "maker_nonce": 3, "witness": wit}
    o.update(kw)
    return {"offer": o}


def entry(member=0, key_len=0, sig_len=SIGNATURE_LEN):
    key = (b"\x01" * key_len) if key_len else b""
    return codec.WitnessEntry(member, key, bytes(sig_len))


def at_value(quantity, v):
    """A record whose bounded quantity `quantity` has the value `v`, every other field valid; None when the encoders
    cannot write the value."""
    rid = f"t:{quantity}:{v}"
    field = {"decimals": "field.decimals", "metadata_flag": "field.flag", "role": "field.role",
             "dist_count": "field.distribution_count", "unlock_slot": "field.unlock_slot"}
    try:
        if quantity in field:
            return rec(rid, field[quantity], {"value": v})
        if quantity == "supply":
            return rec(rid, "field.supply", {"value": str(v)})
        if quantity == "exit_amount":
            return rec(rid, "field.exit_amount", {"value": str(v)})
        if quantity == "name_len":
            return body(rid, "asset_create", create(name=b"a" * v))
        if quantity == "symbol_len":
            return body(rid, "asset_create", create(symbol=b"A" * v))
        if quantity == "uri_len":
            return rec(rid, "field.uri", {"hex": (b"ipfs://" + b"a" * max(v - 7, 0))[:v].hex()})
        if quantity == "dist_amount":
            return rec(rid, "field.distribution_entry", {"recipient_hex": B.hex(), "amount": str(v), "previous_hex": None,
                                                         "running_sum": "0", "supply": "10"})
        if quantity == "dist_sum_over_supply":
            return rec(rid, "field.distribution_entry", {"recipient_hex": B.hex(), "amount": str(4 + v), "previous_hex": None,
                                                         "running_sum": "6", "supply": "10"})
        if quantity == "time_lock_transfer.count":
            return body(rid, "time_lock_transfer", {"asset": A, "entries": [{"amount": 1, "recipient": B, "unlock_slot": 5}] * v})
        if quantity == "time_lock_transfer.amount":
            return body(rid, "time_lock_transfer", {"asset": A, "entries": [{"amount": v, "recipient": B, "unlock_slot": 5}]})
        if quantity == "time_lock_claim.count":
            return body(rid, "time_lock_claim", {"asset": A, "ids": [i.to_bytes(32, "big") for i in range(v)]})
        if quantity == "htlc_lock.amount":
            return body(rid, "htlc_lock", {"asset": A, "recipient": B, "amount": v, "hash_lock": A, "expiry_height": 9})
        if quantity == "offer.version":
            return body(rid, "swap", offer(version=v))
        if quantity == "offer.give_amount":
            return body(rid, "swap", offer(give_amount=v))
        if quantity == "offer.want_amount":
            return body(rid, "swap", offer(want_amount=v))
        if quantity == "transfer.count":
            return body(rid, "transfer", {"asset": A, "items": [{"amount": 1, "recipient": B}] * v})
        if quantity == "transfer.amount":
            return body(rid, "transfer", {"asset": A, "items": [{"amount": v, "recipient": B}]})
        if quantity == "burn.amount":
            return body(rid, "burn", {"asset": A, "amount": v})
        if quantity == "witness.count":
            return body(rid, "swap", offer(witness=[entry(m) for m in range(v)]))
        if quantity == "witness.member":
            return body(rid, "swap", offer(witness=[entry(v)]))
        if quantity == "witness.key_len":
            return body(rid, "swap", offer(witness=[entry(0, key_len=v)]))
        if quantity == "witness.sig_len":
            return body(rid, "swap", offer(witness=[entry(0, sig_len=v)]))
        if quantity == "tx.nonce":
            return rec(rid, "tx.decode", {"hex": whole_tx("burn", {"asset": "aa" * 32, "amount": "1"}, nonce=v).encode(validate=False).hex()})
        if quantity == "uri_len.https":
            return rec(rid, "field.uri", {"hex": (b"https://" + b"a" * max(v - 8, 0))[:v].hex()})
        if quantity == "amount_text":
            return rec(rid, "field.amount_text", {"text": str(v)})
        if quantity in OFFER_FILE:
            return rec(rid, "offer.file_parse", {"chain_id": 27668, "file": OFFER_FILE[quantity](offer_file(), v)})
        if quantity == "loader.fee_floor":
            return rec(rid, "milestone.check", {"chain_id": 27668, "entries": floor_file(v)})
        if quantity == "loader.entry_height":
            return rec(rid, "milestone.check", {"chain_id": 27668, "entries": entry_height_file(v)})
        if quantity in LOADER_KEY:
            chain = 17668 if quantity.endswith(".public") else 27668
            return rec(rid, "milestone.check", {"chain_id": chain, "entries": milestone_file(**{LOADER_KEY[quantity]: v})})
        if quantity == "tx.memo_len":
            tx = whole_tx("burn", {"asset": "aa" * 32, "amount": "1"})
            tx.memo = b"m" * v
            return rec(rid, "tx.decode", {"hex": tx.encode(validate=False).hex()})
        if quantity == "tx.root_transfer_total":
            tx = whole_tx("transfer", {"asset": "ROOT", "items": [{"amount": "1", "recipient": "bob"}]})
            tx.body["items"][0]["amount"] = v - tx.fee
            return rec(rid, "tx.decode", {"hex": tx.encode(validate=False).hex()})
    except (ValueError, OverflowError):
        return None                      # the value does not fit the field's width
    return "none"


def offer_file(**kw):
    """The file form of an offer that the reader accepts, without the offer id (a changed field would not match it)."""
    return offerfile.to_file(offer(**kw)["offer"], 27668, with_id=False)


def _put(*path):
    def put(f, v):
        d = f
        for k in path[:-1]:
            d = d[k]
        d[path[-1]] = v
        return f
    return put


OFFER_FILE = {"offer_file.version": _put("version"), "offer_file.expiry_height": _put("expiryHeight"), "offer_file.maker_nonce": _put("makerNonce"),
              "offer_file.asset_id_len": lambda f, v: _put("give", "assetId")(f, "a" * v),
              "offer_file.give_amount": lambda f, v: _put("give", "amount")(f, str(v)),
              "offer_file.want_amount": lambda f, v: _put("want", "amount")(f, str(v))}


LOADER_KEY = {"loader.max_entries": "timeLocks.maxEntries", "loader.min_entry_whole_units": "timeLocks.minEntryWholeUnits",
              "loader.min_lock_blocks": "htlc.minLockBlocks", "loader.min_lock_blocks.public": "htlc.minLockBlocks",
              "loader.addon_bytes": "dynamicFees.addonBytes.assetCreate",
              "loader.max_entries.reader": "timeLocks.maxEntries", "loader.min_entry_whole_units.reader": "timeLocks.minEntryWholeUnits",
              "loader.min_lock_blocks.reader": "htlc.minLockBlocks"}
LOADER = set(LOADER_KEY) | {"loader.fee_floor", "loader.entry_height"}


def floor_file(value):
    """A one-entry file whose fee floor `(A + ceil(L / 2)) x minFee` is `value`: with the block limit of this release where a
    factor of the value from 16,384 up is at hand (65,537 or 2^15), else with no surcharge and a block limit of 4."""
    half = -(-P.max_tx_bytes // 2)
    for factor, limit in ((65537, P.max_tx_bytes), (2 ** 15, P.max_tx_bytes), (2, 4)):
        if value % factor == 0:
            kv = {"dynamicFees.minFee": str(value // factor), "block.maxTransactionBytes": limit,
                  "dynamicFees.addonBytes.assetCreate": factor - (half if limit == P.max_tx_bytes else 2)}
            assert milestones.floor_value(kv) == value
            return [{"height": 1, "set": kv}]
    raise AssertionError(value)


def milestone_file(**changes):
    """A one-entry file with every feature of the layer from height 1, as a development network writes it, with keys replaced."""
    kv = {**milestones.ENFORCING, **milestones.devnet_entry(1, ["assets", "timeLocks", "htlc", "swaps"])["set"]}
    kv.update(changes)
    return [{"height": 1, "set": kv}]


def entry_height_file(height):
    """A file with an entry at `height`: the entry alone below 2 (the first entry is at height 1), after the devnet entry at height 1 above."""
    if height < 2:
        return [{"height": height, "set": milestone_file()[0]["set"]}]
    return milestone_file() + [{"height": height, "set": {}}]


def whole_tx(kind, body_desc, nonce=2):
    from seedbed.desc import build_tx
    return build_tx({"kind": kind, "sender": "alice", "nonce": nonce, "fee": "auto", "body": body_desc}, P)


# no accepted transaction is built at the length limit here: the entry is held against the constant
NO_BUILDER = {"tx.length"}


def subset(*quantities):
    return [b for b in bounds.BOUNDS if b.quantity in quantities]


def run(records, bnds, cov=None):
    return bounds.audit(records, bnds, cov)


class TheList(unittest.TestCase):
    def test_names_are_unique_and_constants_are_the_models(self):
        names = [b.name for b in bounds.BOUNDS]
        self.assertEqual(len(names), len(set(names)))
        by = {b.name: b.value for b in bounds.BOUNDS}
        self.assertEqual(by["name length, maximum"], fields.NAME_MAX)
        self.assertEqual(by["symbol length, maximum"], fields.SYMBOL_MAX)
        self.assertEqual(by["decimals, maximum"], fields.DECIMALS_MAX)
        self.assertEqual(by["metadata URI length, minimum"], fields.URI_MIN)
        self.assertEqual(by["metadata URI length, maximum"], fields.URI_MAX)
        self.assertEqual(by["distribution list count, maximum"], fields.DIST_MAX)
        self.assertEqual(by["unlock slot, maximum"], fields.LAST_SLOT)
        self.assertEqual(by["time-locked transfer entry count, maximum"], P.max_entries)
        self.assertEqual(by["time-locked claim id count, maximum"], codec.MAX_CLAIM_ENTRIES)
        self.assertEqual(by["witness entry count, maximum"], P.max_witness_entries)
        self.assertEqual(by["witness member index, maximum"], P.max_witness_entries - 1)
        self.assertEqual(by["witness key length, carried key"], PUBLIC_KEY_LEN)
        self.assertEqual(by["witness signature length"], SIGNATURE_LEN)
        self.assertEqual(by["transaction length, maximum"], P.max_tx_bytes)
        self.assertEqual(by["supply, maximum"], U128)
        self.assertEqual(by["transaction nonce, minimum"], 1)
        self.assertEqual(by["amount text, maximum"], U128)
        self.assertEqual(by["offer file expiryHeight, maximum"], U32)
        self.assertEqual(by["offer file makerNonce, maximum"], U64)
        self.assertEqual(by["offer file version"], 1)
        self.assertEqual(by["offer file AssetID text length"], 2 * len(A))
        self.assertEqual({b.quantity for b in bounds.BOUNDS if b.name.startswith("offer file ")}, set(OFFER_FILE))
        self.assertEqual(by["loader: htlc.minLockBlocks on a public network, minimum"], milestones.PUBLIC_MIN_LOCK)
        self.assertEqual(by["loader: dynamicFees.addonBytes value, maximum"], milestones.ADDON_MAX)
        self.assertEqual(by["loader: timeLocks.minEntryWholeUnits, maximum"], milestones.UINT64_MAX)
        self.assertEqual({b.quantity for b in bounds.BOUNDS if b.name.startswith("loader: ")}, LOADER)
        reader = {b.name: b for b in bounds.BOUNDS if b.quantity.endswith(".reader")}
        self.assertEqual(len(reader), 5)
        for b in reader.values():
            self.assertEqual(b.value, milestones.INT64_MIN if b.kind == "min" else milestones.UINT64_MAX, b.name)
            self.assertEqual((b.code, b.inner + ".reader", bool(b.at_code)), ("bad_value", b.quantity, True), b.name)
        self.assertEqual(by["loader: fee floor of the values in force, maximum"], U128)
        self.assertEqual(by["metadata URI length with the https:// prefix, minimum"], len(b"https://") + 1)
        for b in bounds.BOUNDS:
            self.assertTrue(b.constant, b.name)

    def test_every_value_is_the_decoders(self):
        """The model's decoder accepts each bound's value, and answers each neighbour as the list says."""
        unbuilt = set()
        for b in bounds.BOUNDS:
            for v, expect in ((b.value, b.at), (b.value - 1, b.below), (b.value + 1, b.above)):
                if expect is None:
                    continue
                r = at_value(b.quantity, v)
                if r == "none":
                    unbuilt.add(b.quantity)
                    continue
                self.assertIsNotNone(r, (b.name, v))
                got = r["output"].get("error", "accepted")
                want = {"accepted": "accepted", "refused": b.code}.get(expect, b.at_code)
                self.assertTrue(want, (b.name, v))
                self.assertEqual(got, want, (b.name, v))
        self.assertEqual(unbuilt, NO_BUILDER)

    def test_the_memo_length_is_the_width_of_its_length_byte(self):
        b = next(b for b in bounds.BOUNDS if b.quantity == "tx.memo_len")
        self.assertEqual(at_value("tx.memo_len", b.value)["output"], {"ok": True})
        self.assertIsNone(at_value("tx.memo_len", b.value + 1))        # one more byte cannot be written

    def test_which_check_answers_at_the_ends_of_the_range_of_a_64_bit_reader(self):
        """At an end of the reader's range and inside it the table of types passes the value and the layer's own range refuses
        it; one step outside, the table of types refuses it (`bad_value`) before the layer's range is asked."""
        for b in bounds.BOUNDS:
            if not b.at_code:
                continue
            key, step = LOADER_KEY[b.quantity], (1 if b.kind == "max" else -1)
            for v in (b.value, b.value - step):
                milestones._config_check(key, v)                           # the table of types passes it
                with self.assertRaises(bounds.Refusal) as caught:
                    milestones._layer_check(27668, {key: v})
                self.assertEqual(caught.exception.code, b.at_code, (b.name, v))
            with self.assertRaises(bounds.Refusal) as caught:
                milestones._config_check(key, b.value + step)
            self.assertEqual(caught.exception.code, b.code, b.name)
        # above its range the lock minimum gets the same word from both checks
        self.assertEqual({(b.at_code, b.code) for b in bounds.BOUNDS if b.quantity == "loader.min_lock_blocks.reader" and b.kind == "max"},
                         {("bad_value", "bad_value")})

    def test_the_fee_floor_one_below_the_largest_needs_a_block_limit_of_four_or_less(self):
        """2^128 - 2 is twice the prime 2^127 - 1 (Lucas-Lehmer), so a floor `(A + ceil(L / 2)) x minFee` of that value has
        `A + ceil(L / 2)` at 1 or 2 or a base rate of 1 or 2; the first factor is then far above what a surcharge of at most
        2^40 for each of 2^64 - 1 entries and a block limit of at most 2^32 - 1 can give."""
        s, m = 4, 2 ** 127 - 1
        for _ in range(125):
            s = (s * s - 2) % m
        self.assertEqual(s, 0)
        self.assertEqual(2 * m, U128 - 1)
        self.assertLess(milestones.ADDON_MAX * milestones.UINT64_MAX + 2 ** 31, m)
        self.assertEqual(milestones.floor_value(floor_file(U128 - 1)[0]["set"]), U128 - 1)
        self.assertEqual(floor_file(U128 - 1)[0]["set"]["block.maxTransactionBytes"], 4)

    def test_no_bound_is_declared_open(self):
        """The exact set of the bounds declared open. A bound added to the list without its records must be named here with
        its reason, or this test fails."""
        self.assertEqual({b.name: b.open for b in bounds.BOUNDS if b.open}, {})

    @unittest.skipUnless(bounds.VECTORS.exists() and bounds.SPEC.exists(), "the vectors are not in this tree")
    def test_the_stored_records_leave_no_bound_open(self):
        directory = pathlib.Path(os.environ.get("AC_VECTORS_DIR") or bounds.VECTORS)
        res = bounds.audit(bounds.load(directory), spec_text=bounds.SPEC.read_text())
        self.assertEqual([r.bound.name for r in res.open()], [])
        self.assertEqual([r.bound.name for r in res.rows if not r.covered], [])
        self.assertEqual(res.status(), 0)

    def test_a_leg_that_cannot_be_written_says_why(self):
        for b in bounds.BOUNDS:
            self.assertEqual(b.below is None, bool(b.no_below), b.name)
            self.assertEqual(b.above is None, bool(b.no_above), b.name)
            if b.below == "refused" or b.above == "refused":
                self.assertTrue(b.code, b.name)

    @unittest.skipUnless(bounds.SPEC.exists(), "the specification is not in this tree")
    def test_specification_references(self):
        text = bounds.SPEC.read_text()
        self.assertEqual(bounds.unstated(text), [])
        self.assertEqual(bounds.missing_in_model(text), [])

    def test_a_field_rule_without_a_bound_is_missing_in_the_model(self):
        table = ("## 3. Field rules\n\n| Field | Rule | Refusal |\n|---|---|---|\n"
                 + "".join(f"| {name} | a rule | `code` |\n" for name in list(bounds.FIELD_ROWS) + ["Lot size"])
                 + "\n## 4. Byte layouts\n")
        self.assertEqual(bounds.missing_in_model(table), ["Lot size"])


class TheAudit(unittest.TestCase):
    def three(self):
        return [at_value("symbol_len", 12), at_value("symbol_len", 11), at_value("symbol_len", 13),
                at_value("symbol_len", 1), at_value("symbol_len", 2), at_value("symbol_len", 0)]

    def test_all_three_records_found(self):
        res = run(self.three(), subset("symbol_len"))
        self.assertEqual([(r.bound.name, r.at, r.below, r.above) for r in res.rows],
                         [("symbol length, minimum", "t:symbol_len:1", "t:symbol_len:0", "t:symbol_len:2"),
                          ("symbol length, maximum", "t:symbol_len:12", "t:symbol_len:11", "t:symbol_len:13")])
        self.assertTrue(res.ok)

    def test_a_missing_record_above_fails(self):
        recs = [r for r in self.three() if r["id"] != "t:symbol_len:13"]
        res = run(recs, subset("symbol_len"))
        row = res.rows[1]
        self.assertEqual((row.at, row.below, row.above), ("t:symbol_len:12", "t:symbol_len:11", None))
        self.assertEqual(row.missing, ["above"])
        self.assertFalse(res.ok)
        self.assertTrue(res.rows[0].covered)

    def test_two_steps_away_is_not_just_outside(self):
        recs = [r for r in self.three() if r["id"] != "t:symbol_len:13"] + [at_value("symbol_len", 14)]
        row = run(recs, subset("symbol_len")).rows[1]
        self.assertIsNone(row.above)
        self.assertEqual(row.nearest["above"], (14, "t:symbol_len:14"))

    def test_the_loose_reading_takes_any_value_inside_and_any_refusal_outside(self):
        recs = [at_value("symbol_len", v) for v in (5, 14)]
        row = run(recs, subset("symbol_len")).rows[1]
        self.assertEqual(row.missing, ["at", "below", "above"])
        self.assertEqual((row.inside, row.outside), ((5, "t:symbol_len:5"), (14, "t:symbol_len:14")))
        self.assertTrue(row.loose_covered)
        self.assertFalse(row.covered)
        # the record nearest the bound is the one named
        recs += [at_value("symbol_len", v) for v in (7, 20, 13)]
        row = run(recs, subset("symbol_len")).rows[1]
        self.assertEqual((row.inside, row.outside), ((7, "t:symbol_len:7"), (13, "t:symbol_len:13")))
        # the minimum of the same quantity: values inside, and no refusal below it
        row = run(recs, subset("symbol_len")).rows[0]
        self.assertEqual((row.inside, row.outside, row.loose_missing), ((5, "t:symbol_len:5"), None, ["outside"]))

    def test_the_loose_reading_needs_an_accepted_value(self):
        res = run([at_value("symbol_len", 13)], subset("symbol_len"))
        self.assertEqual(res.rows[1].loose_missing, ["inside"])
        self.assertFalse(res.ok_loose)

    def test_the_loose_reading_of_an_exact_value(self):
        recs = [at_value("witness.key_len", 0), at_value("witness.key_len", 100)]
        rows = run(recs, subset("witness.key_len")).rows
        self.assertEqual([r.bound.value for r in rows], [0, PUBLIC_KEY_LEN])
        self.assertEqual((rows[0].inside, rows[0].outside), ((0, "t:witness.key_len:0"), (100, "t:witness.key_len:100")))
        self.assertEqual(rows[1].loose_missing, ["inside"])       # a key of no length is not a carried key
        self.assertEqual(rows[1].outside, (100, "t:witness.key_len:100"))    # a refused length is outside both exact values
        self.assertIsNone(rows[1].above or rows[1].below or rows[0].above)   # and one step from neither

    def test_the_loose_reading_asks_no_refusal_where_none_can_be_written(self):
        row = run([at_value("tx.memo_len", 3)], subset("tx.memo_len")).rows[0]
        self.assertEqual((row.loose_missing, row.missing), ([], ["at", "below"]))

    def test_strict_coverage_is_loose_coverage(self):
        res = run(self.three(), subset("symbol_len"))
        self.assertTrue(res.ok and res.ok_loose)

    def test_the_value_at_the_bound_must_be_accepted(self):
        lower = body("t:lower", "asset_create", create(symbol=b"a" * 12))          # twelve bytes, refused for its letters
        self.assertEqual(lower["output"], {"error": "invalid_asset_symbol"})
        row = run([lower], subset("symbol_len")).rows[1]
        self.assertIsNone(row.at)

    def test_a_refusal_for_an_earlier_field_is_not_the_bounds(self):
        both = body("t:both", "asset_create", create(name=b"", symbol=b"A" * 13))
        self.assertEqual(both["output"], {"error": "invalid_asset_name"})
        res = run([both], subset("name_len", "symbol_len"))
        by = {r.bound.name: r for r in res.rows}
        self.assertEqual(by["name length, minimum"].below, "t:both")
        self.assertIsNone(by["symbol length, maximum"].above)

    def test_a_refusal_with_another_code_is_not_the_bounds(self):
        r = at_value("symbol_len", 13)
        r["output"] = {"error": "truncated"}
        res = run([r], subset("symbol_len"))
        self.assertIsNone(res.rows[1].above)
        self.assertEqual(res.stale, ["t:symbol_len:13"])           # and the model answers this input otherwise
        self.assertFalse(res.ok)

    def test_an_order_refusal_is_not_a_zero_amount(self):
        d = create(distribution=[{"recipient": B, "amount": 1}, {"recipient": A, "amount": 0}])
        r = body("t:order", "asset_create", d)
        self.assertEqual(r["output"], {"error": "invalid_distribution"})
        row = run([r], subset("dist_amount")).rows[0]
        self.assertIsNone(row.below)

    def test_an_exact_length_needs_a_refusal_on_each_side(self):
        recs = [at_value("witness.sig_len", SIGNATURE_LEN + d) for d in (0, -1, 1)]
        row = run(recs, subset("witness.sig_len")).rows[0]
        self.assertEqual((row.bound.below, row.bound.above), ("refused", "refused"))
        self.assertTrue(row.covered)
        row = run(recs[:2], subset("witness.sig_len")).rows[0]
        self.assertEqual(row.missing, ["above"])

    def test_a_leg_no_input_can_reach_is_not_missing(self):
        recs = [at_value("role", 0), at_value("role", 1)]
        row = run(recs, subset("role")).rows[0]
        self.assertIsNone(row.bound.below)
        self.assertTrue(row.covered)

    def longest_swap(self, offer_signatures=4, signatures=5, memo=255, key=True):
        """A swap whose offer carries the maker's key on its first entry (or no key), with the given counts of signatures and a memo."""
        from seedbed import base, codec
        tx = whole_tx("burn", {"asset": "aa" * 32, "amount": "1"})
        sig = bytes(base.SIGNATURE_LEN)
        witness = [codec.WitnessEntry(0, base.account_key("maker") if key else b"", sig)] + [codec.WitnessEntry(i, b"", sig) for i in range(1, offer_signatures)]
        tx.kind, tx.memo = "swap", b"m" * memo
        tx.body = {"offer": {"version": 1, "maker": bytes(32), "give_asset": b"\xaa" * 32, "give_amount": 5, "want_asset": b"\xbb" * 32,
                             "want_amount": 7, "expiry_height": 100, "maker_nonce": 3, "witness": witness}}
        tx.witness = [codec.WitnessEntry(i, b"", sig) for i in range(signatures)]
        return tx.encode(validate=False)

    def test_no_accepted_transaction_is_as_long_as_the_limit_or_one_byte_shorter(self):
        """The entry of the transaction limit: recomputed from the model's constants and layouts. The lengths a swap
        can have (2 to 10 signatures, up to two carried keys, a memo of 0 to 255 bytes) and the longest transaction of every
        other operation: none is 32,250 to 32,768 bytes long, the longest below is `LONGEST_TX` (32,249) and the shortest
        above is `NEXT_TX` (33,357)."""
        from seedbed import base, codec
        limit = P.max_tx_bytes
        envelope = len(whole_tx("burn", {"asset": "aa" * 32, "amount": "1"}).encode(validate=False)) - 48 - (1 + 6 + base.SIGNATURE_LEN)
        entry = 6 + base.SIGNATURE_LEN                       # scheme, member, two lengths, the signature
        offer = 141                                          # assets.md section 4.9: the offer without its witness
        self.assertEqual(len(self.longest_swap(1, 1, 0)), envelope + offer + 2 + 2 * entry + base.PUBLIC_KEY_LEN)
        swaps = {envelope + offer + 2 + n * entry + keys * base.PUBLIC_KEY_LEN + memo
                 for n in range(2, 2 * P.max_witness_entries + 1) for keys in (0, 1, 2) for memo in range(256)}
        self.assertEqual(max(x for x in swaps if x <= limit), bounds.LONGEST_TX)
        self.assertFalse([x for x in swaps if bounds.LONGEST_TX < x <= limit])
        self.assertEqual(min(x for x in swaps if x > limit), bounds.NEXT_TX)
        self.assertEqual((bounds.LONGEST_TX, bounds.NEXT_TX, limit), (32249, 33357, 32768))
        self.assertEqual(bounds.NEXT_TX, envelope + offer + 2 + 2 * P.max_witness_entries * entry)   # ten signatures, no key, no memo
        largest_body = {
            "asset_create": codec.encode_body("asset_create", {"name": b"n" * 32, "symbol": b"S" * 12, "decimals": 18, "supply": 2 ** 128 - 1,
                                                               "metadata": {"uri": b"https://" + b"a" * 248, "content_hash": bytes(32)},
                                                               "distribution": [{"recipient": (i + 1).to_bytes(32, "big"), "amount": 1} for i in range(256)]}),
            "time_lock_transfer": codec.encode_body("time_lock_transfer", {"asset": bytes(32), "entries": [
                {"amount": 1, "recipient": bytes(32), "unlock_slot": 9}] * 256}),
            "time_lock_claim": codec.encode_body("time_lock_claim", {"asset": bytes(32), "ids": [(i + 1).to_bytes(32, "big") for i in range(256)]}),
            "transfer": codec.encode_body("transfer", {"asset": bytes(32), "items": [{"amount": 1, "recipient": bytes(32)}] * 256}),
            "asset_metadata_update": codec.encode_body("asset_metadata_update", {"asset": bytes(32), "metadata": {
                "uri": b"https://" + b"a" * 248, "content_hash": bytes(32)}}),
        }
        for kind, raw in largest_body.items():
            top = envelope + 255 + len(raw) + 1 + P.max_witness_entries * entry + base.PUBLIC_KEY_LEN
            self.assertLess(top, bounds.LONGEST_TX, kind)
        from seedbed.vectors_core import sample_bodies       # every other body has a fixed width, below the shortest of those above
        others = [len(codec.encode_body(k, b)) for k, _, b in sample_bodies() if k not in largest_body and k != "swap"]
        self.assertLess(max(others), min(len(raw) for raw in largest_body.values()))
        # the model's own answers for the shapes on each side
        longest = self.longest_swap()
        self.assertEqual(len(longest), bounds.LONGEST_TX)
        codec.decode_transaction(longest, P)
        with self.assertRaises(bounds.Refusal) as r:         # a tenth signature
            codec.decode_transaction(self.longest_swap(5, 5, 0), P)
        self.assertEqual(r.exception.code, "tx_too_large")
        nxt = self.longest_swap(5, 5, 0, key=False)          # the next shape: ten signatures, no carried key, no memo
        self.assertEqual(len(nxt), bounds.NEXT_TX)
        with self.assertRaises(bounds.Refusal) as r:
            codec.decode_transaction(nxt, P)
        self.assertEqual(r.exception.code, "tx_too_large")

    def test_a_bound_no_accepted_input_reaches_asks_for_the_nearest_accepted_record(self):
        b = subset("tx.length")[0]
        self.assertEqual((b.reach, b.below), (bounds.LONGEST_TX, None))
        self.assertEqual(b.no_at, "no accepted transaction of 32,768 or 32,767 bytes exists in this layer: "
                                  "the longest is 32,249 and the next shape is 33,357")
        self.assertEqual(b.no_below, b.no_at)
        longest = rec("t:longest", "tx.decode", {"hex": self.longest_swap().hex()})
        shorter = rec("t:shorter", "tx.decode", {"hex": self.longest_swap(memo=254).hex()})
        above = rec("t:above", "tx.decode", {"zero_filled_length": P.max_tx_bytes + 1})
        row = run([shorter, above], [b]).rows[0]
        self.assertEqual(row.missing, ["at"])                 # a shorter accepted transaction is not the record asked for
        res = run([shorter, longest, above], [b])
        self.assertTrue(res.rows[0].covered)
        self.assertEqual(res.rows[0].at, "t:longest")
        self.assertEqual(run([longest], [b]).rows[0].missing, ["above"])
        text = "\n".join(bounds.report(res))
        self.assertIn("at NOT CONSTRUCTIBLE, longest accepted 32249: t:longest", text)
        self.assertIn("NOT CONSTRUCTIBLE transaction length, maximum: no accepted transaction of 32,768 or 32,767 bytes exists", text)
        self.assertNotIn("PROVISIONAL", text + "\n".join(bounds.listing()))

    def test_only_the_transaction_limit_is_held_by_the_longest_accepted_record(self):
        self.assertEqual([b.name for b in bounds.BOUNDS if b.reach is not None or b.no_at], ["transaction length, maximum"])

    def test_a_replay_under_a_milestone_file_of_its_own_is_not_read(self):
        t = {"kind": "burn", "sender": "alice", "nonce": 2, "fee": "auto", "body": {"asset": "ROOT", "amount": "1"}}
        r = {"id": "t:replay", "op": "replay", "input": {"blocks": [{"txs": [t]}]}, "output": {"blocks": [{"results": [{"ok": True}]}]}}
        self.assertEqual(run([r], subset("burn.amount")).read, 1)
        r["input"]["milestones"] = {}
        self.assertEqual(run([r], subset("burn.amount")).read, 0)

    def test_the_nonce_of_a_transaction_is_read(self):
        recs = [at_value("tx.nonce", v) for v in (1, 0, 2)]
        self.assertEqual([r["output"] for r in recs], [{"ok": True}, {"error": "nonce_zero"}, {"ok": True}])
        cov = {"kinds": {k: {"accepted": ["x:1"], "refusals": {"nonce_zero": ["x:2"]}} for k in codec.KIND_PAIRS}}
        row = run(recs, subset("tx.nonce"), cov).rows[0]
        self.assertEqual((row.at, row.below, row.above, row.map_says), ("t:tx.nonce:1", "t:tx.nonce:0", "t:tx.nonce:2", "covered"))
        self.assertEqual(set(row.bound.map_kinds), set(codec.KIND_PAIRS))
        row = run([at_value("tx.nonce", 7)], subset("tx.nonce"), cov).rows[0]
        self.assertEqual((row.missing, row.loose_missing), (["at", "below", "above"], ["outside"]))

    def test_the_https_prefix_asks_one_byte_more_than_the_shortest_uri(self):
        https = subset("uri_len.https")
        recs = [at_value("uri_len.https", v) for v in (9, 8, 10)]
        self.assertEqual([r["output"].get("error", "ok") for r in recs], ["ok", "invalid_metadata_uri", "ok"])
        row = run(recs, https).rows[0]
        self.assertEqual((row.at, row.below, row.above), ("t:uri_len.https:9", "t:uri_len.https:8", "t:uri_len.https:10"))
        # eight bytes that do not begin with the prefix, and a URI of the other scheme, say nothing of this bound
        others = [rec("t:slash", "field.uri", {"hex": b"https:/a".hex()}), rec("t:ipfs", "field.uri", {"hex": b"ipfs://ab".hex()})]
        self.assertEqual([r["output"].get("error", "ok") for r in others], ["invalid_metadata_uri", "ok"])
        row = run(others, https).rows[0]
        self.assertEqual((row.at, row.below, row.above, row.inside, row.outside), (None, None, None, None, None))
        # the same in a body: the URI of a creation
        made = [body(f"t:body:{n}", "asset_create", create(metadata={"uri": b"https://" + b"a" * (n - 8), "content_hash": A})) for n in (9, 8, 10)]
        row = run(made, https).rows[0]
        self.assertEqual((row.at, row.below, row.above), ("t:body:9", "t:body:8", "t:body:10"))
        # an eight-byte URI of the other scheme is the shortest URI, and is at the minimum of every URI
        rows = run([rec("t:ipfs8", "field.uri", {"hex": b"ipfs://a".hex()})], subset("uri_len")).rows
        self.assertEqual(rows[0].at, "t:ipfs8")

    def test_the_loader_ranges_are_read_from_the_milestone_files(self):
        key = "timeLocks.maxEntries"
        recs = [rec(f"t:ms:{v}", "milestone.check", {"chain_id": 27668, "entries": milestone_file(**{key: v})}) for v in (256, 255, 257, 1, 0, 2)]
        self.assertEqual([r["output"].get("error", "ok") for r in recs], ["ok", "ok", "max_entries_out_of_range", "ok", "max_entries_out_of_range", "ok"])
        rows = run(recs, subset("loader.max_entries")).rows
        self.assertEqual([(r.bound.value, r.at, r.below, r.above) for r in rows],
                         [(1, "t:ms:1", "t:ms:0", "t:ms:2"), (256, "t:ms:256", "t:ms:255", "t:ms:257")])
        # every surcharge of the same file is at the default, far from the range's ends
        row = run(recs[:1], subset("loader.addon_bytes")).rows[0]
        self.assertEqual((row.at, row.inside[1]), ("t:ms:256", "t:ms:256"))        # a swap's surcharge of 0 is at the minimum
        # a value of another type, an entry refused before its values are read, and a later entry
        odd = [rec("t:text", "milestone.check", {"chain_id": 27668, "entries": milestone_file(**{key: "257"})}),
               rec("t:name", "milestone.check", {"chain_id": 27668, "entries": milestone_file(**{key: 257, "timeLocks.other": 1})}),
               rec("t:height", "milestone.check", {"chain_id": 27668, "entries": [dict(milestone_file(**{key: 257})[0], height=0)]})]
        self.assertEqual([r["output"]["error"] for r in odd], ["bad_value", "unknown_key", "bad_value"])
        self.assertIsNone(run(odd, subset("loader.max_entries")).rows[1].outside)
        later = rec("t:later", "milestone.check", {"chain_id": 27668, "entries": milestone_file() + [{"height": 9, "set": {key: 257}}]})
        self.assertEqual(run([later], subset("loader.max_entries")).rows[1].above, "t:later")

    def test_the_range_of_a_64_bit_reader_is_a_bound_between_two_refusals(self):
        def ms(key, v):
            return rec(f"t:{v}", "milestone.check", {"chain_id": 27668, "entries": milestone_file(**{key: v})})
        low, high = milestones.INT64_MIN, milestones.UINT64_MAX
        recs = [ms("timeLocks.maxEntries", v) for v in (high, high - 1, high + 1, low, low + 1, low - 1, 256, 300)]
        self.assertEqual([r["output"].get("error", "ok") for r in recs],
                         ["max_entries_out_of_range"] * 2 + ["bad_value"] + ["max_entries_out_of_range"] * 2 + ["bad_value", "ok", "max_entries_out_of_range"])
        rows = run(recs, subset("loader.max_entries", "loader.max_entries.reader")).rows
        by = {r.bound.name: r for r in rows}
        row = by["loader: timeLocks.maxEntries, 64-bit reader maximum"]
        self.assertEqual((row.at, row.below, row.above, row.covered), (f"t:{high}", f"t:{high - 1}", f"t:{high + 1}", True))
        row = by["loader: timeLocks.maxEntries, 64-bit reader minimum"]
        self.assertEqual((row.at, row.below, row.above, row.covered), (f"t:{low}", f"t:{low - 1}", f"t:{low + 1}", True))
        # an accepted value and a refusal far inside are no record at the bound or one step from it
        rows = [r for r in run(recs[6:], subset("loader.max_entries", "loader.max_entries.reader")).rows if r.bound.at_code]
        self.assertEqual([(r.at, r.below, r.above, r.loose_covered) for r in rows], [(None, None, None, False)] * 2)
        self.assertEqual(rows[1].nearest["below"], (300, "t:300"))
        # the lock minimum above its range: the same word on both sides, and the value at the end is the layer's refusal
        recs = [ms("htlc.minLockBlocks", v) for v in (high, high - 1, high + 1)]
        self.assertEqual([r["output"]["error"] for r in recs], ["bad_value"] * 3)
        row = run(recs, subset("loader.min_lock_blocks", "loader.min_lock_blocks.reader")).rows[-1]
        self.assertEqual((row.bound.kind, row.at, row.below, row.above), ("max", f"t:{high}", f"t:{high - 1}", f"t:{high + 1}"))
        # a refusal for another key of the same entry says nothing of this one
        other = rec("t:other", "milestone.check", {"chain_id": 27668, "entries": milestone_file(**{"htlc.minLockBlocks": high, "timeLocks.maxEntries": 0})})
        self.assertEqual(other["output"], {"error": "max_entries_out_of_range"})
        self.assertIsNone(run([other], subset("loader.max_entries", "loader.min_lock_blocks", "loader.min_lock_blocks.reader")).rows[-1].at)

    def test_the_fee_floor_is_read_from_the_values_in_force(self):
        recs = [rec(f"t:{i}", "milestone.check", {"chain_id": 27668, "entries": floor_file(v)}) for i, v in enumerate((U128, U128 - 1, U128 + 1))]
        self.assertEqual([r["output"].get("error", "ok") for r in recs], ["ok", "ok", "amount_overflow"])
        row = run(recs, subset("loader.fee_floor")).rows[0]
        self.assertEqual((row.at, row.below, row.above), ("t:0", "t:1", "t:2"))
        # a file with no base rate in force has no floor, and a later entry is read with the values it inherits
        self.assertIsNone(run([rec("t:none", "milestone.check", {"chain_id": 27668, "entries": milestone_file()})], subset("loader.fee_floor")).rows[0].inside)
        first = floor_file(U128 - 1)
        later = rec("t:later", "milestone.check", {"chain_id": 27668, "entries": first + [{"height": 2, "set": {"block.maxTransactionBytes": 6}}]})
        self.assertEqual(later["output"], {"error": "amount_overflow"})
        row = run([later], subset("loader.fee_floor")).rows[0]
        self.assertEqual((row.below, row.above, row.outside), (None, None, (3 * (2 ** 127 - 1), "t:later")))

    def test_the_minimum_lock_has_a_floor_of_its_own_on_the_public_networks(self):
        def ms(chain, v):
            return rec(f"t:{chain}:{v}", "milestone.check", {"chain_id": chain, "entries": milestone_file(**{"htlc.minLockBlocks": v})})
        recs = [ms(27668, 1), ms(27668, 0), ms(27668, 2), ms(17668, 900), ms(7668, 899), ms(17668, 901), ms(7668, 0),
                ms(27668, 2 ** 32 - 1), ms(27668, 2 ** 32 - 2), ms(27668, 2 ** 32)]
        self.assertEqual([r["output"].get("error", "ok") for r in recs],
                         ["ok", "min_lock_blocks_too_low", "ok", "ok", "min_lock_blocks_too_low", "ok", "min_lock_blocks_too_low", "ok", "ok", "bad_value"])
        by = {r.bound.name: r for r in run(recs, subset("loader.min_lock_blocks", "loader.min_lock_blocks.public")).rows}
        row = by["loader: htlc.minLockBlocks, minimum"]
        self.assertEqual((row.at, row.below, row.above), ("t:27668:1", "t:27668:0", "t:27668:2"))
        row = by["loader: htlc.minLockBlocks on a public network, minimum"]
        self.assertEqual((row.at, row.below, row.above), ("t:17668:900", "t:7668:899", "t:17668:901"))
        row = by["loader: htlc.minLockBlocks, maximum"]
        self.assertEqual((row.bound.code, row.at, row.below, row.above), ("bad_value", "t:27668:4294967295", "t:27668:4294967294", "t:27668:4294967296"))
        # a development network's small value says nothing of the public floor
        row = run(recs[:3], subset("loader.min_lock_blocks.public")).rows[0]
        self.assertEqual((row.inside, row.outside), (None, None))

    def test_a_range_the_table_of_types_refuses_first_keeps_that_code(self):
        key = "timeLocks.minEntryWholeUnits"
        recs = [rec(f"t:ms:{v}", "milestone.check", {"chain_id": 27668, "entries": milestone_file(**{key: v})}) for v in (2 ** 64 - 1, 2 ** 64 - 2, 2 ** 64, 0)]
        self.assertEqual([r["output"].get("error", "ok") for r in recs], ["ok", "ok", "bad_value", "min_entry_out_of_range"])
        rows = run(recs, subset("loader.min_entry_whole_units")).rows
        self.assertEqual([(r.bound.kind, r.bound.code) for r in rows], [("min", "min_entry_out_of_range"), ("max", "bad_value")])
        self.assertEqual((rows[1].at, rows[1].below, rows[1].above), ("t:ms:18446744073709551615", "t:ms:18446744073709551614", "t:ms:18446744073709551616"))
        self.assertEqual(rows[0].below, "t:ms:0")
        # a value of another key that the table of types refuses comes before this layer's ranges of the same entry
        both = rec("t:both", "milestone.check", {"chain_id": 27668, "entries": milestone_file(**{"timeLocks.maxEntries": 257, key: 2 ** 64})})
        self.assertEqual(both["output"], {"error": "bad_value"})
        res = run([both], subset("loader.max_entries", "loader.min_entry_whole_units"))
        self.assertEqual([(r.bound.name, r.above) for r in res.rows if r.above], [("loader: timeLocks.minEntryWholeUnits, maximum", "t:both")])

    def file(self, rid, **changes):
        f = offer_file()
        for path, v in changes.items():
            _put(*path.split("__"))(f, v)
        return rec(rid, "offer.file_parse", {"chain_id": 27668, "file": f})

    def test_the_limits_of_an_offer_file_are_read(self):
        recs = [self.file("t:ok"), self.file("t:e:max", expiryHeight=U32), self.file("t:e:over", expiryHeight=U32 + 1),
                self.file("t:e:under", expiryHeight=U32 - 1), self.file("t:e:0", expiryHeight=0), self.file("t:e:-1", expiryHeight=-1),
                self.file("t:e:1", expiryHeight=1), self.file("t:n:max", makerNonce=U64), self.file("t:n:over", makerNonce=U64 + 1),
                self.file("t:v:0", version=0), self.file("t:v:2", version=2), self.file("t:a:63", give__assetId="a" * 63),
                self.file("t:a:65", want__assetId="0" * 65), self.file("t:g:0", give__amount="0"), self.file("t:w:2", want__amount="2")]
        self.assertEqual([r["output"].get("error", "ok") for r in recs],
                         ["ok", "ok", "offer_file_malformed", "ok", "ok", "offer_file_malformed", "ok", "ok", "offer_file_malformed",
                          "invalid_offer_version", "invalid_offer_version", "bad_length", "bad_length", "amount_zero", "ok"])
        by = {r.bound.name: r for r in run(recs, [b for b in bounds.BOUNDS if b.quantity in OFFER_FILE]).rows}
        legs = lambda name: (by[name].at, by[name].below, by[name].above)
        self.assertEqual(legs("offer file expiryHeight, maximum"), ("t:e:max", "t:e:under", "t:e:over"))
        self.assertEqual(legs("offer file expiryHeight, minimum"), ("t:e:0", "t:e:-1", "t:e:1"))
        self.assertEqual(legs("offer file makerNonce, maximum"), ("t:n:max", None, "t:n:over"))
        self.assertEqual(legs("offer file version"), ("t:ok", "t:v:0", "t:v:2"))
        self.assertEqual(legs("offer file AssetID text length"), ("t:ok", "t:a:63", "t:a:65"))
        self.assertEqual(legs("offer file give amount, minimum"), (None, "t:g:0", None))
        self.assertEqual(legs("offer file want amount, minimum"), (None, None, "t:w:2"))

    def test_the_amounts_of_an_offer_file_are_amount_text(self):
        recs = [self.file("t:g:max", give__amount=str(U128)), self.file("t:w:over", want__amount=str(U128 + 1)),
                rec("t:text:under", "field.amount_text", {"text": str(U128 - 1)}), rec("t:long", "field.amount_text", {"text": "9" * 5000}),
                rec("t:zero", "field.amount_text", {"text": "0"}), rec("t:lead", "field.amount_text", {"text": "0" + str(U128 + 1)})]
        self.assertEqual([r["output"].get("error", "ok") for r in recs], ["ok", "amount_overflow", "ok", "amount_overflow", "ok", "bad_amount_text"])
        row = run(recs, subset("amount_text")).rows[0]
        self.assertEqual((row.at, row.below, row.above), ("t:g:max", "t:text:under", "t:w:over"))
        row = run(recs[3:], subset("amount_text")).rows[0]
        self.assertEqual((row.inside, row.outside, row.above), ((0, "t:zero"), (10 ** 40, "t:long"), None))

    def test_an_offer_file_refused_before_a_field_says_nothing_of_it(self):
        recs = [self.file("t:shape", expiryHeight=U32 + 1, makerNonce="5"), self.file("t:maker", expiryHeight=U32 + 1, maker="tice1abc"),
                self.file("t:hex", expiryHeight=U32 + 1, give__assetId="zz"), self.file("t:text", expiryHeight=U32 + 1, want__amount="05"),
                self.file("t:flag", version=True), self.file("t:same", give__amount="0", want__assetId="aa" * 32),
                self.file("t:witness", want__amount="0", witness="00")]
        self.assertEqual([r["output"]["error"] for r in recs], ["offer_file_malformed", "bad_format", "bad_hex", "bad_amount_text",
                                                               "offer_file_malformed", "swap_same_asset", "witness_count_zero"])
        res = run(recs, [b for b in bounds.BOUNDS if b.quantity in OFFER_FILE])
        self.assertEqual([(r.bound.name, r.outside) for r in res.rows if r.outside], [])
        # the version is read before every other field
        first = self.file("t:first", version=2, expiryHeight=U32 + 1)
        res = run([first], [b for b in bounds.BOUNDS if b.quantity in OFFER_FILE])
        self.assertEqual([r.bound.name for r in res.rows if r.outside], ["offer file version"])

    def test_whole_transactions_are_read(self):
        from seedbed.desc import build_tx
        recs = []
        for amount in (1, 2, 0):
            tx = build_tx({"kind": "burn", "sender": "alice", "nonce": 2, "fee": "auto", "body": {"asset": "aa" * 32, "amount": "1"}}, P)
            tx.body["amount"] = amount
            recs.append(rec(f"t:tx:{amount}", "tx.decode", {"hex": tx.encode(validate=False).hex()}))
        row = run(recs, subset("burn.amount")).rows[0]
        self.assertEqual((row.at, row.below, row.above), ("t:tx:1", "t:tx:0", "t:tx:2"))

    def test_descriptions_are_read_through_their_bytes(self):
        from seedbed import scenario
        steps = [{"fund": {"account": "alice", "amount": "1000000000000000000000"}}, {"auth": {"account": "alice", "kind": "key", "nonce": 5}}]
        recs = []
        for amount in (1, 2, 0):
            d = {"kind": "burn", "sender": "alice", "nonce": 6, "fee": "auto", "body": {"asset": "ROOT", "amount": str(amount)}}
            ctx = {"height": 20, "slot": 20, "finalized_height": 0}
            _, out = scenario.run(steps, ctx, d)
            recs.append({"id": f"t:apply:{amount}", "op": "apply", "input": {"setup": "made-up", "context": ctx, "transaction": d}, "output": out})
            recs.append({"id": f"t:other:{amount}", "op": "apply", "output": out,
                         "input": {"setup": "made-up", "context": ctx, "transaction": d, "params_for_transaction": {"burn_minimum": 1}}})
        self.assertEqual([r["output"]["result"].get("error") for r in recs[::2]], ["burn_below_minimum", "burn_below_minimum", "amount_zero"])
        row = run(recs, subset("burn.amount")).rows[0]
        self.assertEqual((row.at, row.below, row.above), (None, "t:apply:0", None))     # refused by a state rule: not accepted
        # a refusal one step outside with another code than the bound's is not the bound's record: the outcome of an
        # `apply` record is not recomputed, so the comparison of the code is all that keeps it out
        other = dict(recs[4], id="t:apply:other", output={"result": {"error": "fee_too_low"}})
        row = run([other], subset("burn.amount")).rows[0]
        self.assertEqual((row.at, row.below, row.above), (None, None, None))
        replay = {"id": "t:replay", "op": "replay", "input": {"blocks": [{"txs": [r["input"]["transaction"] for r in recs[::2]]}]},
                  "output": {"blocks": [{"results": [{"ok": True}, {"ok": True}, {"error": "amount_zero"}]}]}}
        row = run([replay], subset("burn.amount")).rows[0]
        self.assertEqual((row.at, row.below, row.above),
                         ("t:replay block 0 transaction 0", "t:replay block 0 transaction 2", "t:replay block 0 transaction 1"))

    def test_the_coverage_map_is_cross_checked(self):
        cov = {"kinds": {"asset_create": {"accepted": ["x:1"], "refusals": {"invalid_asset_symbol": ["x:2"]}}}}
        recs = [r for r in self.three() if r["id"] != "t:symbol_len:13"]
        res = run(recs, subset("symbol_len"), cov)
        self.assertEqual([r.map_says for r in res.rows], ["covered", "covered"])
        self.assertEqual([r.bound.name for r in res.disagreements], ["symbol length, maximum"])
        cov["kinds"]["asset_create"]["refusals"]["invalid_asset_symbol"] = []
        res = run(recs, subset("symbol_len"), cov)
        self.assertEqual([r.map_says for r in res.rows], ["not covered", "not covered"])
        self.assertEqual(res.disagreements, [])
        self.assertEqual(run(recs, subset("tx.length"), cov).rows[0].map_says, "silent")


class TheCommand(unittest.TestCase):
    def call(self, records, cov=None, flags=()):
        with tempfile.TemporaryDirectory() as d:
            lines = [json.dumps({"class": "ac-made-up", "op": "meta", "records": len(records)})] + [json.dumps(r) for r in records]
            (pathlib.Path(d) / "ac-made-up.jsonl").write_text("\n".join(lines) + "\n")
            if cov is not None:
                (pathlib.Path(d) / "coverage.json").write_text(json.dumps(cov))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = bounds.main(list(flags) + [d])
        return code, out.getvalue()

    def test_it_fails_and_names_what_is_missing(self):
        recs = [at_value("symbol_len", v) for v in (12, 11, 1, 2, 0)]
        cov = {"kinds": {"asset_create": {"accepted": ["x:1"], "refusals": {"invalid_asset_symbol": ["x:2"]}}}}
        code, text = self.call(recs, cov)
        self.assertEqual(code, 1)
        self.assertIn("symbol length, maximum | 12 | at t:symbol_len:12 | below t:symbol_len:11 | above MISSING | strict UNCOVERED | "
                      "inside t:symbol_len:12 (12) | outside MISSING | loose UNCOVERED | map covered", text)
        self.assertIn("symbol length, minimum | 1 | at t:symbol_len:1 | below t:symbol_len:0 | above t:symbol_len:2 | strict covered | "
                      "inside t:symbol_len:1 (1) | outside t:symbol_len:0 (0) | loose covered | map covered", text)
        self.assertIn("DISAGREEMENT symbol length, maximum", text)
        n = len(bounds.BOUNDS)
        self.assertIn(f"strict reading: bounds {n}, covered 1, uncovered {n - 1}, open 0, disagreements 1", text)
        self.assertIn("\nopen: 0\n", text)
        self.assertIn(f"loose reading: bounds {n}, covered ", text)
        self.assertTrue(text.endswith("bounds audit incomplete under the strict reading\n"))

    def test_the_exit_status_follows_the_reading_asked_for(self):
        far = [at_value("tx.memo_len", 3)]
        with unittest.mock.patch.object(bounds, "BOUNDS", subset("tx.memo_len")), \
                unittest.mock.patch.object(bounds, "FIELD_ROWS", {}), unittest.mock.patch.object(bounds, "SPEC", pathlib.Path("/nonexistent")):
            code, text = self.call(far)
            self.assertEqual(code, 1)
            self.assertIn("loose reading: bounds 1, covered 1, uncovered 0", text)
            code, text = self.call(far, flags=["--loose"])
            self.assertEqual(code, 0)
            self.assertIn("strict reading: bounds 1, covered 0, uncovered 1, open 0, disagreements 0", text)
            self.assertTrue(text.endswith("bounds audit complete under the loose reading\n"))
            code, text = self.call([], flags=["--loose"])
            self.assertEqual(code, 1)

    def test_it_passes_when_every_bound_has_its_records(self):
        recs = [at_value("symbol_len", v) for v in (12, 11, 13, 1, 2, 0)]
        res = bounds.audit(recs, subset("symbol_len"))
        self.assertTrue(res.ok)
        self.assertEqual(bounds.report(res)[-2:], ["strict reading: bounds 2, covered 2, uncovered 0, open 0, disagreements 0",
                                                    "loose reading: bounds 2, covered 2, uncovered 0, open 0"])
        self.assertEqual((res.status(), bounds.report_open(res)), (0, ["open: 0"]))

    def test_a_bound_declared_open_is_printed_and_counted_and_does_not_end_with_status_zero(self):
        low, high = subset("symbol_len")
        declared = [low, dataclasses.replace(high, open="its records are not written yet")]
        full = [at_value("symbol_len", v) for v in (12, 11, 13, 1, 2, 0)]
        with unittest.mock.patch.object(bounds, "BOUNDS", declared), unittest.mock.patch.object(bounds, "FIELD_ROWS", {}), \
                unittest.mock.patch.object(bounds, "SPEC", pathlib.Path("/nonexistent")):
            code, text = self.call(full[:2] + full[3:])                    # no record one step above the open bound
            self.assertEqual(code, 3)
            self.assertIn("| above MISSING | strict OPEN |", text)
            self.assertIn("OPEN symbol length, maximum: its records are not written yet (no record above)\nopen: 1\n", text)
            self.assertIn("strict reading: bounds 2, covered 1, uncovered 0, open 1, disagreements 0", text)
            self.assertTrue(text.endswith("bounds audit complete except for the 1 open bounds printed above, under the strict reading\n"))
            code, text = self.call(full)                                   # once its records exist it is covered like any other
            self.assertEqual(code, 0)
            self.assertIn("open: 0\n", text)
            code, text = self.call(full[:2] + full[4:])                    # a bound nobody declared open lacks a record as well
            self.assertEqual(code, 1)
            self.assertIn("strict reading: bounds 2, covered 0, uncovered 1, open 1, disagreements 0", text)
            self.assertIn("open: 1\n", text)
            self.assertTrue(text.endswith("bounds audit incomplete under the strict reading\n"))


if __name__ == "__main__":
    unittest.main()
