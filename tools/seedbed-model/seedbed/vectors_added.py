"""Records appended after every earlier record of their class: no record number and no setup number moves.

`appended_activation`: a replay under a milestone file and a round schedule (`rounds.Schedule`), in which the height an entry
names does not open a round. `appended_activation_file`: the same replay under a complete milestone file as a node reads it.
`appended_activation_default_count`: a replay from the genesis block under a file whose first entry names no validator count.

`bounds_fields`, `bounds_bodies`, `bounds_swap`: the records one step from a decode bound, and at it, that the audit of the
bounds (`bounds.py`) asks for and the earlier records do not hold. Every input is built as the earlier records of its
operation are: a body and a transaction by the model's encoders from a model-form value, a witness of another key or
signature length by the framing of the earlier witness-length records, a milestone file from the devnet entry with one value
replaced, an offer file by the model's writer (or, for a value the writer cannot hold, from its output with one member
replaced and no `offerId`). Each case states the answer it intends; the generator fails when the model answers otherwise.

`bounds_loader`: the records of the milestone loader at the two ends of the range a 64-bit reader holds, for each of the
three parameters, and at the bound on the fee floor. Appended after `bounds_fields`.

`bounds_entry_height`: the records of the height of an entry of a milestone file at the largest height and one below it (the
records at 0, -1 and 2^32 are older). Appended after `bounds_loader`.
"""

import copy

from . import base, bounds, codec, desc as D, fields, milestones as M, rounds as R, vectors_core as VC, vectors_rules as VR
from .base import PUBLIC_KEY_LEN, ROOT_ASSET, SIGNATURE_LEN, U32, U64, U128, Refusal
from .fees import fee_floor
from .jsonform import body_to_json, offer_to_json
from .offerfile import from_file, to_file
from .vectors_rules import T, base_setup

P = VC.P


def _adder(recs, cls):
    def add(op, inp, fn, expect, note):
        try:
            out = fn()
        except Refusal as r:
            out = {"error": r.code}
        got = out["error"] if isinstance(out, dict) and "error" in out else "ok"
        if got != expect:
            VR.FAILURES.append(f"{cls} {note}: expected {expect}, model says {got}")
        recs.append({"op": op, "input": inp, "output": out, "note": note})
    return add


def bounds_fields(recs):
    """ac-fields: the supply, the metadata URI, the amount text and the loader's ranges."""
    add = _adder(recs, "ac-fields")
    add("field.supply", {"value": str(U128 - 1)}, lambda: {"ok": str(fields.check_supply(U128 - 1))}, "ok",
        "BOUND: a supply of 2^128 - 2, one below the largest")

    def uri(b, note):
        def run():
            fields.parse_uri(b)
            return {"ok": True}
        add("field.uri", {"hex": b.hex()}, run, "ok", note)
    uri(b"ipfs://a", "BOUND: a URI of 8 bytes, the shortest: the ipfs:// prefix and one byte")
    uri(b"https://" + b"a" * 247, "BOUND: a URI of 255 bytes, one below the longest")
    uri(b"https://ab", "BOUND: an https:// URI of 10 bytes, one above its shortest")
    text = str(U128 - 1)
    add("field.amount_text", {"text": text}, lambda: {"ok": str(base.parse_amount(text))}, "ok", "BOUND: an amount text of 2^128 - 2, one below the largest")

    feat = ["assets", "timeLocks", "htlc", "swaps"]
    full = {"height": 1, "set": {**M.ENFORCING, **M.devnet_entry(1, feat)["set"]}}

    def ms(chain, key, value, note):
        e = copy.deepcopy(full)
        e["set"][key] = value
        add("milestone.check", {"chain_id": chain, "entries": [e]}, lambda: {"ok": M.check(chain, [e]) is None}, "ok", note)
    ms(27668, "timeLocks.maxEntries", 2, "BOUND: maxEntries 2, one above the smallest")
    ms(27668, "timeLocks.minEntryWholeUnits", 2, "BOUND: minEntryWholeUnits 2, one above the smallest")
    ms(27668, "timeLocks.minEntryWholeUnits", U64 - 1, "BOUND: minEntryWholeUnits 2^64 - 2, one below the largest")
    ms(27668, "htlc.minLockBlocks", 2, "BOUND: minLockBlocks 2 on a development network, one above the smallest")
    ms(27668, "htlc.minLockBlocks", U32 - 1, "BOUND: minLockBlocks 2^32 - 2, one below the largest")
    ms(17668, "htlc.minLockBlocks", M.PUBLIC_MIN_LOCK + 1, "BOUND: minLockBlocks 901 on chain 17668, one above the public floor")
    ms(27668, M.ADDON_PREFIX + "assetCreate", M.ADDON_MAX - 1, "BOUND: addonBytes 2^40 - 1, one below the largest (no minFee in force)")


def bounds_loader(recs):
    """ac-fields: the range a 64-bit reader holds, for the three parameters of the loader, and the bound on the fee floor.

    A parameter at an end of the reader's range or one step inside it passes the table of types and is refused by the
    layer's own range; one step outside it the table of types answers `bad_value`. The largest values of
    `timeLocks.minEntryWholeUnits` (the reader's range and the layer's end together) and the values 2^64 - 1 and 2^64 of
    `htlc.minLockBlocks` are earlier records.

    The fee floor `(A + ceil(L / 2)) x minFee` is a product, so a value one step from 2^128 - 1 needs factors of that very
    number: 2^128 - 1 = 65,537 x m, written with the block limit of this release (L / 2 = 16,384) and a surcharge of
    49,153; 2^128 = 2^15 x 2^113, with a surcharge of 16,384; and 2^128 - 2 = 2 x (2^127 - 1), whose only factors are 1, 2,
    the prime 2^127 - 1 and itself, so the file that reaches it has no surcharge and a block limit of 4."""
    add = _adder(recs, "ac-fields")
    feat = ["assets", "timeLocks", "htlc", "swaps"]
    full = {"height": 1, "set": {**M.ENFORCING, **M.devnet_entry(1, feat)["set"]}}

    def ms(key, value, expect, note):
        e = copy.deepcopy(full)
        e["set"][key] = value
        add("milestone.check", {"chain_id": 27668, "entries": [e]}, lambda: {"ok": M.check(27668, [e]) is None}, expect, note)
    low, high = M.INT64_MIN, M.UINT64_MAX
    for key, name, inside in (("timeLocks.maxEntries", "maxEntries", "max_entries_out_of_range"),
                              ("timeLocks.minEntryWholeUnits", "minEntryWholeUnits", "min_entry_out_of_range"),
                              ("htlc.minLockBlocks", "minLockBlocks", "min_lock_blocks_too_low")):
        ms(key, low, inside, f"BOUND: {name} -2^63, the smallest number a 64-bit reader holds: the range of the parameter answers")
        ms(key, low + 1, inside, f"BOUND: {name} -2^63 + 1: the range of the parameter answers")
        ms(key, low - 1, "bad_value", f"BOUND: {name} -2^63 - 1, one below the range of a 64-bit reader: the table of types answers")
    ms("timeLocks.maxEntries", high, "max_entries_out_of_range", "BOUND: maxEntries 2^64 - 1, the largest number a 64-bit reader holds: the range of the parameter answers")
    ms("timeLocks.maxEntries", high - 1, "max_entries_out_of_range", "BOUND: maxEntries 2^64 - 2: the range of the parameter answers")
    ms("timeLocks.maxEntries", high + 1, "bad_value", "BOUND: maxEntries 2^64, one above the range of a 64-bit reader: the table of types answers")
    ms("htlc.minLockBlocks", high - 1, "bad_value", "BOUND: minLockBlocks 2^64 - 2: inside the range of a 64-bit reader, the limit of 2^32 - 1 answers, "
       "with the code the table of types gives above the range")

    def floor(value, min_fee, limit, addon, note):
        e = {"height": 1, "set": {"dynamicFees.minFee": str(min_fee), "block.maxTransactionBytes": limit, M.ADDON_PREFIX + "assetCreate": addon}}
        if M.floor_value(e["set"]) != value:
            VR.FAILURES.append(f"ac-fields {note}: the floor is {M.floor_value(e['set'])}")
        add("milestone.check", {"chain_id": 27668, "entries": [e]}, lambda: {"ok": M.check(27668, [e]) is None},
            "ok" if value <= U128 else "amount_overflow", note)
    half = -(-P.max_tx_bytes // 2)
    floor(U128, U128 // 65537, P.max_tx_bytes, 65537 - half,
          "BOUND: a fee floor of 2^128 - 1, the largest: a surcharge of 49,153, a block limit of 32,768 and a base rate of (2^128 - 1) / 65,537")
    floor(U128 - 1, 2 ** 127 - 1, 4, 0,
          "BOUND: a fee floor of 2^128 - 2, one below the largest: no surcharge, a block limit of 4 and a base rate of 2^127 - 1")
    floor(U128 + 1, 2 ** 113, P.max_tx_bytes, 2 ** 15 - half,
          "BOUND: a fee floor of 2^128, one above the largest: a surcharge of 16,384, a block limit of 32,768 and a base rate of 2^113")


def bounds_entry_height(recs):
    """ac-fields: an entry at height 2^32 - 1, the largest a milestone file may name, and one at 2^32 - 2. The file is the devnet
    entry at height 1 followed by an entry that names no key, so what is judged is the height alone."""
    add = _adder(recs, "ac-fields")
    feat = ["assets", "timeLocks", "htlc", "swaps"]
    first = {"height": 1, "set": {**M.ENFORCING, **M.devnet_entry(1, feat)["set"]}}
    for height, note in ((U32, "BOUND: an entry at height 2^32 - 1, the largest"), (U32 - 1, "BOUND: an entry at height 2^32 - 2, one below the largest")):
        entries = [copy.deepcopy(first), {"height": height, "set": {}}]
        add("milestone.check", {"chain_id": 27668, "entries": entries}, lambda: {"ok": M.check(27668, entries) is None}, "ok", note)


def bounds_bodies(recs):
    """ac-bodies: counts and amounts of bodies, the lengths of a witness entry, the memo, the sum of a ROOT transfer, and the
    longest transaction of this layer."""
    add = _adder(recs, "ac-bodies")
    A32, B32 = VC.A32, VC.B32

    def body(kind, raw, expect, note):
        add("body.decode", {"kind": kind, "hex": raw.hex()}, lambda: {"body": body_to_json(kind, VC.decode_one(kind, raw))}, expect, note)
    body("time_lock_claim", codec.encode_body("time_lock_claim", {"asset": A32, "ids": [(i + 1).to_bytes(32, "big") for i in range(255)]}), "ok",
         "BOUND: a claim of 255 distinct ids, one below the largest count")
    off = next(b for k, w, b in VC.sample_bodies() if k == "swap" and w == "one signature")["offer"]
    sig, key = base.filler_sig(base.synth_key("m"), b"x"), base.synth_key("m")
    enc = lambda o: codec.encode_offer(o, validate=False)
    body("swap", enc({**off, "want_amount": 2}), "ok", "BOUND: an offer with a want amount of 2, one above the smallest")
    body("transfer", codec.encode_body("transfer", {"asset": A32, "items": [{"amount": 2, "recipient": B32}]}), "ok",
         "BOUND: a transfer with an amount of 2, one above the smallest")
    body("swap", enc({**off, "witness": [codec.WitnessEntry(m, b"", sig) for m in range(4)]}), "ok",
         "BOUND: an offer witness of four entries, one below the largest count")
    # a witness entry of another key or signature length, framed as the earlier records "key length 100" and "signature length 100"
    unsigned = codec.encode_offer_unsigned({**off, "witness": []}, validate=False)
    ent = lambda klen, key_, slen, sig_: base.u8(1) + base.u8(2) + base.u8(0) + base.u16(klen) + key_ + base.u16(slen) + sig_
    for klen in (1, PUBLIC_KEY_LEN - 1, PUBLIC_KEY_LEN + 1):
        body("swap", unsigned + ent(klen, (key + bytes(1))[:klen], SIGNATURE_LEN, sig), "bad_key_length", f"BOUND: offer witness: key length {klen}")
    for slen in (SIGNATURE_LEN - 1, SIGNATURE_LEN + 1):
        body("swap", unsigned + ent(0, b"", slen, (sig + bytes(1))[:slen]), "bad_signature_length", f"BOUND: offer witness: signature length {slen}")

    def tx(raw, expect, note):
        def run():
            t = codec.decode_transaction(raw, P)
            return {"kind": t.kind, "length": len(raw), "txid": t.txid().hex(), "signatures": codec.signature_count(t)}
        add("tx.decode", {"hex": raw.hex()}, run, expect, note)
        return raw
    claim = VC._hex_form("htlc_claim", next(b for k, w, b in VC.sample_bodies() if k == "htlc_claim"))
    tx(D.build_tx({"kind": "htlc_claim", "sender": "alice", "nonce": 2, "memo": "x" * 254, "fee": "auto", "body": claim}, P).encode(validate=False),
       "ok", "BOUND: a memo of 254 bytes, one below the longest")
    items = [{"amount": U128 - 2, "recipient": B32}]
    tx(codec.Transaction("transfer", 2, base.account_address("alice"), 1, b"", {"asset": ROOT_ASSET, "items": items},
                         [codec.WitnessEntry(0, b"", bytes(SIGNATURE_LEN))]).encode(validate=False),
       "ok", "BOUND: TRANSFER: ROOT, the sum and the fee together are 2^128 - 2, one below the largest")
    # The transaction limit of 32,768 bytes has no accepted transaction at it: the layouts of this layer give no accepted length
    # between 32,250 and 32,768. This is the longest one that decodes.
    four = next(b for k, w, b in VC.sample_bodies() if k == "swap" and w == "one signature")["offer"]
    four = {**four, "witness": [codec.WitnessEntry(m, key if m == 0 else b"", sig) for m in range(4)]}
    raw = tx(D.build_tx({"kind": "swap", "sender": "alice", "nonce": 2, "memo": "x" * 255, "fee": "auto", "body": VC._hex_form("swap", {"offer": four}),
                         "signers": [{"member": m} for m in range(5)]}, P).encode(validate=False),
             "ok", "LONGEST: a swap with four offer signatures and the maker's key carried, five transaction signatures and a memo of 255 bytes: "
                   "32,249 bytes, the longest transaction of this layer that decodes (the limit is 32,768)")
    if len(raw) != bounds.LONGEST_TX:
        VR.FAILURES.append(f"ac-bodies the longest transaction is {len(raw)} bytes, not {bounds.LONGEST_TX}")


def bounds_swap(recs):
    """ac-swap: the limits of the offer file."""
    add = _adder(recs, "ac-swap")
    chain = 27668
    off_obj = {"version": 1, "maker": base.account_address("bob"), "give_asset": bytes.fromhex("aa" * 32), "give_amount": 500,
               "want_asset": bytes(32), "want_amount": 7 * VR.ROOT, "expiry_height": 100, "maker_nonce": 5,
               "witness": [codec.WitnessEntry(0, b"", base.filler_sig(base.account_key("bob"), b"x"))]}

    def parse(f, expect, note):
        add("offer.file_parse", {"file": f, "chain_id": chain}, lambda: {"offer": offer_to_json(from_file(f, chain)), "round_trip": True}, expect, note)

    def written(note, **changes):
        """A file the model's writer makes of the offer with a field changed: its `offerId` is the offer's."""
        parse(to_file({**off_obj, **changes}, chain), "ok", note)

    def replaced(note, expect, mut):
        """The writer's file with one member replaced by a value the writer cannot hold, and no `offerId`."""
        f = to_file(off_obj, chain)
        mut(f)
        f.pop("offerId", None)
        parse(f, expect, note)
    replaced("BOUND: offer file: version 0", "invalid_offer_version", lambda f: f.update(version=0))
    replaced("BOUND: offer file: an AssetID text of 65 hexadecimal characters", "bad_length", lambda f: f["give"].update(assetId=f["give"]["assetId"] + "a"))
    written("BOUND: offer file: expiryHeight 0, the smallest", expiry_height=0)
    replaced("BOUND: offer file: expiryHeight -1", "offer_file_malformed", lambda f: f.update(expiryHeight=-1))
    written("BOUND: offer file: expiryHeight 1", expiry_height=1)
    written("BOUND: offer file: expiryHeight 2^32 - 1, the largest", expiry_height=U32)
    written("BOUND: offer file: expiryHeight 2^32 - 2", expiry_height=U32 - 1)
    written("BOUND: offer file: makerNonce 0, the smallest", maker_nonce=0)
    written("BOUND: offer file: makerNonce 1", maker_nonce=1)
    written("BOUND: offer file: makerNonce 2^64 - 1, the largest", maker_nonce=U64)
    written("BOUND: offer file: makerNonce 2^64 - 2", maker_nonce=U64 - 1)
    replaced("BOUND: offer file: makerNonce 2^64", "offer_file_malformed", lambda f: f.update(makerNonce=U64 + 1))
    written("BOUND: offer file: a give amount of 1, the smallest", give_amount=1)
    written("BOUND: offer file: a give amount of 2", give_amount=2)
    written("BOUND: offer file: a want amount of 1, the smallest", want_amount=1)
    replaced("BOUND: offer file: a want amount of 0", "amount_zero", lambda f: f["want"].update(amount="0"))
    written("BOUND: offer file: a want amount of 2", want_amount=2)


def appended_activation(C):
    """`seedbed.assets` in an entry at height 22 of a network of four validators with rounds by slot: the round of a block is
    1 + slot div 4, so the blocks in slots 20 to 23 are in round 6 and the first block of round 7 opens it. The same creation
    is refused in blocks 22 and 23 (`reserved_type`: the entry is not in force) and accepted in block 24, which opens round 7.
    Its fee is written out (the floor once the entry is in force), so the three blocks carry the same bytes."""
    entry = M.devnet_entry(22, ("assets",))
    spec = {"active_validators": 4, "rounds": "slot", "parent": {"height": 20, "slot": 20, "entries_in_force": 1},
            "entries": [{"height": 1, "set": {}}, entry]}
    body = {"name": "Late", "symbol": "LATE", "decimals": 0, "supply": "1000", "metadata": None}
    after = M.params_of(M.Params().chain_id, spec["entries"])
    fee = str(fee_floor(D.build_tx(T("asset_create", "alice", 6, body), after), after)[1])
    create = T("asset_create", "alice", 6, body, fee=fee)
    root = lambda nonce: T("transfer", "bob", nonce, {"asset": "ROOT", "items": [{"amount": "1", "recipient": "carol"}]})
    bk = lambda h, slot, *txs: {"height": h, "slot": slot, "finalized_height": 0, "txs": list(txs)}
    C.chain(base_setup(gold=False), [
        bk(21, 21, root(6)),
        bk(22, 22, create),
        bk(23, 23, create),
        bk(24, 25, create),
        bk(25, 26, T("transfer", "alice", 7, {"asset": "native:alice:6", "items": [{"amount": "10", "recipient": "bob"}]})),
    ], "ACTIVATION: an entry at height 22 turns seedbed.assets on; rounds by slot, four validators. Blocks 22 and 23 (slots 22, 23) "
       "stay in round 6 and refuse a creation; block 24 (slot 25) opens round 7 and accepts the same bytes", milestones=spec)


def appended_activation_file(C):
    """The same replay as `appended_activation` under a complete milestone file as a node reads it: the first entry holds every
    key a node needs before it starts, with four validators and rounds by slot, and the second is the entry at height 22. The
    record names no validator count and no kind of rounds beside the file: both are the first entry's."""
    entry = M.devnet_entry(22, ("assets",))
    spec = {"file": {"milestones": [M.first_entry(4), M.file_entry(entry)]}, "parent": {"height": 20, "slot": 20, "entries_in_force": 1}}
    _, _, entries = M.from_file(spec["file"])
    body = {"name": "Late", "symbol": "LATE", "decimals": 0, "supply": "1000", "metadata": None}
    after = M.params_of(M.Params().chain_id, entries)
    fee = str(fee_floor(D.build_tx(T("asset_create", "alice", 6, body), after), after)[1])
    create = T("asset_create", "alice", 6, body, fee=fee)
    root = lambda nonce: T("transfer", "bob", nonce, {"asset": "ROOT", "items": [{"amount": "1", "recipient": "carol"}]})
    bk = lambda h, slot, *txs: {"height": h, "slot": slot, "finalized_height": 0, "txs": list(txs)}
    C.chain(base_setup(gold=False), [
        bk(21, 21, root(6)),
        bk(22, 22, create),
        bk(23, 23, create),
        bk(24, 25, create),
        bk(25, 26, T("transfer", "alice", 7, {"asset": "native:alice:6", "items": [{"amount": "10", "recipient": "bob"}]})),
    ], "ACTIVATION: the same replay under a complete milestone file (four validators and rounds by slot in its first entry, "
       "seedbed.assets in an entry at height 22). Blocks 22 and 23 stay in round 6 and refuse a creation; block 24 (slot 25) "
       "opens round 7 and accepts the same bytes", milestones=spec)


def appended_activation_default_count(C):
    """`seedbed.assets` in an entry at height 4 of a network whose first entry names no validator count, with rounds by slot,
    replayed from the genesis block (height 1, slot 0, round 1). The round length is then 1 (docs/spec/config.md: "the round
    length is the first entry's `activeValidators` (1 when it sets none)"), so the round of a block is 1 + its slot and every
    block opens a round: the creation is refused in block 3, which opens round 3 below the entry's height, and accepted in
    block 4, the block of the entry's height. Under any larger count block 4 (slot 3) would stay in round 1 and refuse it.
    The transactions are those of `appended_activation`, byte for byte, one in each block."""
    entry = M.devnet_entry(4, ("assets",))
    spec = {"rounds": "slot", "parent": dict(R.GENESIS_PARENT), "entries": [{"height": 1, "set": {}}, entry]}
    body = {"name": "Late", "symbol": "LATE", "decimals": 0, "supply": "1000", "metadata": None}
    after = M.params_of(M.Params().chain_id, spec["entries"])
    fee = str(fee_floor(D.build_tx(T("asset_create", "alice", 6, body), after), after)[1])
    create = T("asset_create", "alice", 6, body, fee=fee)
    root = lambda nonce: T("transfer", "bob", nonce, {"asset": "ROOT", "items": [{"amount": "1", "recipient": "carol"}]})
    bk = lambda h, slot, *txs: {"height": h, "slot": slot, "finalized_height": 0, "txs": list(txs)}
    C.chain(base_setup(gold=False), [
        bk(2, 1, root(6)),
        bk(3, 2, create),
        bk(4, 3, create),
        bk(5, 4, T("transfer", "alice", 7, {"asset": "native:alice:6", "items": [{"amount": "10", "recipient": "bob"}]})),
    ], "ACTIVATION: from the genesis block (height 1, slot 0, round 1), rounds by slot and no validator count named: the round "
       "length is 1, so every block opens a round. An entry at height 4 turns seedbed.assets on: block 3 (slot 2) opens round 3 "
       "below that height and refuses a creation; block 4 (slot 3) opens round 4 and accepts the same bytes", milestones=spec)
