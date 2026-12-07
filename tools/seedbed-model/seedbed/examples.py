"""The worked examples of docs/spec/assets.md. Each example is a name and an ordered list of (key, value) pairs.

    python3 -B -m seedbed examples check [FILE]   every ```example NAME block still equals what the model computes
    python3 -B -m seedbed examples fill [FILE]    rewrite every block from this module

The keys and the genesis hash follow the frozen example conventions of docs/spec/README.md and primitives.md: a label
names the key stream seeded `spec-example/key/<label>` (1,952 bytes, not a signing key), and the genesis hash is the
SHA-256 of the ASCII text `spec-example/genesis-hash`. No block prints a signature. The one id that covers signature bytes (a
swap's transaction id covers the offer it carries, with its witness) and the one digest that hashes them (the offer file's
`witness_sha256`) are computed over signatures of 3,309 zero bytes, as `swap_five_and_five` is; no stand-in signature is defined
by the specification files.
"""

import hashlib
import pathlib
import re

from . import base, codec, ids, offerfile
from .base import ROOT_ASSET, sha256
from .codec import Transaction, WitnessEntry, encode_body, encode_offer_unsigned, encode_witness
from .fees import fee_floor
from .params import Params

ROOT = 10 ** 18
GENESIS = hashlib.sha256(b"spec-example/genesis-hash").digest()      # the stand-in genesis hash of docs/spec/README.md
P = Params(genesis_hash=GENESIS)
SPEC = pathlib.Path(__file__).resolve().parents[3] / "docs" / "spec" / "assets.md"


def key(label):
    """The example key of a label (docs/spec/primitives.md, "Example keys")."""
    return base.stream(b"spec-example/key/" + label.encode(), base.PUBLIC_KEY_LEN)


def addr(label):
    return base.address_of(key(label))


def sig(label, message):
    return base.synth_sig(key(label), message)


def fee_text(x):
    whole, frac = divmod(x, ROOT)
    return f"{whole}.{frac:018d}".rstrip("0").rstrip(".") if frac else str(whole)


def tx_of(kind, body, sender="alice", nonce=2, signers=("alice",), carry=False, memo=b""):
    """A transaction with the floor as its fee and synthetic signatures made over its real id."""
    witness = [WitnessEntry(i, b"", bytes(base.SIGNATURE_LEN)) for i, _ in enumerate(signers)]
    if carry:
        witness[0].key = key(signers[0])
    tx = Transaction(kind, nonce, addr(sender), 0, memo, body, witness)
    tx.fee = fee_floor(tx, P)[1]
    msg = base.sm(base.SIGNING_TAGS["tx"], P.chain_id, GENESIS, tx.txid())
    for i, label in enumerate(signers):
        witness[i].sig = sig(label, msg)
    return tx


GOLD = ids.native_asset_id(P.chain_id, GENESIS, addr("alice"), 1)
MD = {"uri": b"https://example.org/gold.json", "content_hash": sha256(b"hosted metadata document")}
SECRET = sha256(b"example secret")
LIST = sorted(({"recipient": addr(n), "amount": a} for n, a in (("bob", 250_000_000), ("carol", 100_000_000))), key=lambda e: e["recipient"])


def ex_native_asset_id():
    a = ids.native_asset_id(P.chain_id, GENESIS, addr("alice"), 1)
    return [("chain_id", P.chain_id), ("genesis_hash", GENESIS.hex()), ("creator", addr("alice").hex()), ("nonce", 1),
            ("input_hex", (base.u64(P.chain_id) + GENESIS + addr("alice") + base.u64(1)).hex()),
            ("input_length", 8 + 32 + 32 + 8), ("asset_id", a.hex()),
            ("asset_id_nonce_2", ids.native_asset_id(P.chain_id, GENESIS, addr("alice"), 2).hex()),
            ("asset_id_other_chain", ids.native_asset_id(17668, GENESIS, addr("alice"), 1).hex())]


def ex_asset_create_body():
    small = {"name": b"Gold", "symbol": b"GLD", "decimals": 2, "supply": 1_000_000_000, "metadata": None}
    full = {"name": b"Gold", "symbol": b"GLD", "decimals": 2, "supply": 1_000_000_000, "metadata": MD}
    listed = {**full, "distribution": LIST}
    b1, b2, b3 = encode_body("asset_create", small), encode_body("asset_create", full), encode_body("asset_create", listed)
    return [("name", "Gold"), ("symbol", "GLD"), ("decimals", 2), ("supply", 1_000_000_000),
            ("body_without_metadata_hex", b1.hex()), ("body_without_metadata_length", len(b1)),
            ("uri", MD["uri"].decode()), ("content_hash", MD["content_hash"].hex()),
            ("body_with_metadata_hex", b2.hex()), ("body_with_metadata_length", len(b2)),
            ("list_recipient_0", LIST[0]["recipient"].hex()), ("list_amount_0", LIST[0]["amount"]),
            ("list_recipient_1", LIST[1]["recipient"].hex()), ("list_amount_1", LIST[1]["amount"]),
            ("remainder_credited_to_the_creator", full["supply"] - sum(e["amount"] for e in LIST)),
            ("body_with_list_hex", b3.hex()), ("body_with_list_length", len(b3))]


def ex_asset_exit():
    body = {"asset": GOLD, "amount": 5}
    raw = encode_body("asset_exit", body)
    plain = tx_of("asset_exit", body)
    memo = b"destination-chain:address"
    with_memo = tx_of("asset_exit", body, memo=memo)
    return [("asset_id", GOLD.hex()), ("amount", 5), ("memo", memo.decode()), ("body_hex", raw.hex()), ("body_length", len(raw)),
            ("transaction_length_without_memo", len(plain.encode())), ("transaction_length_with_this_memo", len(with_memo.encode())),
            ("txid", with_memo.txid().hex())]


def ex_body_bounds():
    small = {"name": b"a", "symbol": b"A", "decimals": 0, "supply": 1, "metadata": None}
    big = {"name": b"a" * 32, "symbol": b"A" * 12, "decimals": 18, "supply": 2 ** 128 - 1,
           "metadata": {"uri": b"https://" + b"a" * 248, "content_hash": bytes(32)}}
    entries = [{"amount": 1, "recipient": bytes(32), "unlock_slot": 1}] * 256
    full_list = [{"recipient": (i + 1).to_bytes(32, "big"), "amount": 1} for i in range(256)]
    return [("asset_create_smallest", len(encode_body("asset_create", small))), ("asset_create_largest", len(encode_body("asset_create", big))),
            ("asset_create_largest_with_256_entries", len(encode_body("asset_create", {**big, "distribution": full_list}))),
            ("asset_exit", len(encode_body("asset_exit", {"asset": GOLD, "amount": 1}))),
            ("metadata_update_smallest", len(encode_body("asset_metadata_update", {"asset": GOLD, "metadata": None}))),
            ("metadata_update_largest", len(encode_body("asset_metadata_update", {"asset": GOLD, "metadata": big["metadata"]}))),
            ("authority_propose", len(encode_body("authority_propose", {"asset": GOLD, "role": 0, "holder": bytes(32)}))),
            ("authority_accept_cancel_renounce", len(encode_body("authority_accept", {"asset": GOLD, "role": 0}))),
            ("time_lock_transfer_one_entry", len(encode_body("time_lock_transfer", {"asset": GOLD, "entries": entries[:1]}))),
            ("time_lock_transfer_256_entries", len(encode_body("time_lock_transfer", {"asset": GOLD, "entries": entries}))),
            ("time_lock_claim_one_id", len(encode_body("time_lock_claim", {"asset": GOLD, "ids": [bytes(32)]}))),
            ("time_lock_claim_256_ids", len(encode_body("time_lock_claim", {"asset": GOLD, "ids": [bytes([i]) * 32 for i in range(256)]}))),
            ("htlc_lock", len(encode_body("htlc_lock", {"asset": GOLD, "recipient": bytes(32), "amount": 1, "hash_lock": bytes(32), "expiry_height": 0}))),
            ("htlc_claim", len(encode_body("htlc_claim", {"asset": GOLD, "escrow_id": bytes(32), "secret": bytes(32)}))),
            ("htlc_refund", len(encode_body("htlc_refund", {"asset": GOLD, "escrow_id": bytes(32)})))]


def ex_time_lock():
    entries = [{"amount": 1_000 * ROOT, "recipient": addr("bob"), "unlock_slot": 1_000_000},
               {"amount": 2_000 * ROOT, "recipient": addr("carol"), "unlock_slot": 1_500_000}]
    body = {"asset": GOLD, "entries": entries}
    tx = tx_of("time_lock_transfer", body)
    raw = encode_body("time_lock_transfer", body)
    out = [("asset_id", GOLD.hex()), ("entries", 2), ("body_hex", raw.hex()), ("body_length", len(raw)),
           ("txid", tx.txid().hex())]
    for i in range(2):
        out.append((f"entry_{i}_id", ids.time_lock_entry_id(tx.txid(), i).hex()))
    out += [("unlock_seconds_after_epoch_0", 1_000_000 * 8), ("unlock_seconds_after_epoch_1", 1_500_000 * 8),
            ("transaction_length", len(tx.encode())), ("fee_units", fee_floor(tx, P)[0])]
    return out


def ex_time_lock_claim():
    tx_lock = tx_of("time_lock_transfer", {"asset": GOLD, "entries": [{"amount": 5, "recipient": addr("bob"), "unlock_slot": 99}] * 2})
    id0, id1 = ids.time_lock_entry_id(tx_lock.txid(), 0), ids.time_lock_entry_id(tx_lock.txid(), 1)
    body = {"asset": GOLD, "ids": [id0, id1]}
    raw = encode_body("time_lock_claim", body)
    return [("entry_0_id", id0.hex()), ("entry_1_id", id1.hex()), ("body_hex", raw.hex()), ("body_length", len(raw))]


def ex_htlc():
    h = ids.hash_lock(SECRET)
    lock = tx_of("htlc_lock", {"asset": GOLD, "recipient": addr("bob"), "amount": 700, "hash_lock": h, "expiry_height": 5000}, nonce=3)
    claim_body = {"asset": GOLD, "escrow_id": lock.txid(), "secret": SECRET}
    refund_body = {"asset": GOLD, "escrow_id": lock.txid()}
    return [("secret", SECRET.hex()), ("hash_lock", h.hex()), ("lock_body_hex", encode_body("htlc_lock", lock.body).hex()),
            ("lock_txid", lock.txid().hex()), ("lock_escrow_id", ids.htlc_lock_id(lock.txid()).hex()),
            ("claim_body_hex", encode_body("htlc_claim", claim_body).hex()), ("refund_body_hex", encode_body("htlc_refund", refund_body).hex()),
            ("lock_transaction_length", len(lock.encode()))]


def offer(maker="bob", signers=("bob",), carry=False, give=GOLD, want=ROOT_ASSET, ga=500, wa=7 * ROOT, expiry=5000, nonce=4):
    o = {"version": 1, "maker": addr(maker), "give_asset": give, "give_amount": ga, "want_asset": want, "want_amount": wa,
         "expiry_height": expiry, "maker_nonce": nonce, "witness": []}
    o["witness"] = [WitnessEntry(i, key(s) if (carry and i == 0) else b"", bytes(base.SIGNATURE_LEN)) for i, s in enumerate(signers)]
    return o


def ex_offer():
    o = offer()
    unsigned = encode_offer_unsigned(o)
    oid = ids.offer_id(o)
    msg = ids.offer_signing_message(P.chain_id, GENESIS, oid)
    return [("maker", addr("bob").hex()), ("give_asset", GOLD.hex()), ("give_amount", 500), ("want_asset", "ROOT (32 zero bytes)"),
            ("want_amount", 7 * ROOT), ("expiry_height", 5000), ("maker_nonce", 4),
            ("unsigned_hex", unsigned.hex()), ("unsigned_length", len(unsigned)), ("offer_id", oid.hex()),
            ("signing_message_hex", msg.hex()), ("signing_message_length", len(msg)),
            ("witness_length", len(encode_witness(o["witness"]))), ("offer_length", len(codec.encode_offer(o)))]


def swap_tx(o, taker="carol", nonce=2):
    return tx_of("swap", {"offer": o}, sender=taker, nonce=nonce, signers=(taker,))


def ex_swap_sizes():
    one = swap_tx(offer())
    keyed = swap_tx(offer(carry=True))
    five = lambda n_maker, n_taker, memo=b"": len(Transaction("swap", 2, addr("carol"), 0, memo, {"offer": offer(signers=tuple(f"m{i}" for i in range(n_maker)))},
                                                              [WitnessEntry(i, b"", bytes(base.SIGNATURE_LEN)) for i in range(n_taker)]).encode())
    return [("offer_one_signature", len(codec.encode_offer(offer()))), ("offer_with_carried_key", len(codec.encode_offer(offer(carry=True)))),
            ("swap_transaction_one_and_one", len(one.encode())), ("swap_transaction_with_carried_key", len(keyed.encode())),
            ("swap_five_and_five", five(5, 5)), ("limit", P.max_tx_bytes), ("excess_without_memo", five(5, 5) - P.max_tx_bytes),
            ("excess_with_255_byte_memo", five(5, 5, b"m" * 255) - P.max_tx_bytes), ("swap_five_and_four", five(5, 4)),
            ("txid", one.txid().hex()), ("fee_units", fee_floor(one, P)[0])]


def ex_limits():
    entries = [{"amount": 1, "recipient": bytes(32), "unlock_slot": 1}] * 256
    tx = Transaction("time_lock_transfer", 2, addr("alice"), 0, b"m" * 255, {"asset": GOLD, "entries": entries},
                     [WitnessEntry(i, b"", bytes(base.SIGNATURE_LEN)) for i in range(5)])
    big = {"name": b"a" * 32, "symbol": b"A" * 12, "decimals": 18, "supply": 2 ** 128 - 1,
           "metadata": {"uri": b"https://" + b"a" * 248, "content_hash": bytes(32)},
           "distribution": [{"recipient": (i + 1).to_bytes(32, "big"), "amount": 1} for i in range(256)]}
    create = Transaction("asset_create", 2, addr("alice"), 0, b"m" * 255, big, [WitnessEntry(i, b"", bytes(base.SIGNATURE_LEN)) for i in range(5)])
    return [("time_lock_transfer_256_entries_body", len(encode_body("time_lock_transfer", tx.body))),
            ("with_memo_255_and_five_signatures", len(tx.encode())),
            ("asset_create_256_entries_body", len(encode_body("asset_create", big))),
            ("asset_create_largest_with_memo_255_and_five_signatures", len(create.encode())), ("transaction_limit", P.max_tx_bytes)]


def ex_fees():
    rows = []
    create = tx_of("asset_create", {"name": b"x" * 10, "symbol": b"ABCD", "decimals": 3, "supply": 7,
                                    "metadata": {"uri": b"https://" + b"a" * 32, "content_hash": bytes(32)}})
    create_list = tx_of("asset_create", {"name": b"x" * 10, "symbol": b"ABCD", "decimals": 3, "supply": 7_000,
                                         "metadata": {"uri": b"https://" + b"a" * 32, "content_hash": bytes(32)},
                                         "distribution": [{"recipient": (i + 1).to_bytes(32, "big"), "amount": 1} for i in range(256)]})
    exit_ = tx_of("asset_exit", {"asset": GOLD, "amount": 5})
    exit_memo = tx_of("asset_exit", {"asset": GOLD, "amount": 5}, memo=b"m" * 255)
    lock = tx_of("htlc_lock", {"asset": GOLD, "recipient": addr("bob"), "amount": 5, "hash_lock": bytes(32), "expiry_height": 9})
    claim = tx_of("htlc_claim", {"asset": GOLD, "escrow_id": bytes(32), "secret": SECRET})
    tclaim = tx_of("time_lock_claim", {"asset": GOLD, "ids": [bytes(32)]})
    swap = swap_tx(offer())
    team1 = tx_of("time_lock_transfer", {"asset": ROOT_ASSET, "entries": [{"amount": 1_125_000 * ROOT, "recipient": addr("team"), "unlock_slot": 99}]},
                  signers=("alice", "bob"))
    team16 = tx_of("time_lock_transfer", {"asset": ROOT_ASSET, "entries": [{"amount": 1_125_000 * ROOT, "recipient": addr("team"), "unlock_slot": 99 + i} for i in range(16)]},
                   signers=("alice", "bob"))
    for name, tx in (("asset_create", create), ("asset_create_256_entries", create_list), ("asset_exit", exit_), ("asset_exit_255_byte_memo", exit_memo),
                     ("htlc_lock", lock), ("htlc_claim", claim), ("time_lock_claim_one_entry", tclaim),
                     ("swap_one_signature_each", swap), ("time_lock_transfer_one_entry_two_signatures", team1),
                     ("time_lock_transfer_16_entries_two_signatures", team16)):
        u, f = fee_floor(tx, P)
        rows += [(f"{name}_length", len(tx.encode())), (f"{name}_signatures", codec.signature_count(tx)), (f"{name}_fee_units", u),
                 (f"{name}_fee_root", fee_text(f))]
    rows.append(("sixteen_single_entry_transactions_root", fee_text(16 * fee_floor(team1, P)[1])))
    return rows


def ex_fee_constants():
    rows = [("min_fee_base_units_per_unit", P.min_fee), ("witness_allowance_bytes", P.witness_allowance)]
    for k, v in P.addon.items():
        rows.append((f"addon_bytes_{k}", v))
    rows += [("addon_bytes_asset_create_at_6.25e13", Params(min_fee=62_500_000_000_000).addon["assetCreate"]),
             ("addon_bytes_one_root_at_6.25e13", Params(min_fee=62_500_000_000_000).addon["htlcLock"])]
    return rows


def ex_entry_minimum():
    return [(f"decimals_{d}_one_whole_unit", 10 ** d) for d in (0, 2, 6, 18)] + [("largest_milestone_minimum_at_18_decimals", (2 ** 64 - 1) * 10 ** 18),
                                                                                  ("u128_maximum", base.U128)]


def ex_last_slot():
    return [("header_timestamp_maximum", 2 ** 32 - 1), ("block_time_seconds", 8), ("last_slot", (2 ** 32 - 1) // 8), ("seconds_at_last_slot", ((2 ** 32 - 1) // 8) * 8)]


def ex_offer_file():
    o = offer()
    f = offerfile.to_file(o, P.chain_id)
    g = {k: v for k, v in f.items() if k != "witness"}
    return [("chain_id", P.chain_id), ("file_without_witness", offerfile.dumps(g)), ("witness_hex_digits", len(f["witness"])),
            ("witness_sha256", sha256(bytes.fromhex(f["witness"])).hex()), ("offer_id", f["offerId"]),
            ("mainnet_maker_text", offerfile.to_file(o, 7668)["maker"])]


def ex_signing_message_shape():
    o = offer()
    oid = ids.offer_id(o)
    m = ids.offer_signing_message(P.chain_id, GENESIS, oid)
    return [("tag", "heartwood/sign/offer/v1"), ("tag_length", 23), ("first_two_bytes", m[:2].hex()), ("length", len(m)),
            ("transaction_signing_message_length", len(base.sm(base.SIGNING_TAGS["tx"], P.chain_id, GENESIS, oid)))]


def ex_digest_sections():
    from . import state as S
    st = S.State()
    alice, bob = addr("alice"), addr("bob")
    st.fund(alice, 100 * ROOT, auth=("key", key("alice")))
    st.assets[GOLD] = S.Asset(GOLD, b"Gold", b"GLD", 2, MD, S.held(alice, bob), issued=1000, burned=100, migrated_out=50, hosted=850)
    st.credit(alice, GOLD, 550)
    st.credit(bob, GOLD, 200)
    st.debit(alice, GOLD, 0)
    e = S.Escrow(ids.time_lock_entry_id(bytes(32), 0), "time_lock", GOLD, 100, alice, bob, unlock_slot=77)
    st.open_escrow(e)
    S.check_supply(st)
    d = S.digest(st)
    return [("supply_payload_hex", S.payload_supply(st).hex()), ("supply_section_hash", d["sections"]["supply"]),
            ("assets_payload_hex", S.payload_assets(st).hex()), ("assets_section_hash", d["sections"]["assets"]),
            ("escrow_payload_hex", S.payload_escrow(st).hex()), ("escrow_section_hash", d["sections"]["escrow"]),
            ("accounts_payload_length", len(S.payload_accounts(st)))]


def ex_unicode_table():
    from . import fields
    return [("ranges", len(fields.REFUSED_RANGES)),
            ("code_points", sum(hi - lo + 1 for lo, hi in fields.REFUSED_RANGES)),
            ("table_sha256", hashlib.sha256(",".join(f"{lo:X}-{hi:X}" for lo, hi in sorted(fields.REFUSED_RANGES)).encode()).hexdigest())]


METADATA_TEXT = ('{"schema":"iceroot-asset-metadata/1","website":"https://example.org","description":"A fixed-supply token.",'
                 '"logo":{"uri":"https://example.org/logo.png","sha256":"' + "ab" * 32 + '"}}')


def ex_metadata_document():
    from . import docs
    data = METADATA_TEXT.encode()
    h = sha256(data)
    return [("document", METADATA_TEXT), ("length", len(data)), ("content_hash", h.hex()), ("members", ",".join(sorted(docs.check_metadata(data)))),
            ("hash_matches_for_the_right_bytes", docs.fetch_metadata(data, h)["hash_matches"]),
            ("hash_matches_with_one_byte_added", docs.fetch_metadata(data + b" ", h)["hash_matches"]),
            ("create_body_hex", encode_body("asset_create", {"name": b"Gold", "symbol": b"GLD", "decimals": 2, "supply": 1_000_000_000,
                                                             "metadata": {"uri": b"https://example.org/gold.json", "content_hash": h}}).hex())]


def ex_verified_list():
    from . import docs
    text = ('{"entries":[{"assetId":"' + "00" * 31 + '01","name":"Gold","reason":"checked against the project\'s announcement","symbol":"GLD"},'
            '{"assetId":"' + "00" * 31 + '02","name":"Silver","symbol":"SLV"}],"name":"Example list","schema":"iceroot-verified-assets/1"}').replace("\\'", "'")
    doc = docs.check_verified_list(text.encode())
    return [("document", text), ("entries", len(doc["entries"])), ("sha256", sha256(text.encode()).hex()),
            ("badge_gold", docs.badge(doc, "00" * 31 + "01", "Gold", "GLD")["verified"]),
            ("badge_look_alike", docs.badge(doc, "00" * 31 + "09", "Gold", "GLD")["verified"]),
            ("unsorted_list_refused", _code(lambda: docs.check_verified_list(
                text.replace("%s01" % ("00" * 31), "ff" * 32, 1).encode())))]


def _code(fn):
    from .base import Refusal
    try:
        fn()
    except Refusal as r:
        return r.code
    return "accepted"


EXAMPLES = {n[3:]: f for n, f in sorted(globals().items()) if n.startswith("ex_")}


def render(name):
    return "\n".join(f"{k} = {v}" for k, v in EXAMPLES[name]())


BLOCK = re.compile(r"```example ([a-z0-9_]+)\n(.*?)```", re.S)


def main(argv):
    mode = argv[0] if argv else "check"
    root = SPEC.parent
    paths = [pathlib.Path(argv[1])] if len(argv) > 1 else [root / n for n in ("assets.md", "asset-metadata.md", "verified-assets.md")
                                                           if (root / n).exists()]
    seen, bad = set(), []
    for path in paths:
        text = path.read_text()

        def sub(m, path=path):
            name = m.group(1)
            seen.add((path.name, name))
            if name not in EXAMPLES:
                bad.append(f"{path.name}: {name}: no such example")
                return m.group(0)
            want = render(name)
            if m.group(2).rstrip("\n") != want:
                bad.append(f"{path.name}: {name}")
            return f"```example {name}\n{want}\n```"

        new = BLOCK.sub(sub, text)
        if mode == "fill":
            path.write_text(new)
    if mode == "fill":
        print("filled", len(seen), "examples")
        return 0
    if not seen:
        print("no examples found: an empty check is an error")
        return 1
    if bad:
        print("stale examples:", ", ".join(bad))
        return 1
    print("examples ok:", len(seen))
    return 0
