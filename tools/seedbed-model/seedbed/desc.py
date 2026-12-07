"""Transaction descriptions: the JSON form the driver, the tests and the vectors use for an input.

An account is a label (`alice`, read as the synthetic key label `account/alice`) or 64 hex digits. An asset is
`ROOT`, 64 hex digits, or `native:<creator label>:<nonce>` (the id `ASSET_CREATE` derives). Amounts are decimal
strings of base units. Text fields are text; `*_hex` fields give raw bytes and win over text, which lets a
vector carry malformed bytes. A description with `fee: "auto"` pays exactly the floor.

    {"kind": "time_lock_transfer", "sender": "alice", "nonce": 2, "fee": "auto", "memo": "",
     "body": {...}, "signers": [{"member": 0, "key": "alice", "valid": true}]}

`signers` defaults to one valid signature by the sender's own key; at nonce 1 that entry carries the key.
`key` names the signing key by label (`account/` is added) and `key_hex` gives raw key bytes.
"""

from . import base, ids, keys
from .base import ROOT_ASSET, account_address, account_key, parse_amount, synth_sig
from .codec import Transaction, WitnessEntry, encode_offer_unsigned, KIND_PAIRS
from .fees import fee_floor


def is_hex32(s):
    return isinstance(s, str) and len(s) == 64 and all(c in "0123456789abcdef" for c in s)


def addr(x):
    if isinstance(x, (bytes, bytearray)):
        return bytes(x)
    return bytes.fromhex(x) if is_hex32(x) else account_address(x)


def asset(x, params):
    if isinstance(x, (bytes, bytearray)):
        return bytes(x)
    if x == "ROOT":
        return ROOT_ASSET
    if is_hex32(x):
        return bytes.fromhex(x)
    kind, creator, nonce = x.split(":")
    assert kind == "native"
    return ids.native_asset_id(params.chain_id, params.genesis_hash, addr(creator), int(nonce))


def _bytes(d, key, default=None):
    if key + "_hex" in d:
        return bytes.fromhex(d[key + "_hex"])
    if key in d:
        v = d[key]
        return v.encode("utf-8") if isinstance(v, str) else bytes(v)
    return default


def _amount(v):
    return parse_amount(v) if isinstance(v, str) else v


def metadata(m):
    if m is None:
        return None
    return {"uri": _bytes(m, "uri"), "content_hash": bytes.fromhex(m["content_hash"])}


def key_bytes(spec):
    """A signer or auth key: a label, or {"hex": ...}."""
    if isinstance(spec, dict):
        return bytes.fromhex(spec["hex"])
    return account_key(spec)


def signing_entries(signers, message, carried_first, own_key):
    out = []
    for i, s in enumerate(signers):
        key = key_bytes(s["key"]) if "key" in s else own_key
        sig = synth_sig(key, message) if s.get("valid", True) else keys.current().sign_other(key, message)
        carry = s.get("carry", carried_first and i == 0)
        out.append(WitnessEntry(s.get("member", i), key if carry else b"", sig))
    return out


def body_of(kind, b, params):
    A = lambda k: asset(b[k], params)
    if kind == "asset_create":
        return {"name": _bytes(b, "name"), "symbol": _bytes(b, "symbol"), "decimals": b["decimals"],
                "supply": _amount(b["supply"]), "metadata": metadata(b.get("metadata")),
                "distribution": [{"recipient": addr(e["recipient"]), "amount": _amount(e["amount"])}
                                 for e in b.get("distribution", [])]}
    if kind == "asset_metadata_update":
        return {"asset": A("asset"), "metadata": metadata(b.get("metadata"))}
    if kind == "authority_propose":
        return {"asset": A("asset"), "role": b["role"], "holder": addr(b["holder"])}
    if kind in ("authority_accept", "authority_cancel", "authority_renounce"):
        return {"asset": A("asset"), "role": b["role"]}
    if kind == "time_lock_transfer":
        return {"asset": A("asset"), "entries": [{"amount": _amount(e["amount"]), "recipient": addr(e["recipient"]),
                                                   "unlock_slot": e["unlock_slot"]} for e in b["entries"]]}
    if kind == "time_lock_claim":
        return {"asset": A("asset"), "ids": [bytes.fromhex(i) for i in b["ids"]]}
    if kind == "htlc_lock":
        return {"asset": A("asset"), "recipient": addr(b["recipient"]), "amount": _amount(b["amount"]),
                "hash_lock": bytes.fromhex(b["hash_lock"]) if "hash_lock" in b else
                base.sha256(bytes.fromhex(b["secret"])), "expiry_height": b["expiry_height"]}
    if kind == "htlc_claim":
        return {"asset": A("asset"), "escrow_id": bytes.fromhex(b["escrow_id"]), "secret": bytes.fromhex(b["secret"])}
    if kind == "htlc_refund":
        return {"asset": A("asset"), "escrow_id": bytes.fromhex(b["escrow_id"])}
    if kind == "transfer":
        return {"asset": A("asset"), "items": [{"amount": _amount(i["amount"]), "recipient": addr(i["recipient"])}
                                                 for i in b["items"]]}
    if kind in ("burn", "asset_exit"):
        return {"asset": A("asset"), "amount": _amount(b["amount"])}
    if kind == "swap":
        return {"offer": build_offer(b["offer"], params)}
    raise ValueError(kind)


def build_offer(o, params):
    """An offer description: the unsigned fields and `signers` (default: one valid signature by the maker's
    own key; `carry: true` on the first signer carries the key)."""
    off = {"version": o.get("version", 1), "maker": addr(o["maker"]), "give_asset": asset(o["give_asset"], params),
           "give_amount": _amount(o["give_amount"]), "want_asset": asset(o["want_asset"], params),
           "want_amount": _amount(o["want_amount"]), "expiry_height": o["expiry_height"],
           "maker_nonce": o["maker_nonce"], "witness": []}
    if o.get("witness_hex"):
        return off
    unsigned = encode_offer_unsigned(off, validate=False)
    oid = base.th(base.TAGS["offer_id"], unsigned)
    msg = ids.offer_signing_message(params.chain_id, params.genesis_hash, oid)
    signers = o.get("signers") or [{"member": 0}]
    own = account_key(o["maker_label"]) if "maker_label" in o else (
        account_key(o["maker"]) if not is_hex32(o["maker"]) else None)
    off["witness"] = signing_entries(signers, msg, False, own)
    return off


def build_tx(d, params, validate=False):
    """Build a Transaction from a description. Signatures are made over the real transaction id."""
    kind = d["kind"]
    sender = addr(d["sender"])
    body = body_of(kind, d.get("body", {}), params)
    own = account_key(d["sender"]) if not is_hex32(d["sender"]) else None
    tx = Transaction(kind, d["nonce"], sender, 0, _bytes(d, "memo", b""), body, [])
    tx.witness = [WitnessEntry(0, b"", bytes(base.SIGNATURE_LEN))]       # placeholder with the right shape
    probe_n = d.get("signers")
    if probe_n:
        tx.witness = [WitnessEntry(s.get("member", i), b"", bytes(base.SIGNATURE_LEN)) for i, s in enumerate(probe_n)]
    # the size of a transaction does not depend on its fee, so the floor can be computed first
    for e in tx.witness[:1]:
        if d["nonce"] == 1 or (probe_n and probe_n[0].get("carry")):
            e.key = own if own is not None else bytes(base.PUBLIC_KEY_LEN)
    tx.fee = 0
    if d.get("fee", "auto") == "auto":
        _, floor = fee_floor(tx, params) if kind in KIND_PAIRS else (0, 0)
        tx.fee = floor + d.get("fee_extra", 0)
    else:
        tx.fee = _amount(d["fee"])
    msg = base.sm(base.SIGNING_TAGS["tx"], params.chain_id, params.genesis_hash, tx.txid())
    tx.witness = signing_entries(d.get("signers") or [{"member": 0}], msg, d["nonce"] == 1, own)
    return tx
