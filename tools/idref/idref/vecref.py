"""Small references for the vector classes that no other idref module covers.  Standard library
only; written from docs/spec/api.md, docs/spec/operations.md and docs/spec/indexer.md.

    tx_fields / tx_from_fields   the lossless field form of a transaction (hexadecimal values;
                                 api.md section 6.1 with addresses as hexadecimal)
    memo_verdict                 the declaration memo of indexer.md section 5
    reliability                  indexer.md section 8
    received_rows                the received table of indexer.md section 3
"""

from __future__ import annotations

import unicodedata
from typing import Dict, List, Optional, Tuple

from . import model as M
from .model import Entry, Tx

TYPE_NAME = M.TYPE_NAMES
KEY_ROLES = {"account": 0, "second": 1}
RESIGN_KINDS = {0: "temporary", 1: "permanent", 2: "revoke"}


def _pk(key: bytes) -> dict:
    return {"scheme": 2, "public_key": key.hex()}


def body_fields(tx: Tx) -> dict:
    k, b = tx.kind, tx.body
    if k == M.GENESIS_ISSUE:
        return {"asset_id": b["asset"].hex(), "records": [{"recipient": r.hex(), "amount": str(a)} for r, a in b["lines"]]}
    if k == M.SECOND_KEY_REGISTER:
        return {**_pk(b["key"]), "proof": b["proof"].hex()}
    if k == M.VALIDATOR_REGISTER:
        r1, r2 = b.get("roles", (2, 3))
        return {"name": b["name"].decode("ascii"), "keys": [
            {"role": r1, **_pk(b["consensus_key"]), "proof": b["consensus_proof"].hex()},
            {"role": r2, **_pk(b["node_key"]), "proof": b["node_proof"].hex()}]}
    if k == M.TRANSFER:
        return {"asset_id": b["asset"].hex(), "outputs": [{"amount": str(a), "recipient": r.hex()} for a, r in b["lines"]]}
    if k == M.VALIDATOR_RESIGN:
        return {"kind": b["kind"]}
    if k == M.BURN:
        return {"asset_id": b["asset"].hex(), "amount": str(b["amount"])}
    if k == M.VOTE:
        return {"votes": [{"validator": n.decode("ascii"), "basis_points": bp} for n, bp in b["entries"]]}
    if k == M.KEY_ROTATE:
        return {"target": b["target"], **_pk(b["key"]), "proof": b["proof"].hex()}
    if k == M.VALIDATOR_UPDATE:
        return {"role": b["role"], **_pk(b["key"]), "proof": b["proof"].hex()}
    if k == M.MULTISIG_REGISTER:
        return {"threshold": b["threshold"], "members": [_pk(x) for x in b["keys"]]}
    if k == M.NAME_REGISTER:
        return {"name": b["name"].decode("ascii")}
    if k == M.NAME_CLAIM:
        return {"name": b["name"].decode("ascii"), "holder": b["holder"].hex(), "holder_nonce": str(b["holder_nonce"]),
                "expiry": b["expiry"],
                "authorization": [{"scheme": 2, "member": e.member, "signature": e.sig.hex()} for e in b["authorization"]]}
    if k == M.SHARE_DECLARE:
        return {"share_basis_points": b["share_bp"], "interval_days": b["days"], "payout": b["payout"].hex()}
    raise ValueError("unknown operation")


def tx_fields(tx: Tx) -> dict:
    return {
        "format": tx.fmt, "type_group": tx.group, "type": tx.typ, "type_name": TYPE_NAME[tx.kind],
        "nonce": str(tx.nonce), "sender": tx.sender.hex(), "fee": str(tx.fee), "memo_hex": tx.memo.hex(),
        "body": body_fields(tx),
        "witness": [{"scheme": 2, "member": e.member, "public_key": e.key.hex() if e.key else None,
                     "signature": e.sig.hex()} for e in tx.witness],
    }


def tx_from_fields(f: dict) -> Tx:
    g, t = f["type_group"], f["type"]
    k = (g, t)
    b = f["body"]
    h = bytes.fromhex
    if k == M.GENESIS_ISSUE:
        body = {"asset": h(b["asset_id"]), "lines": [(h(r["recipient"]), int(r["amount"])) for r in b["records"]]}
    elif k == M.SECOND_KEY_REGISTER:
        body = {"key": h(b["public_key"]), "proof": h(b["proof"])}
    elif k == M.VALIDATOR_REGISTER:
        a, c = b["keys"]
        body = {"name": b["name"].encode("ascii"), "roles": (a["role"], c["role"]),
                "consensus_key": h(a["public_key"]), "consensus_proof": h(a["proof"]),
                "node_key": h(c["public_key"]), "node_proof": h(c["proof"])}
    elif k == M.TRANSFER:
        body = {"asset": h(b["asset_id"]), "lines": [(int(o["amount"]), h(o["recipient"])) for o in b["outputs"]]}
    elif k == M.VALIDATOR_RESIGN:
        body = {"kind": b["kind"]}
    elif k == M.BURN:
        body = {"asset": h(b["asset_id"]), "amount": int(b["amount"])}
    elif k == M.VOTE:
        body = {"entries": [(v["validator"].encode("ascii"), v["basis_points"]) for v in b["votes"]]}
    elif k == M.KEY_ROTATE:
        body = {"target": b["target"], "key": h(b["public_key"]), "proof": h(b["proof"])}
    elif k == M.VALIDATOR_UPDATE:
        body = {"role": b["role"], "key": h(b["public_key"]), "proof": h(b["proof"])}
    elif k == M.MULTISIG_REGISTER:
        body = {"threshold": b["threshold"], "keys": [h(m["public_key"]) for m in b["members"]]}
    elif k == M.NAME_REGISTER:
        body = {"name": b["name"].encode("ascii")}
    elif k == M.NAME_CLAIM:
        body = {"name": b["name"].encode("ascii"), "holder": h(b["holder"]), "holder_nonce": int(b["holder_nonce"]),
                "expiry": b["expiry"], "authorization": [Entry(a["member"], None, h(a["signature"])) for a in b["authorization"]]}
    elif k == M.SHARE_DECLARE:
        body = {"share_bp": b["share_basis_points"], "days": b["interval_days"], "payout": h(b["payout"])}
    else:
        raise ValueError("unknown operation")
    wit = [Entry(e["member"], h(e["public_key"]) if e["public_key"] else None, h(e["signature"])) for e in f["witness"]]
    return Tx(g, t, int(f["nonce"]), h(f["sender"]), int(f["fee"]), body, h(f["memo_hex"]), wit, f["format"])


# ---- the submit form (api.md section 6.1), addresses as Bech32m text -----------------------------------

from . import address as A
from .model import Refusal

SUBMIT_FIELDS = ("format", "type_group", "type", "type_name", "nonce", "sender", "fee", "memo", "body", "witness")
BODY_FIELDS = {
    M.GENESIS_ISSUE: ("asset_id", "records"),
    M.TRANSFER: ("asset_id", "outputs"),
    M.BURN: ("asset_id", "amount"),
    M.VOTE: ("votes",),
    M.VALIDATOR_REGISTER: ("name", "keys"),
    M.VALIDATOR_RESIGN: ("kind",),
    M.SECOND_KEY_REGISTER: ("scheme", "public_key", "proof"),
    M.KEY_ROTATE: ("target", "scheme", "public_key", "proof"),
    M.VALIDATOR_UPDATE: ("role", "scheme", "public_key", "proof"),
    M.MULTISIG_REGISTER: ("threshold", "members"),
    M.NAME_REGISTER: ("name",),
    M.NAME_CLAIM: ("name", "holder", "holder_nonce", "expiry", "authorization"),
    M.SHARE_DECLARE: ("share_basis_points", "interval_days", "payout"),
}
RESIGN_NUM = {"temporary": 0, "permanent": 1, "revoke": 2}
TARGET_NUM = {"account": 0, "second": 1}


def to_submit(tx: Tx, prefix: str) -> dict:
    """The submit form of a transaction: the field form with addresses as text, the resignation
    kind and the rotation target as words, and the authorization without keys."""
    f = tx_fields(tx)
    at = lambda hx: A.address_text(bytes.fromhex(hx), prefix)  # noqa: E731
    f["sender"] = at(f["sender"])
    f["memo"] = tx.memo.decode("utf-8")
    del f["memo_hex"]
    b = f["body"]
    k = tx.kind
    if k == M.GENESIS_ISSUE:
        for r in b["records"]:
            r["recipient"] = at(r["recipient"])
    elif k == M.TRANSFER:
        for o in b["outputs"]:
            o["recipient"] = at(o["recipient"])
    elif k == M.VALIDATOR_RESIGN:
        b["kind"] = RESIGN_KINDS[b["kind"]]
    elif k == M.KEY_ROTATE:
        b["target"] = "account" if b["target"] == 0 else "second"
    elif k == M.NAME_CLAIM:
        b["holder"] = at(b["holder"])
        b["authorization"] = [{"scheme": 2, "member": a["member"], "public_key": None, "signature": a["signature"]}
                              for a in b["authorization"]]
    elif k == M.SHARE_DECLARE:
        b["payout"] = at(b["payout"])
    return f


def _int(v, width_bits, field=None):
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v < 2**width_bits:
        raise Refusal("bad_number")
    return v


def _dec(v, width_bits):
    if not isinstance(v, str):
        raise Refusal("bad_amount_text")
    if v == "" or any(c not in "0123456789" for c in v) or (len(v) > 1 and v[0] == "0"):
        raise Refusal("bad_amount_text")
    if len(v) > 39 or int(v) >= 2**width_bits:
        raise Refusal("amount_overflow")
    return int(v)


def _hex(v, length=None):
    if not isinstance(v, str):
        raise Refusal("bad_json")
    # primitives.md, Hexadecimal text: the characters first; then, for a fixed-size field, the length
    # of the text (odd lengths included); a variable-size field of odd length is bad_hex
    if any(c not in "0123456789abcdef" for c in v):
        raise Refusal("bad_hex")
    if length is not None and len(v) != 2 * length:
        raise Refusal("bad_length")
    if len(v) % 2:
        raise Refusal("bad_hex")
    return bytes.fromhex(v)


def _addr(v, prefix):
    if not isinstance(v, str):
        raise Refusal("bad_json")
    try:
        return A.parse_address_text(v, prefix)
    except A.AddressError as e:
        raise Refusal(e.code)


def _obj(v, fields):
    if not isinstance(v, dict):
        raise Refusal("bad_json")
    for k in v:
        if k not in fields:
            raise Refusal("unknown_field")
    for k in fields:
        if k not in v:
            raise Refusal("missing_field")
    return v


def _list(v):
    if not isinstance(v, list):
        raise Refusal("bad_json")
    return v


def _text(v):
    if not isinstance(v, str):
        raise Refusal("bad_json")
    return v


def _entries(lst):
    out = []
    for e in _list(lst):
        e = _obj(e, ("scheme", "member", "public_key", "signature"))
        scheme = _int(e["scheme"], 8)
        member = _int(e["member"], 8)
        key = None if e["public_key"] is None else _hex(e["public_key"])
        sig = _hex(e["signature"])
        out.append((scheme, member, key, sig))
    return out


def from_submit(obj, prefix: str) -> Tuple[Tx, bytes]:
    """Read the submit form in the order of api.md 6.1; returns the transaction and its bytes,
    which the strict decoder has read again.  The first refusal is the answer."""
    if not isinstance(obj, dict):
        raise Refusal("bad_json")
    for k in obj:
        if k not in SUBMIT_FIELDS and k != "id":
            raise Refusal("unknown_field")
    for k in SUBMIT_FIELDS:
        if k not in obj:
            raise Refusal("missing_field")
    g = _int(obj["type_group"], 32)
    t = _int(obj["type"], 16)
    kind = (g, t)
    if kind not in M.NETWORK_TYPE_NAMES:
        raise Refusal("unknown_type")
    if obj["type_name"] != M.TYPE_NAMES[kind]:
        raise Refusal("type_name_mismatch")
    b = _obj(obj["body"], BODY_FIELDS[kind])
    body: dict
    h = bytes.fromhex
    if kind == M.GENESIS_ISSUE:
        asset = _hex(b["asset_id"], 32)
        lines = []
        for r in _list(b["records"]):
            r = _obj(r, ("recipient", "amount"))
            lines.append((_addr(r["recipient"], prefix), _dec(r["amount"], 128)))
        body = {"asset": asset, "lines": lines}
    elif kind == M.TRANSFER:
        asset = _hex(b["asset_id"], 32)
        lines = []
        for o in _list(b["outputs"]):
            o = _obj(o, ("amount", "recipient"))
            lines.append((_dec(o["amount"], 128), _addr(o["recipient"], prefix)))
        body = {"asset": asset, "lines": lines}
    elif kind == M.BURN:
        body = {"asset": _hex(b["asset_id"], 32), "amount": _dec(b["amount"], 128)}
    elif kind == M.VOTE:
        es = []
        for v in _list(b["votes"]):
            v = _obj(v, ("validator", "basis_points"))
            es.append((_text(v["validator"]).encode("utf-8"), _int(v["basis_points"], 16)))
        body = {"entries": es}
    elif kind == M.VALIDATOR_REGISTER:
        name = _text(b["name"]).encode("utf-8")
        ks = []
        for e in _list(b["keys"]):
            e = _obj(e, ("role", "scheme", "public_key", "proof"))
            ks.append((_int(e["role"], 8), _int(e["scheme"], 8), _hex(e["public_key"]), _hex(e["proof"])))
        if len(ks) != 2:
            raise Refusal("count_out_of_range")
        body = {"name": name, "roles": (ks[0][0], ks[1][0]), "consensus_key": ks[0][2], "consensus_proof": ks[0][3],
                "node_key": ks[1][2], "node_proof": ks[1][3]}
    elif kind == M.VALIDATOR_RESIGN:
        if not isinstance(b["kind"], str):
            raise Refusal("bad_json")
        if b["kind"] not in RESIGN_NUM:
            raise Refusal("bad_flag")
        body = {"kind": RESIGN_NUM[b["kind"]]}
    elif kind == M.SECOND_KEY_REGISTER:
        _int(b["scheme"], 8)
        body = {"key": _hex(b["public_key"]), "proof": _hex(b["proof"])}
    elif kind == M.KEY_ROTATE:
        if not isinstance(b["target"], str):
            raise Refusal("bad_json")
        if b["target"] not in TARGET_NUM:
            raise Refusal("bad_flag")
        _int(b["scheme"], 8)
        body = {"target": TARGET_NUM[b["target"]], "key": _hex(b["public_key"]), "proof": _hex(b["proof"])}
    elif kind == M.VALIDATOR_UPDATE:
        role = _int(b["role"], 8)
        _int(b["scheme"], 8)
        body = {"role": role, "key": _hex(b["public_key"]), "proof": _hex(b["proof"])}
    elif kind == M.MULTISIG_REGISTER:
        th = _int(b["threshold"], 8)
        keys = []
        for m in _list(b["members"]):
            m = _obj(m, ("scheme", "public_key"))
            _int(m["scheme"], 8)
            keys.append(_hex(m["public_key"]))
        body = {"threshold": th, "keys": keys}
    elif kind == M.NAME_REGISTER:
        body = {"name": _text(b["name"]).encode("utf-8")}
    elif kind == M.NAME_CLAIM:
        name = _text(b["name"]).encode("utf-8")
        holder = _addr(b["holder"], prefix)
        hn = _dec(b["holder_nonce"], 64)
        exp = _int(b["expiry"], 32)
        auth = []
        for scheme, member, key, sig in _entries(b["authorization"]):
            auth.append(Entry(member, key, sig))
        body = {"name": name, "holder": holder, "holder_nonce": hn, "expiry": exp, "authorization": auth}
    else:
        body = {"share_bp": _int(b["share_basis_points"], 16), "days": _int(b["interval_days"], 8),
                "payout": _addr(b["payout"], prefix)}
    memo = obj["memo"]
    if not isinstance(memo, str):
        raise Refusal("bad_memo")
    mb = memo.encode("utf-8", "surrogatepass")
    if len(mb) > 255:
        raise Refusal("bad_memo")
    nonce = _dec(obj["nonce"], 64)
    sender = _addr(obj["sender"], prefix)
    fee = _dec(obj["fee"], 128)
    wit = []
    for scheme, member, key, sig in _entries(obj["witness"]):
        if scheme != 2:
            raise Refusal("bad_scheme")
        wit.append(Entry(member, key, sig))
    fmt = _int(obj["format"], 8)
    tx = Tx(g, t, nonce, sender, fee, body, mb, wit, fmt)
    raw = M.encode_t(tx, None)
    M.decode_t(raw, listed_formats=(1,))
    if "id" in obj:
        want = _hex(obj["id"], 32)
        if want != M.txid_of(M.encode_u(tx, None)):
            raise Refusal("id_mismatch")
    return tx, raw


# ---- the declaration memo (indexer.md section 5) -------------------------------------------------------------

_UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_FORBIDDEN_CATS = {"Cc", "Cf", "Zl", "Zp", "Zs"}


def _value_ok(v: str, name: str) -> Optional[str]:
    """The percent-decoded value, or None when it breaks a rule."""
    out = bytearray()
    i = 0
    if not v:
        return None
    while i < len(v):
        c = v[i]
        if c == "%":
            h = v[i + 1:i + 3]
            if len(h) != 2 or any(x not in "0123456789abcdefABCDEF" for x in h):
                return None
            out.append(int(h, 16))
            i += 3
        elif c in _UNRESERVED:
            out += c.encode("ascii")
            i += 1
        else:
            return None
    if not 1 <= len(out) <= 64:
        return None
    try:
        text = bytes(out).decode("utf-8")
    except UnicodeDecodeError:
        return None
    for ch in text:
        cat = unicodedata.category(ch)
        if cat in _FORBIDDEN_CATS and ch != " ":
            return None
    if text.startswith(" ") or text.endswith(" "):
        return None   # no leading or trailing U+0020, so no value of spaces only
    if name == "country" and not (len(text) == 2 and all("A" <= c <= "Z" for c in text)):
        return None
    return text


def memo_verdict(memo: str) -> dict:
    """{verdict, fields, complete}; the fields are the decoded values."""
    if not memo.isascii() or len(memo) > 255:
        return {"verdict": "unparsed", "fields": {}, "complete": False}
    if memo != "iceroot:decl:v1" and not memo.startswith("iceroot:decl:v1 "):
        return {"verdict": "unparsed", "fields": {}, "complete": False}
    rest = memo[len("iceroot:decl:v1"):]
    fields: Dict[str, str] = {}
    if rest:
        for part in rest[1:].split(" "):
            if "=" not in part:
                return {"verdict": "unparsed", "fields": {}, "complete": False}
            name, value = part.split("=", 1)
            if name not in ("operator", "host", "country") or name in fields:
                return {"verdict": "unparsed", "fields": {}, "complete": False}
            v = _value_ok(value, name)
            if v is None:
                return {"verdict": "unparsed", "fields": {}, "complete": False}
            fields[name] = v
    return {"verdict": "parsed", "fields": fields, "complete": len(fields) == 3}


# ---- reliability (indexer.md section 8) ------------------------------------------------------------------------------


def _run_times(runs):
    for start, step, count in runs:
        for i in range(count):
            yield start + step * i


def reliability(as_of: int, window_days: int, seated, produced, missed) -> dict:
    lo = max(0, as_of - window_days * 86400)
    hi = as_of
    seated_seconds = 0
    for a, b in seated:
        a2, b2 = max(a, lo), min(b, hi)
        if b2 > a2:
            seated_seconds += b2 - a2
    n_prod = sum(1 for t in _run_times(produced) if lo <= t <= hi)
    n_miss = sum(1 for t in _run_times(missed) if lo <= t <= hi)
    ppm, reason = None, None
    if seated_seconds < 604800:
        reason = "insufficient_history"
    elif n_prod + n_miss == 0:
        reason = "no_slots"
    else:
        ppm = (1_000_000 * n_prod) // (n_prod + n_miss)
    return {"produced": n_prod, "missed": n_miss, "seated_seconds": seated_seconds, "ppm": ppm, "reason": reason}


def terms_effective(declared: int, days: int) -> int:
    """indexer.md 6.6: a declaration takes effect at the first boundary of its interval length at or
    after one day past the declaration."""
    d = days * 86400
    return -(-(declared + 86400) // d) * d


# ---- the received table (indexer.md section 3) ------------------------------------------------------------------------


def received_rows(height: int, timestamp: int, txs: List[dict], donations: List[Tuple[bytes, int]],
                  producer: bytes, payout: int) -> List[dict]:
    """txs: [{txid, kind, sender, outputs: [(recipient, amount)], asset}].  Rows in the order of the table."""
    rows = []
    n = len(txs)
    for i, t in enumerate(txs):
        if t["kind"] == "GENESIS_ISSUE":
            for rec, amt in t["outputs"]:
                rows.append({"height": height, "timestamp": timestamp, "transaction": t["txid"].hex(), "index": i,
                             "kind": "issue", "address": rec.hex(), "amount": str(amt), "currency": t["asset"].hex()})
        elif t["kind"] == "TRANSFER":
            for rec, amt in t["outputs"]:
                rows.append({"height": height, "timestamp": timestamp, "transaction": t["txid"].hex(), "index": i,
                             "kind": "transfer", "address": rec.hex(), "sender": t["sender"].hex(),
                             "amount": str(amt), "currency": t["asset"].hex()})
    for a, m in sorted(donations):
        if m > 0:
            rows.append({"height": height, "timestamp": timestamp, "transaction": None, "index": n, "kind": "donation",
                         "address": a.hex(), "amount": str(m), "currency": M.ROOT.hex()})
    if height > 1 and payout > 0:
        rows.append({"height": height, "timestamp": timestamp, "transaction": None, "index": n, "kind": "reward",
                     "address": producer.hex(), "amount": str(payout), "currency": M.ROOT.hex()})
    return rows


# ---- the forging order (blocks.md), written again from the text ---------------------------------------------------------


def forging_order_ref(seats: int, round_no: int):
    """(order, rejected): the Durstenfeld shuffle of the indices 0..seats-1 driven by the stream whose block 0 is
    SHA-256 of the decimal round number and whose block k+1 is SHA-256 of block k, read four bytes at a time as
    little-endian words; `rejected` counts the words drawn and thrown away (r >= 2^32 - (2^32 mod b))."""
    import hashlib

    def words():
        block = hashlib.sha256(str(round_no).encode("ascii")).digest()
        while True:
            for i in range(0, 32, 4):
                yield int.from_bytes(block[i:i + 4], "little")
            block = hashlib.sha256(block).digest()

    stream = words()
    order = list(range(seats))
    rejected = 0
    for i in range(seats - 1, 0, -1):
        b = i + 1
        limit = 2**32 - (2**32 % b)
        while True:
            r = next(stream)
            if r >= limit:
                rejected += 1
                continue
            j = r % b
            break
        order[i], order[j] = order[j], order[i]
    return order, rejected
