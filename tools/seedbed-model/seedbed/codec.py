"""Strict codecs of the thirteen asset bodies, the two base bodies the asset layer changes, the witness
framing, the swap offer and the transaction envelope.

Decoding reads from the first byte to the last, checks every field as soon as it has read it and returns
the first refusal (docs/spec/transactions.md, "Decoding order"). A body is a dict; names, symbols and
URIs are bytes. `validate=False` on the encoders builds malformed bytes for negative tests.
"""

from dataclasses import dataclass

from . import fields
from .base import (PUBLIC_KEY_LEN, ROOT_ASSET, SCHEME_MLDSA65, SIGNATURE_LEN, TAGS, Reader, Refusal,
                   U128, address_of, th, u8, u16, u32, u64, u128)
from .params import FEATURE_OF, OPS

OFFER_UNSIGNED_LEN = 141
OFFER_VERSION = 1
MAX_CLAIM_ENTRIES = 256
FORMAT = 1


@dataclass
class WitnessEntry:
    member: int
    key: bytes
    sig: bytes
    scheme: int = SCHEME_MLDSA65


# ---- witness ----------------------------------------------------------------------------------------

def encode_witness(entries, validate=True):
    if validate and not 1 <= len(entries) <= 5:
        raise Refusal("witness_count_zero" if not entries else "witness_count_high")
    out = bytearray(u8(len(entries)))
    for e in entries:
        out += u8(e.scheme) + u8(e.member) + u16(len(e.key)) + e.key + u16(len(e.sig)) + e.sig
    return bytes(out)


def decode_witness(r, max_entries=5):
    """Reads `u8 count` and the entries and checks each field as it is read. Who may carry a key is the
    caller's rule: a transaction (nonce 1) and an offer (maker without keys) differ."""
    count = r.u8()
    if count == 0:
        raise Refusal("witness_count_zero")
    if count > max_entries:
        raise Refusal("witness_count_high")
    entries, last = [], -1
    for _ in range(count):
        scheme = r.u8()
        if scheme != SCHEME_MLDSA65:
            raise Refusal("bad_scheme")
        member = r.u8()
        if member >= max_entries:
            raise Refusal("member_out_of_range")
        if member <= last:
            raise Refusal("member_order")
        last = member
        key_len = r.u16()
        if key_len not in (0, PUBLIC_KEY_LEN):
            raise Refusal("bad_key_length")
        key = r.take(key_len)
        sig_len = r.u16()
        if sig_len != SIGNATURE_LEN:
            raise Refusal("bad_signature_length")
        entries.append(WitnessEntry(member, key, r.take(sig_len), scheme))
    return entries


def check_offer_carriage(entries):
    """The byte-level key rule of an offer's witness, in the order of a transaction's witness: the first entry first (a
    key there must sit on member 0, `key_not_allowed`, and must not be a weak key, `key_t1_zero`), then a key on any
    later entry (`key_not_allowed`). Whether the maker needs to carry a key is a state rule of the swap."""
    first = entries[0]
    if first.key:
        if first.member != 0:
            raise Refusal("key_not_allowed")
        if not any(first.key[32:]):
            raise Refusal("key_t1_zero")
    if any(e.key for e in entries[1:]):
        raise Refusal("key_not_allowed")


# ---- bodies -----------------------------------------------------------------------------------------

def _metadata_enc(md, validate):
    if md is None:
        return u8(0)
    uri = md["uri"]
    if validate:
        fields.parse_uri(uri)
        if len(md["content_hash"]) != 32:
            raise ValueError("content hash")
    return u8(1) + u16(len(uri)) + uri + md["content_hash"]


def _metadata_dec(r):
    flag = fields.check_flag(r.u8())
    if not flag:
        return None
    n = r.u16()
    if not fields.URI_MIN <= n <= fields.URI_MAX:
        raise Refusal("invalid_metadata_uri", "length")
    uri = r.take(n)
    fields.parse_uri(uri)
    return {"uri": uri, "content_hash": r.take(32)}


def encode_offer_unsigned(o, validate=True):
    if validate:
        if o["give_asset"] == o["want_asset"]:
            raise Refusal("swap_same_asset")
        for a in (o["give_amount"], o["want_amount"]):
            if a < 1:
                raise Refusal("amount_zero")
    return (u8(o["version"]) + o["maker"] + o["give_asset"] + u128(o["give_amount"]) + o["want_asset"] +
            u128(o["want_amount"]) + u32(o["expiry_height"]) + u64(o["maker_nonce"]))


def encode_offer(o, validate=True):
    return encode_offer_unsigned(o, validate) + encode_witness(o["witness"], validate)


def decode_offer(r, max_entries=5):
    version = r.u8()
    if version != OFFER_VERSION:
        raise Refusal("invalid_offer_version")
    o = {"version": version, "maker": r.take(32), "give_asset": r.take(32)}
    o["give_amount"] = r.u128()
    if o["give_amount"] < 1:
        raise Refusal("amount_zero")
    o["want_asset"] = r.take(32)
    if o["want_asset"] == o["give_asset"]:
        raise Refusal("swap_same_asset")
    o["want_amount"] = r.u128()
    if o["want_amount"] < 1:
        raise Refusal("amount_zero")
    o["expiry_height"] = r.u32()
    o["maker_nonce"] = r.u64()
    o["witness"] = decode_witness(r, max_entries)
    check_offer_carriage(o["witness"])
    return o


def encode_body(kind, d, validate=True):
    out = bytearray()
    if kind == "asset_create":
        if validate:
            fields.parse_name(d["name"]); fields.parse_symbol(d["symbol"])
            fields.check_decimals(d["decimals"]); fields.check_supply(d["supply"])
        out += u8(len(d["name"])) + d["name"] + u8(len(d["symbol"])) + d["symbol"] + u8(d["decimals"])
        out += u128(d["supply"]) + _metadata_enc(d.get("metadata"), validate)
        dist = d.get("distribution", [])
        out += u16(len(dist)) + b"".join(e["recipient"] + u128(e["amount"]) for e in dist)
    elif kind == "asset_metadata_update":
        out += d["asset"] + _metadata_enc(d.get("metadata"), validate)
    elif kind == "authority_propose":
        out += d["asset"] + u8(d["role"]) + d["holder"]
    elif kind in ("authority_accept", "authority_cancel", "authority_renounce"):
        out += d["asset"] + u8(d["role"])
    elif kind == "time_lock_transfer":
        out += d["asset"] + u16(len(d["entries"]))
        for e in d["entries"]:
            out += u128(e["amount"]) + e["recipient"] + u32(e["unlock_slot"])
    elif kind == "time_lock_claim":
        out += d["asset"] + u16(len(d["ids"])) + b"".join(d["ids"])
    elif kind == "htlc_lock":
        out += d["asset"] + d["recipient"] + u128(d["amount"]) + d["hash_lock"] + u32(d["expiry_height"])
    elif kind == "htlc_claim":
        out += d["asset"] + d["escrow_id"] + d["secret"]
    elif kind == "htlc_refund":
        out += d["asset"] + d["escrow_id"]
    elif kind == "swap":
        out += encode_offer(d["offer"], validate)
    elif kind == "asset_exit":
        out += d["asset"] + u128(d["amount"])
    elif kind == "transfer":
        out += d["asset"] + u16(len(d["items"])) + b"".join(u128(i["amount"]) + i["recipient"] for i in d["items"])
    elif kind == "burn":
        out += d["asset"] + u128(d["amount"])
    else:
        raise ValueError(kind)
    return bytes(out)


def decode_body(kind, r, params):
    """Reads one body from `r`. Raises a Refusal; leaves the reader after the body."""
    if kind == "asset_create":
        n = r.u8()
        if not 1 <= n <= fields.NAME_MAX:
            raise Refusal("invalid_asset_name", "length")
        name = r.take(n)
        fields.parse_name(name)
        n = r.u8()
        if not 1 <= n <= fields.SYMBOL_MAX:
            raise Refusal("invalid_asset_symbol")
        symbol = r.take(n)
        fields.parse_symbol(symbol)
        decimals = fields.check_decimals(r.u8())
        supply = fields.check_supply(r.u128())
        metadata = _metadata_dec(r)
        count = fields.check_distribution_count(r.u16())
        dist, previous, running = [], None, 0
        for _ in range(count):
            recipient = r.take(32)
            amount = r.u128()
            running = fields.check_distribution_entry(recipient, amount, previous, running, supply)
            previous = recipient
            dist.append({"recipient": recipient, "amount": amount})
        return {"name": name, "symbol": symbol, "decimals": decimals, "supply": supply, "metadata": metadata,
                "distribution": dist}
    if kind == "asset_metadata_update":
        return {"asset": r.take(32), "metadata": _metadata_dec(r)}
    if kind in ("authority_propose", "authority_accept", "authority_cancel", "authority_renounce"):
        asset = r.take(32)
        role = fields.check_role(r.u8())
        d = {"asset": asset, "role": role}
        if kind == "authority_propose":
            d["holder"] = r.take(32)
        return d
    if kind == "time_lock_transfer":
        asset = r.take(32)
        n = r.u16()
        if not 1 <= n <= params.max_entries:
            raise Refusal("count_out_of_range")
        entries = []
        for _ in range(n):
            amount = r.u128()
            if amount < 1:
                raise Refusal("amount_zero")
            recipient = r.take(32)
            entries.append({"amount": amount, "recipient": recipient,
                            "unlock_slot": fields.check_unlock_slot(r.u32())})
        return {"asset": asset, "entries": entries}
    if kind == "time_lock_claim":
        asset = r.take(32)
        n = r.u16()
        if not 1 <= n <= MAX_CLAIM_ENTRIES:
            raise Refusal("count_out_of_range")
        ids = []
        for _ in range(n):
            i = r.take(32)
            if i in ids:
                raise Refusal("duplicate_entry")
            ids.append(i)
        return {"asset": asset, "ids": ids}
    if kind == "htlc_lock":
        asset, recipient = r.take(32), r.take(32)
        amount = r.u128()
        if amount < 1:
            raise Refusal("amount_zero")
        return {"asset": asset, "recipient": recipient, "amount": amount, "hash_lock": r.take(32),
                "expiry_height": r.u32()}
    if kind == "htlc_claim":
        return {"asset": r.take(32), "escrow_id": r.take(32), "secret": r.take(32)}
    if kind == "htlc_refund":
        return {"asset": r.take(32), "escrow_id": r.take(32)}
    if kind == "swap":
        return {"offer": decode_offer(r, params.max_witness_entries)}
    if kind == "asset_exit":
        asset = r.take(32)
        return {"asset": asset, "amount": fields.check_exit_amount(r.u128())}
    if kind == "transfer":
        asset = r.take(32)
        if asset != ROOT_ASSET and not params.features.get("assets"):
            raise Refusal("asset_not_accepted")
        n = r.u16()
        if not 1 <= n <= 256:
            raise Refusal("count_out_of_range")
        items = []
        for _ in range(n):
            amount = r.u128()
            if amount < 1:
                raise Refusal("amount_zero")
            items.append({"amount": amount, "recipient": r.take(32)})
        return {"asset": asset, "items": items}
    if kind == "burn":
        asset = r.take(32)
        if asset != ROOT_ASSET and not params.features.get("assets"):
            raise Refusal("asset_not_accepted")
        amount = r.u128()
        if amount < 1:
            raise Refusal("amount_zero")
        return {"asset": asset, "amount": amount}
    raise ValueError(kind)


# ---- the transaction envelope -----------------------------------------------------------------------

KIND_PAIRS = {n: (g, t) for n, (g, t, _) in OPS.items()}
KIND_PAIRS.update({"transfer": (1, 6), "burn": (2, 0)})
PAIR_KINDS = {v: k for k, v in KIND_PAIRS.items()}


@dataclass
class Transaction:
    kind: str
    nonce: int
    sender: bytes
    fee: int
    memo: bytes
    body: dict
    witness: list

    def unsigned(self, validate=True):
        g, t = KIND_PAIRS[self.kind]
        if validate and len(self.memo) > 255:
            raise Refusal("memo_too_long")
        return (u8(FORMAT) + u32(g) + u16(t) + u64(self.nonce) + self.sender + u128(self.fee) +
                u8(len(self.memo)) + self.memo + encode_body(self.kind, self.body, validate))

    def encode(self, validate=True):
        return self.unsigned(validate) + encode_witness(self.witness, validate)

    def txid(self):
        return th(TAGS["tx_id"], self.unsigned(validate=False))


def signature_count(tx):
    """Every ML-DSA-65 signature in the transaction: its own witness, and the embedded offer's."""
    n = len(tx.witness)
    if tx.kind == "swap":
        n += len(tx.body["offer"]["witness"])
    return n


def decode_transaction(data, params, genesis=False):
    """Strict decode of a whole transaction. Returns a Transaction or raises a Refusal. In the genesis block (height 1)
    every type of this model is refused as soon as the type pair is known."""
    if len(data) > params.max_tx_bytes:
        raise Refusal("tx_too_large")
    r = Reader(data)
    fmt = r.u8()
    if fmt != FORMAT:
        raise Refusal("format_unlisted")
    group, typ = r.u32(), r.u16()
    if (group, typ) == (0, 1) or group >= 5:
        raise Refusal("reserved_type")
    kind = PAIR_KINDS.get((group, typ))
    if kind is None:
        raise Refusal("unknown_type")
    if kind in FEATURE_OF and not params.active(kind):
        raise Refusal("reserved_type", "not active")     # a type of this layer is reserved until its feature is on
    if genesis:
        raise Refusal("genesis_type_not_allowed")
    nonce = r.u64()
    if nonce == 0:
        raise Refusal("nonce_zero")
    sender = r.take(32)
    fee = r.u128()
    memo_len = r.u8()
    memo = r.take(memo_len)
    try:
        memo.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise Refusal("bad_utf8") from None
    body = decode_body(kind, r, params)
    if kind == "transfer" and body["asset"] == ROOT_ASSET:
        # the sum of the amounts plus the fee is one unit, ROOT: checked after the body, before the witness
        if sum(i["amount"] for i in body["items"]) + fee > U128:
            raise Refusal("amount_overflow")
    witness = decode_witness(r, params.max_witness_entries)
    if nonce == 1:
        first = witness[0]
        if first.member != 0 or not first.key:
            raise Refusal("key_missing")
        if not any(first.key[32:]):
            raise Refusal("key_t1_zero")
        if address_of(first.key) != sender:
            raise Refusal("key_address_mismatch")
        if any(e.key for e in witness[1:]):
            raise Refusal("key_not_allowed")
    elif any(e.key for e in witness):
        raise Refusal("key_not_allowed")
    r.done()
    return Transaction(kind, nonce, sender, fee, memo, body, witness)
