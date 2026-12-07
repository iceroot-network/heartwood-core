"""Encoders and decoders of docs/spec: integers, amount text, names, memos,
witnesses, the transaction envelope, ids and signing messages, proofs of
possession, name-transfer authorizations, off-chain messages, the ceremony id,
the fee floor, the block header, the block witness and the block body framing.

Written from docs/spec only. A decoder refuses with Refusal(code); the code is
the stable lowercase code of the specification and the first refusal, in the
order the specification lists, wins.

Operation bodies are read through the body_readers table, one reader per operation:
reader(buf, pos, hdr) -> (new_pos, info), where info may hold "signatures", the
number of ML-DSA-65 signatures inside the body (the entries of a name claim's authorization).
"""

from . import address as addr
from . import merkle, tags

# ----------------------------------------------------------------- constants

MAX_TX_BYTES = 32768
MAX_PAYLOAD = 4194304
MAX_TRANSACTIONS = 150
MAX_WITNESS_ENTRIES = 5
KEY_LEN = addr.PUBLIC_KEY_LEN
SIG_LEN = addr.SIGNATURE_LEN
SCHEME = addr.SCHEME_ML_DSA_65
WITNESS_ALLOWANCE = 3000
U128_MAX = (1 << 128) - 1
ROOT_ASSET = bytes(32)

HEADER_LEN_249 = 249
BLOCK_WITNESS_LEN = 3312
GENESIS_BLOCK_WITNESS = b"\x00\x00\x00"


class Refusal(ValueError):
    def __init__(self, code, detail=""):
        super().__init__(code + (": " + detail if detail else ""))
        self.code = code


# --------------------------------------------------------------------- reader

class Reader:
    """Sequential reader. A short read is `truncated`, raised only when the
    caller reaches the field; a caller checks each count before reading on."""

    def __init__(self, buf, pos=0):
        self.buf = bytes(buf)
        self.pos = pos

    def left(self):
        return len(self.buf) - self.pos

    def take(self, n):
        if n > self.left():
            raise Refusal("truncated")
        out = self.buf[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return int.from_bytes(self.take(2), "little")

    def u32(self):
        return int.from_bytes(self.take(4), "little")

    def u64(self):
        return int.from_bytes(self.take(8), "little")

    def u128(self):
        return int.from_bytes(self.take(16), "little")


def u8(v):
    return int(v).to_bytes(1, "little")


def u16(v):
    return int(v).to_bytes(2, "little")


def u32(v):
    return int(v).to_bytes(4, "little")


def u64(v):
    return int(v).to_bytes(8, "little")


def u128(v):
    if not 0 <= v <= U128_MAX:
        raise Refusal("amount_overflow")
    return int(v).to_bytes(16, "little")


# ------------------------------------------------------------ amounts, names

def parse_amount_text(s):
    """Decimal string of base units -> int. bad_amount_text / amount_overflow."""
    if not isinstance(s, str) or len(s) == 0:
        raise Refusal("bad_amount_text")
    if any(c not in "0123456789" for c in s):
        raise Refusal("bad_amount_text")
    if len(s) > 1 and s[0] == "0":
        raise Refusal("bad_amount_text")
    if len(s) > 39:
        raise Refusal("amount_overflow")
    v = int(s)
    if v > U128_MAX:
        raise Refusal("amount_overflow")
    return v


def amount_text(v):
    if not 0 <= v <= U128_MAX:
        raise Refusal("amount_overflow")
    return str(int(v))


def check_name(name):
    """1 to 20 bytes, each a lowercase ASCII letter (bad_name)."""
    b = name.encode("utf-8") if isinstance(name, str) else bytes(name)
    if not 1 <= len(b) <= 20 or any(not 0x61 <= c <= 0x7A for c in b):
        raise Refusal("bad_name")
    return b


def encode_name(name):
    b = check_name(name)
    return u8(len(b)) + b


def read_name(r):
    n = r.u8()
    if not 1 <= n <= 20:
        raise Refusal("bad_name")
    b = r.take(n)
    if any(not 0x61 <= c <= 0x7A for c in b):
        raise Refusal("bad_name")
    return b.decode("ascii")


def encode_memo(text):
    b = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    if len(b) > 255:
        raise Refusal("memo_too_long")
    try:
        b.decode("utf-8")
    except UnicodeDecodeError:
        raise Refusal("bad_utf8") from None
    return u8(len(b)) + b


# --------------------------------------------------------------- public keys

def _key_check(scheme, key):
    try:
        addr.check_public_key(scheme, key)
    except addr.AddressError as e:
        raise Refusal(e.code) from None


def encode_public_key(key, scheme=SCHEME):
    _key_check(scheme, key)
    return u8(scheme) + u16(len(key)) + bytes(key)


def read_public_key(r):
    """u8 scheme || u16 key_len || key. bad_scheme, bad_key_length, key_t1_zero."""
    scheme = r.u8()
    if scheme != SCHEME:
        raise Refusal("bad_scheme")
    n = r.u16()
    if n != KEY_LEN:
        raise Refusal("bad_key_length")
    key = r.take(n)
    _key_check(scheme, key)
    return scheme, key


# ------------------------------------------------------------------- witness

def encode_witness(entries):
    """entries: list of (member, key or None, signature); scheme is 0x02."""
    count = len(entries)
    out = u8(count)
    for member, key, sig in entries:
        k = b"" if key is None else bytes(key)
        out += u8(SCHEME) + u8(member) + u16(len(k)) + k + u16(len(sig)) + bytes(sig)
    return out


def read_witness(r, nonce, sender, issuance=False, max_keys=MAX_WITNESS_ENTRIES):
    """Read a witness `W`. Returns a dict with entries and the carried key.

    Order (transactions.md, decoding order, item 6): count; each entry in order,
    its fields in order; only after every entry: the key-carriage checks.
    """
    count = r.u8()
    if issuance:
        if count != 0:
            raise Refusal("witness_count_unexpected")
        return {"count": 0, "entries": [], "key": None}
    if count == 0:
        raise Refusal("witness_count_zero")
    if count > max_keys:
        raise Refusal("witness_count_high")
    entries = []
    previous = None
    for _ in range(count):
        scheme = r.u8()
        if scheme != SCHEME:
            raise Refusal("bad_scheme")
        member = r.u8()
        if member >= max_keys:
            raise Refusal("member_out_of_range")
        if previous is not None and member <= previous:
            raise Refusal("member_order")
        previous = member
        key_len = r.u16()
        if key_len not in (0, KEY_LEN):
            raise Refusal("bad_key_length")
        key = r.take(key_len) if key_len else None
        sig_len = r.u16()
        if sig_len != SIG_LEN:
            raise Refusal("bad_signature_length")
        sig = r.take(sig_len)
        entries.append({"scheme": scheme, "member": member, "key": key, "sig": sig})
    carried = None
    if nonce == 1:
        first = entries[0]
        if first["member"] != 0 or first["key"] is None:
            raise Refusal("key_missing")
        if not any(first["key"][addr.RHO_LEN:]):
            raise Refusal("key_t1_zero")
        if addr.address(first["scheme"], first["key"]) != sender:
            raise Refusal("key_address_mismatch")
        carried = first["key"]
        rest = entries[1:]
    else:
        rest = entries
    if any(e["key"] is not None for e in rest):
        raise Refusal("key_not_allowed")
    return {"count": count, "entries": entries, "key": carried}


# -------------------------------------------------------- transaction layout

# (type_group, type) -> name (operations.md, registry)
REGISTRY = {
    (0, 0): "GENESIS_ISSUE",
    (1, 1): "SECOND_KEY_REGISTER",
    (1, 2): "VALIDATOR_REGISTER",
    (1, 6): "TRANSFER",
    (1, 7): "VALIDATOR_RESIGN",
    (2, 0): "BURN",
    (2, 2): "VOTE",
    (2, 3): "KEY_ROTATE",
    (2, 4): "VALIDATOR_UPDATE",
    (2, 5): "MULTISIG_REGISTER",
    (4, 0): "NAME_REGISTER",
    (4, 1): "NAME_CLAIM",
    (4, 2): "SHARE_DECLARE",
}

# Signatures that sit inside the body, outside NAME_CLAIM (transactions.md).
BODY_SIGNATURES = {
    "SECOND_KEY_REGISTER": 1,
    "KEY_ROTATE": 1,
    "VALIDATOR_UPDATE": 1,
    "VALIDATOR_REGISTER": 2,
}


def type_class(group, typ):
    """'ok', 'reserved_type' or 'unknown_type'."""
    if (group, typ) in REGISTRY:
        return "ok"
    if (group, typ) == (0, 1) or (group == 3 and typ <= 12) or group >= 5:
        return "reserved_type"
    return "unknown_type"


def _body_transfer(buf, pos, hdr):
    r = Reader(buf, pos)
    if r.take(32) != ROOT_ASSET:
        raise Refusal("asset_not_accepted")
    n = r.u16()
    if not 1 <= n <= 256:
        raise Refusal("count_out_of_range")
    lines = []
    for _ in range(n):
        amount = r.u128()
        if amount == 0:
            raise Refusal("amount_zero")
        lines.append((amount, r.take(32)))
    total = sum(a for a, _ in lines) + hdr["fee"]
    if total > U128_MAX:
        raise Refusal("amount_overflow")
    return r.pos, {"lines": lines, "moves": sum(a for a, _ in lines)}


def _body_burn(buf, pos, hdr):
    r = Reader(buf, pos)
    if r.take(32) != ROOT_ASSET:
        raise Refusal("asset_not_accepted")
    amount = r.u128()
    if amount == 0:
        raise Refusal("amount_zero")
    return r.pos, {"amount": amount, "moves": amount}


def _body_genesis_issue(buf, pos, hdr):
    r = Reader(buf, pos)
    if r.take(32) != ROOT_ASSET:
        raise Refusal("asset_not_accepted")
    n = r.u32()
    limit = (hdr.get("max_tx_bytes", MAX_TX_BYTES) - 101) // 48
    if not 1 <= n <= limit:
        raise Refusal("count_out_of_range")
    lines = []
    previous = None
    for _ in range(n):
        recipient = r.take(32)
        if previous is not None and recipient <= previous:
            raise Refusal("not_increasing")
        previous = recipient
        amount = r.u128()
        if amount == 0:
            raise Refusal("amount_zero")
        lines.append((recipient, amount))
    return r.pos, {"lines": lines}


def _body_name_register(buf, pos, hdr):
    r = Reader(buf, pos)
    name = read_name(r)
    return r.pos, {"name": name}


PROOF_LEN = SIG_LEN


def _read_proof(r):
    """u16 proof_len || proof (operations.md, section 1): bad_signature_length."""
    n = r.u16()
    if n != PROOF_LEN:
        raise Refusal("bad_signature_length")
    return r.take(n)


def _role_byte(r, expected):
    """A slot's or an update's role byte: 4 is retired_role, 5 and above unknown_role, any other
    value that is not `expected` role_mismatch (operations.md, 7.3 and 7.9)."""
    role = r.u8()
    if role == 4:
        raise Refusal("retired_role")
    if role >= 5:
        raise Refusal("unknown_role")
    if role != expected:
        raise Refusal("role_mismatch")
    return role


def _body_second_key_register(buf, pos, hdr):
    r = Reader(buf, pos)
    scheme, key = read_public_key(r)
    _read_proof(r)
    return r.pos, {"key": key}


def _body_validator_register(buf, pos, hdr):
    r = Reader(buf, pos)
    name_len = r.u8()
    if name_len > 20:
        raise Refusal("bad_name")
    name = r.take(name_len)
    if any(not 0x61 <= c <= 0x7A for c in name):
        raise Refusal("bad_name")
    keys = []
    for expected in (2, 3):
        _role_byte(r, expected)
        keys.append(read_public_key(r)[1])
        _read_proof(r)
    return r.pos, {"name": name.decode("ascii"), "consensus_key": keys[0], "node_key": keys[1]}


def _body_vote(buf, pos, hdr):
    r = Reader(buf, pos)
    n = r.u8()
    if n == 0:
        return r.pos, {"entries": []}
    if not VOTE_MIN <= n <= VOTE_MAX:
        raise Refusal("count_out_of_range")
    entries, previous, total = [], None, 0
    for _ in range(n):
        name = read_name(r)
        bp = r.u16()
        if not 1 <= bp <= VOTE_MAX_BP:
            raise Refusal("vote_share_range")
        if previous is not None and not name.encode("ascii") > previous:
            raise Refusal("not_increasing")
        previous = name.encode("ascii")
        total += bp
        entries.append((name, bp))
    if r.pos - pos > VOTE_MAX_BYTES:
        raise Refusal("vote_too_large")
    if total != 10000:
        raise Refusal("vote_sum")
    return r.pos, {"entries": entries}


def _body_key_rotate(buf, pos, hdr):
    r = Reader(buf, pos)
    target = r.u8()
    if target > 1:
        raise Refusal("bad_flag")
    scheme, key = read_public_key(r)
    _read_proof(r)
    return r.pos, {"target": target, "key": key}


def _body_validator_update(buf, pos, hdr):
    r = Reader(buf, pos)
    role = r.u8()
    if role == 4:
        raise Refusal("retired_role")
    if role >= 5:
        raise Refusal("unknown_role")
    if role < 2:
        raise Refusal("role_mismatch")
    scheme, key = read_public_key(r)
    _read_proof(r)
    return r.pos, {"role": role, "key": key}


def _body_multisig_register(buf, pos, hdr):
    r = Reader(buf, pos)
    threshold = r.u8()
    count = r.u8()
    if not 2 <= count <= hdr.get("max_keys", MULTISIG_MAX_KEYS):
        raise Refusal("count_out_of_range")
    if not 1 <= threshold <= count:
        raise Refusal("threshold_range")
    keys, ids = [], set()
    for _ in range(count):
        scheme, key = read_public_key(r)
        kid = addr.key_id(scheme, key)
        if kid in ids:
            raise Refusal("duplicate_member")
        ids.add(kid)
        keys.append(key)
    return r.pos, {"threshold": threshold, "keys": keys}


def _body_name_claim(buf, pos, hdr):
    r = Reader(buf, pos)
    name = read_name(r)
    holder = r.take(32)
    holder_nonce = r.u64()
    expiry = r.u32()
    # the authorization: a witness whose entries carry no key, one to five of them
    max_keys = hdr.get("max_keys", MAX_WITNESS_ENTRIES)
    count = r.u8()
    if count == 0:
        raise Refusal("witness_count_zero")
    if count > max_keys:
        raise Refusal("witness_count_high")
    previous = None
    carries_key = False
    for _ in range(count):
        if r.u8() != SCHEME:
            raise Refusal("bad_scheme")
        member = r.u8()
        if member >= max_keys:
            raise Refusal("member_out_of_range")
        if previous is not None and member <= previous:
            raise Refusal("member_order")
        previous = member
        key_len = r.u16()
        if key_len not in (0, KEY_LEN):
            raise Refusal("bad_key_length")
        has_key = bool(key_len)
        if key_len:
            r.take(key_len)
        carries_key = carries_key or has_key
        if r.u16() != SIG_LEN:
            raise Refusal("bad_signature_length")
        r.take(SIG_LEN)
    if carries_key:
        raise Refusal("key_not_allowed")
    return r.pos, {"name": name, "holder": holder, "holder_nonce": holder_nonce, "expiry": expiry,
                   "authorization_entries": count, "signatures": count}


def _body_share_declare(buf, pos, hdr):
    r = Reader(buf, pos)
    bp = r.u16()
    if bp > 10000:
        raise Refusal("share_range")
    days = r.u8()
    if days not in (1, 7):
        raise Refusal("bad_flag")
    payout = r.take(32)
    return r.pos, {"share_bp": bp, "days": days, "payout": payout}


def _body_validator_resign(buf, pos, hdr):
    r = Reader(buf, pos)
    kind = r.u8()
    if kind > 2:
        raise Refusal("bad_flag")
    return r.pos, {"kind": kind}


VOTE_MIN, VOTE_MAX, VOTE_MAX_BP, VOTE_MAX_BYTES = 20, 53, 500, 1280
MULTISIG_MAX_KEYS = 5

body_readers = {
    "TRANSFER": _body_transfer,
    "BURN": _body_burn,
    "GENESIS_ISSUE": _body_genesis_issue,
    "NAME_REGISTER": _body_name_register,
    "SECOND_KEY_REGISTER": _body_second_key_register,
    "VALIDATOR_REGISTER": _body_validator_register,
    "VOTE": _body_vote,
    "KEY_ROTATE": _body_key_rotate,
    "VALIDATOR_UPDATE": _body_validator_update,
    "MULTISIG_REGISTER": _body_multisig_register,
    "NAME_CLAIM": _body_name_claim,
    "SHARE_DECLARE": _body_share_declare,
    "VALIDATOR_RESIGN": _body_validator_resign,
}


class Tx:
    """A decoded transaction."""

    def __init__(self):
        self.u = b""
        self.w = b""
        self.t = b""
        self.txid = b""


def txid(u_bytes):
    return tags.th(tags.TX_ID, u_bytes)


def encode_unsigned(group, typ, nonce, sender, fee, memo, body, fmt=1):
    if len(sender) != 32:
        raise Refusal("bad_length", "sender")
    return (u8(fmt) + u32(group) + u16(typ) + u64(nonce) + bytes(sender)
            + u128(fee) + encode_memo(memo) + bytes(body))


def encode_transfer_body(lines, asset_id=ROOT_ASSET):
    out = bytes(asset_id) + u16(len(lines))
    for amount, recipient in lines:
        out += u128(amount) + bytes(recipient)
    return out


def encode_burn_body(amount, asset_id=ROOT_ASSET):
    return bytes(asset_id) + u128(amount)


def encode_genesis_issue_body(lines, asset_id=ROOT_ASSET):
    out = bytes(asset_id) + u32(len(lines))
    for recipient, amount in lines:
        out += bytes(recipient) + u128(amount)
    return out


def decode_tx(buf, listed_formats=(1,), max_tx_bytes=MAX_TX_BYTES, max_keys=MAX_WITNESS_ENTRIES):
    """Decode T = U || W in byte order; the first refusal wins.

    Returns a Tx with: format, group, type, op, nonce, sender, fee, memo, body
    (info dict), witness (dict), u, w, t, txid, signatures (the count `w` of the
    fee floor).
    """
    buf = bytes(buf)
    if len(buf) > max_tx_bytes:
        raise Refusal("tx_too_large")
    r = Reader(buf)
    fmt = r.u8()
    if fmt not in listed_formats:
        raise Refusal("format_unlisted")
    group = r.u32()
    typ = r.u16()
    cls = type_class(group, typ)
    if cls != "ok":
        raise Refusal(cls)
    op = REGISTRY[(group, typ)]
    issuance = op == "GENESIS_ISSUE"
    nonce = r.u64()
    if issuance:
        if nonce != 0:
            raise Refusal("nonce_zero_only")
    elif nonce == 0:
        raise Refusal("nonce_zero")
    sender = r.take(32)
    if issuance and any(sender):
        raise Refusal("sender_not_zero")
    fee = r.u128()
    if issuance and fee != 0:
        raise Refusal("fee_not_zero")
    memo_len = r.u8()
    if issuance and memo_len != 0:
        raise Refusal("memo_not_empty")
    memo_bytes = r.take(memo_len)
    try:
        memo = memo_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise Refusal("bad_utf8") from None
    hdr = {"fee": fee, "nonce": nonce, "sender": sender, "max_tx_bytes": max_tx_bytes,
           "max_keys": max_keys}
    reader = body_readers.get(op)
    if reader is None:
        raise NotImplementedError("no body reader for " + op)
    new_pos, info = reader(buf, r.pos, hdr)
    r.pos = new_pos
    u_end = r.pos
    wit = read_witness(r, nonce, sender, issuance, max_keys)
    if r.left():
        raise Refusal("trailing_bytes")
    t = Tx()
    t.fmt, t.group, t.type, t.op = fmt, group, typ, op
    t.nonce, t.sender, t.fee, t.memo = nonce, sender, fee, memo
    t.body, t.witness = info, wit
    t.u, t.w, t.t = buf[:u_end], buf[u_end:], buf
    t.txid = txid(t.u)
    t.signatures = wit["count"] + BODY_SIGNATURES.get(op, 0) + info.get("signatures", 0)
    return t


def reencode_check(tx):
    """Strict decoding: a decoded value re-encodes to the input bytes."""
    return tx.u + tx.w == tx.t


# ------------------------------------------------------------ signing messages

def tx_signing_message(txid_bytes, chain_id, context):
    return tags.sm(tags.SIGN_TX, chain_id, context, txid_bytes)


def block_signing_message(block_id_bytes, chain_id, context):
    return tags.sm(tags.SIGN_BLOCK, chain_id, context, block_id_bytes)


def message_digest(text):
    """Off-chain message digest: plain SHA-256 of the UTF-8 text (untagged)."""
    return tags.sha256(text.encode("utf-8") if isinstance(text, str) else bytes(text))


def message_signing_message(text, chain_id, context):
    return tags.sm(tags.SIGN_MESSAGE, chain_id, context, message_digest(text))


def pop_body(role, account, nonce, key_scheme, key):
    """u8 role || [32] account || u64 nonce || u8 key_scheme || key bytes."""
    try:
        addr.check_role(role)
    except addr.AddressError as e:
        raise Refusal(e.code) from None
    return u8(role) + bytes(account) + u64(nonce) + u8(key_scheme) + bytes(key)


def pop_digest(role, account, nonce, key_scheme, key):
    return tags.th(tags.POP_BODY, pop_body(role, account, nonce, key_scheme, key))


def pop_signing_message(role, account, nonce, key_scheme, key, chain_id, context):
    return tags.sm(tags.SIGN_POP, chain_id, context,
                   pop_digest(role, account, nonce, key_scheme, key))


def name_transfer_digest(name, holder, recipient, holder_nonce, expiry):
    pre = encode_name(name) + bytes(holder) + bytes(recipient) + u64(holder_nonce) + u32(expiry)
    return tags.th(tags.NAME_TRANSFER, pre)


def name_transfer_signing_message(name, holder, recipient, holder_nonce, expiry,
                                  chain_id, context):
    return tags.sm(tags.SIGN_NAME_TRANSFER, chain_id, context,
                   name_transfer_digest(name, holder, recipient, holder_nonce, expiry))


def ceremony_preimage(chain_id, network_name, epoch, nonce):
    name = network_name.encode("ascii")
    if not 1 <= len(name) <= 255:
        raise Refusal("bad_length", "network name")
    if len(nonce) != 32:
        raise Refusal("bad_length", "ceremony nonce")
    if not 0 <= epoch < 1 << 32:
        raise Refusal("bad_epoch")
    return u64(chain_id) + u8(len(name)) + name + u32(epoch) + bytes(nonce)


def ceremony_id(chain_id, network_name, epoch, nonce):
    return tags.th(tags.GENESIS_CEREMONY,
                   ceremony_preimage(chain_id, network_name, epoch, nonce))


# ----------------------------------------------------------------- fee floor

def fee_floor(length, signatures, addon_bytes, min_fee, allowance=WITNESS_ALLOWANCE):
    """(addonBytes + ceil(max(len - allowance * w, 0) / 2)) * minFee, checked u128."""
    reduced = max(length - allowance * signatures, 0)
    half = (reduced + 1) // 2
    units = addon_bytes + half
    total = units * min_fee
    if units > U128_MAX or total > U128_MAX:
        raise Refusal("amount_overflow")
    return total


def fee_units(length, signatures, addon_bytes, allowance=WITNESS_ALLOWANCE):
    return addon_bytes + (max(length - allowance * signatures, 0) + 1) // 2


# --------------------------------------------------------------- block header

HEADER_FIELDS = (
    "header_version", "timestamp", "height", "previous_block",
    "number_of_transactions", "total_fee", "reward", "payload_length",
    "payload_root", "witness_root", "economics_hash", "producer",
    "max_height_previously_forged", "max_height_prevoted", "validator_set_hash",
)


def encode_header(h):
    """Unsigned header v1: 249 bytes."""
    out = (u8(h["header_version"]) + u32(h["timestamp"]) + u32(h["height"])
           + bytes(h["previous_block"]) + u32(h["number_of_transactions"])
           + u128(h["total_fee"]) + u128(h["reward"]) + u32(h["payload_length"])
           + bytes(h["payload_root"]) + bytes(h["witness_root"])
           + bytes(h["economics_hash"]) + bytes(h["producer"])
           + u32(h["max_height_previously_forged"]) + u32(h["max_height_prevoted"])
           + bytes(h["validator_set_hash"]))
    for name in ("previous_block", "payload_root", "witness_root", "economics_hash",
                 "producer"):
        if len(h[name]) != 32:
            raise Refusal("bad_length", name)
    return out


def read_header(r, listed_versions=(1,), finality_on=False):
    ver = r.u8()
    if ver not in listed_versions or ver != 1:
        raise Refusal("header_version_unlisted")
    h = {"header_version": ver}
    h["timestamp"] = r.u32()
    h["height"] = r.u32()
    h["previous_block"] = r.take(32)
    h["number_of_transactions"] = r.u32()
    h["total_fee"] = r.u128()
    h["reward"] = r.u128()
    h["payload_length"] = r.u32()
    h["payload_root"] = r.take(32)
    h["witness_root"] = r.take(32)
    h["economics_hash"] = r.take(32)
    h["producer"] = r.take(32)
    h["max_height_previously_forged"] = r.u32()
    h["max_height_prevoted"] = r.u32()
    h["validator_set_hash"] = r.take(32)
    if not finality_on:
        if (h["max_height_previously_forged"] or h["max_height_prevoted"]
                or any(h["validator_set_hash"])):
            raise Refusal("reserved_field_nonzero")
    return h


def block_id(header_bytes):
    return tags.th(tags.BLOCK_ID, header_bytes)


def encode_block_witness(signature=None):
    """Genesis form (no signature) is 00 00 00; otherwise 02 || u16 3309 || sig."""
    if signature is None:
        return GENESIS_BLOCK_WITNESS
    return u8(SCHEME) + u16(len(signature)) + bytes(signature)


def read_block_witness(r, height):
    if height == 1:
        if r.take(3) != GENESIS_BLOCK_WITNESS:
            raise Refusal("bad_block_witness")
        return None
    scheme = r.u8()
    if scheme != SCHEME:
        raise Refusal("bad_scheme")
    n = r.u16()
    if n != SIG_LEN:
        raise Refusal("bad_signature_length")
    return r.take(n)


def decode_block(buf, listed_versions=(1,), finality_on=False):
    """Header, block witness, the n lengths (u32 each), then the n transactions T.

    Returns dict(header, header_bytes, block_id, witness, frames). The frames
    are raw T byte strings; call decode_tx on each to read them.
    """
    r = Reader(buf)
    start = r.pos
    h = read_header(r, listed_versions, finality_on)
    header_bytes = r.buf[start:r.pos]
    sig = read_block_witness(r, h["height"])
    count = h["number_of_transactions"]
    # every length is read before any transaction
    lengths_bytes = Reader(r.take(count * 4))
    frames = []
    for _ in range(count):
        frames.append(r.take(lengths_bytes.u32()))
    if r.left():
        raise Refusal("trailing_bytes")
    return {"header": h, "header_bytes": header_bytes,
            "block_id": block_id(header_bytes), "signature": sig, "frames": frames}


def encode_block(header_fields, frames, signature=None):
    out = encode_header(header_fields) + encode_block_witness(signature)
    for t in frames:
        out += u32(len(t))
    for t in frames:
        out += bytes(t)
    return out


def check_body(h, txs, max_transactions=MAX_TRANSACTIONS, max_payload=MAX_PAYLOAD):
    """Row 6 of the block validity table, in the order of blocks.md.

    txs is a list of Tx (decode_tx results) in block order.
    """
    if h["payload_length"] != sum(len(t.t) for t in txs):
        raise Refusal("payload_length_mismatch")
    if h["height"] > 1:
        if len(txs) > max_transactions:
            raise Refusal("too_many_transactions")
        if h["payload_length"] > max_payload:
            raise Refusal("payload_too_large")
    total = sum(t.fee for t in txs)
    if total > U128_MAX:
        raise Refusal("amount_overflow")
    if h["total_fee"] != total:
        raise Refusal("total_fee_mismatch")
    if h["payload_root"] != merkle.payload_root([t.txid for t in txs]):
        raise Refusal("payload_root_mismatch")
    if h["witness_root"] != merkle.witness_root([t.w for t in txs]):
        raise Refusal("witness_root_mismatch")
