"""Rules model of the IceRoot protocol, written from docs/spec only.

Standard library only.  The model keeps the state the specification describes (state.md), applies
transactions (operations.md, transactions.md, names.md, votes.md, fees.md) and blocks (blocks.md,
economics.md), and produces the canonical state digest CSD-2 (state.md).

ML-DSA is out of reach of this file.  Signatures and proofs are checked by a pluggable verifier
(default: accept) and a transaction that carries no signature bytes is given a stand-in signature of
the right length, so that sizes, ids and roots can be computed.  A stand-in is not a signature: it
verifies under nothing and is never shown as one.  Signature fixture files supply real ones.

Layout of this file
    1. primitives: integers, tagged hashes, Merkle trees, keys, addresses
    2. the transaction codec (encode U and W, decode T)
    3. configuration (the milestone values) and the state records
    4. the rules: transactions, rounds, blocks
    5. the canonical state digest CSD-2

The specification section that a function implements is named in its docstring.
"""

from __future__ import annotations

import copy
import hashlib
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple

from . import finality as FIN

# ======================================================================================
# 1. Primitives
# ======================================================================================

U32_MAX = 2**32 - 1
U64_MAX = 2**64 - 1
U128_MAX = 2**128 - 1

SCHEME_MLDSA65 = 2
KEY_LEN = 1952
SIG_LEN = 3309
KEY_FIELD_LEN = 1 + 2 + KEY_LEN  # u8 scheme || u16 len || key
PROOF_FIELD_LEN = 2 + SIG_LEN  # u16 len || signature
ROOT = bytes(32)  # asset id of ROOT
ZERO32 = bytes(32)
SUPPLY = 10**26  # the genesis supply, 100,000,000 ROOT of 10^18 base units

# Hash tags (README.md, the tag registry)
T_ADDRESS = "heartwood/address/v1"
T_KEY_ID = "heartwood/key-id/v1"
T_NODE_ID = "heartwood/node-id/v1"
T_TX_ID = "heartwood/tx-id/v1"
T_WITNESS_LEAF = "heartwood/witness-leaf/v1"
T_MERKLE_LEAF = "heartwood/merkle/leaf/v1"
T_MERKLE_NODE = "heartwood/merkle/node/v1"
T_BLOCK_ID = "heartwood/block-id/v1"
T_ECONOMICS = "heartwood/economics/v1"
T_POP_BODY = "heartwood/pop-body/v1"
T_NAME_TRANSFER = "heartwood/name-transfer/v1"
T_CEREMONY = "heartwood/genesis-ceremony/v1"
T_CSD_SECTION = "heartwood/csd2/section/v1"
T_CSD_HEIGHT = "heartwood/csd2/height/v1"
T_CSD_CHAIN = "heartwood/csd2/chain/v1"
# Signing tags
S_TX = "heartwood/sign/tx/v1"
S_BLOCK = "heartwood/sign/block/v1"
S_POP = "heartwood/sign/pop/v1"
S_MESSAGE = "heartwood/sign/message/v1"
S_NAME_TRANSFER = "heartwood/sign/name-transfer/v1"


class Refusal(Exception):
    """A typed refusal.  `code` is the stable lowercase code of the specification."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(code if not detail else f"{code}: {detail}")
        self.code = code
        self.detail = detail


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def u8(n: int) -> bytes:
    return n.to_bytes(1, "little")


def u16(n: int) -> bytes:
    return n.to_bytes(2, "little")


def u32(n: int) -> bytes:
    return n.to_bytes(4, "little")


def u64(n: int) -> bytes:
    return n.to_bytes(8, "little")


def u128(n: int) -> bytes:
    return n.to_bytes(16, "little")


def th(tag: str, data: bytes) -> bytes:
    """TH(tag, x) = SHA-256( u8(len(tag)) || tag || x )  (README.md, Hashes)."""
    t = tag.encode("ascii")
    assert len(t) <= 64
    return sha256(u8(len(t)) + t + data)


def sm(tag: str, chain_id: int, context: bytes, digest: bytes) -> bytes:
    """SM(tag, d) = u8(len(tag)) || tag || u64 chain_id || [32] context || [32] d (README.md)."""
    t = tag.encode("ascii")
    assert len(context) == 32 and len(digest) == 32
    return u8(len(t)) + t + u64(chain_id) + context + digest


def checked(n: int) -> int:
    """Checked 128-bit arithmetic: a value outside 0..2^128-1 is amount_overflow."""
    if n < 0 or n > U128_MAX:
        raise Refusal("amount_overflow")
    return n


def mul_div(a: int, b: int, d: int) -> int:
    """floor(a * b / d); Python integers are unbounded, which stands for the 256-bit product."""
    return (a * b) // d


def stream(seed: bytes, n: int) -> bytes:
    """First n bytes of SHA-256(seed || u32(0)) || SHA-256(seed || u32(1)) || ... (primitives.md)."""
    out = b""
    i = 0
    while len(out) < n:
        out += sha256(seed + u32(i))
        i += 1
    return out[:n]


def example_key(label: str) -> bytes:
    """The example key for a label (primitives.md, Example keys).  Not a signing key."""
    return stream(b"spec-example/key/" + label.encode("ascii"), KEY_LEN)


def standin_signature(message: bytes) -> bytes:
    """A 3,309-byte placeholder for a signature over `message`.  NOT a signature."""
    return stream(b"idref/standin-signature/" + message, SIG_LEN)


def key_id(key: bytes, scheme: int = SCHEME_MLDSA65) -> bytes:
    """Identity of a key for uniqueness checks (primitives.md, Key identity)."""
    return th(T_KEY_ID, u8(scheme) + key)


def address_of(key: bytes, scheme: int = SCHEME_MLDSA65) -> bytes:
    """address = TH("heartwood/address/v1", u8 scheme || public key bytes)  (primitives.md)."""
    return th(T_ADDRESS, u8(scheme) + key)


def node_id(key: bytes, scheme: int = SCHEME_MLDSA65) -> bytes:
    return th(T_NODE_ID, u8(scheme) + key)


def leaf_hash(x: bytes) -> bytes:
    return th(T_MERKLE_LEAF, x)


def node_hash(left: bytes, right: bytes) -> bytes:
    return th(T_MERKLE_NODE, left + right)


def merkle_root(items: List[bytes]) -> bytes:
    """Merkle tree in the shape of RFC 6962 with tagged hashing (blocks.md, Roots)."""
    n = len(items)
    if n == 0:
        return leaf_hash(b"")
    if n == 1:
        return leaf_hash(items[0])
    k = 1
    while k * 2 < n:
        k *= 2  # the largest power of two strictly below n
    return node_hash(merkle_root(items[:k]), merkle_root(items[k:]))


def check_public_key(key: bytes) -> None:
    """Public key checks of primitives.md: length, then the weak-key rule on bytes 32..1951."""
    if len(key) != KEY_LEN:
        raise Refusal("bad_key_length")
    if not any(key[32:]):
        raise Refusal("key_t1_zero")


def check_name_syntax(name: bytes, allow_empty: bool = False) -> None:
    """1 to 20 bytes, each a..z (primitives.md, Name)."""
    if len(name) == 0 and allow_empty:
        return
    if not 1 <= len(name) <= 20 or any(not 0x61 <= b <= 0x7A for b in name):
        raise Refusal("bad_name")


def ceremony_id(chain_id: int, network_name: str, epoch: int, nonce: bytes) -> bytes:
    """genesis.md, The ceremony id."""
    nm = network_name.encode("ascii")
    if not 1 <= len(nm) <= 255 or len(nonce) != 32 or not 0 <= epoch <= U32_MAX:
        raise ValueError("ceremony id inputs out of range")
    return th(T_CEREMONY, u64(chain_id) + u8(len(nm)) + nm + u32(epoch) + nonce)


# ======================================================================================
# 2. The transaction codec  (transactions.md, operations.md, primitives.md)
# ======================================================================================

# (type_group, type) pairs of operations.md section 2
GENESIS_ISSUE = (0, 0)
EVIDENCE = (0, 1)  # active from the lift of a network that enforces finality; not carried here (NotModelled there)
SECOND_KEY_REGISTER = (1, 1)
VALIDATOR_REGISTER = (1, 2)
TRANSFER = (1, 6)
VALIDATOR_RESIGN = (1, 7)
BURN = (2, 0)
VOTE = (2, 2)
KEY_ROTATE = (2, 3)
VALIDATOR_UPDATE = (2, 4)
MULTISIG_REGISTER = (2, 5)
NAME_REGISTER = (4, 0)
NAME_CLAIM = (4, 1)
SHARE_DECLARE = (4, 2)

TYPE_NAMES = {
    GENESIS_ISSUE: "GENESIS_ISSUE",
    EVIDENCE: "EVIDENCE",
    SECOND_KEY_REGISTER: "SECOND_KEY_REGISTER",
    VALIDATOR_REGISTER: "VALIDATOR_REGISTER",
    TRANSFER: "TRANSFER",
    VALIDATOR_RESIGN: "VALIDATOR_RESIGN",
    BURN: "BURN",
    VOTE: "VOTE",
    KEY_ROTATE: "KEY_ROTATE",
    VALIDATOR_UPDATE: "VALIDATOR_UPDATE",
    MULTISIG_REGISTER: "MULTISIG_REGISTER",
    NAME_REGISTER: "NAME_REGISTER",
    NAME_CLAIM: "NAME_CLAIM",
    SHARE_DECLARE: "SHARE_DECLARE",
}

# The types a network of this model takes: the registry without EVIDENCE. operations.md section 2 makes
# EVIDENCE active from the lift of a network that enforces finality; this model does not carry the
# operation (its verification and its penalties are tools/finality-ref's): on such a network the model
# stops on one (finality.NotModelled); on any other network it reads the pair as reserved.
NETWORK_TYPE_NAMES = {k: n for k, n in TYPE_NAMES.items() if k != EVIDENCE}

# roles (primitives.md, Key roles)
ROLE_ACCOUNT, ROLE_SECOND, ROLE_CONSENSUS, ROLE_NODE = 0, 1, 2, 3
# key index membership codes (state.md, Key index)
M_ACCOUNT, M_SECOND, M_CONSENSUS, M_NODE, M_MEMBER, M_PROVEN = 0, 1, 2, 3, 6, 7
ACCOUNT_SIDE = {M_ACCOUNT, M_SECOND, M_MEMBER, M_PROVEN}
SERVER_SIDE = {M_CONSENSUS, M_NODE}


@dataclass
class Entry:
    """One entry of a witness: the signer's member index, the carried key (first entry of a
    nonce-1 transaction only) and the signature bytes (None: a stand-in is used)."""

    member: int
    key: Optional[bytes] = None
    sig: Optional[bytes] = None


@dataclass
class Tx:
    """A decoded transaction.  `body` holds the fields of the operation, by name:

    GENESIS_ISSUE        asset, lines [(recipient, amount)]
    SECOND_KEY_REGISTER  key, proof
    VALIDATOR_REGISTER   name (bytes, may be empty), consensus_key, consensus_proof, node_key,
                         node_proof; optional roles (first, second) for the slot bytes
    TRANSFER             asset, lines [(amount, recipient)]
    VALIDATOR_RESIGN     kind
    BURN                 asset, amount
    VOTE                 entries [(name, basis_points)]
    KEY_ROTATE           target, key, proof
    VALIDATOR_UPDATE     role, key, proof
    MULTISIG_REGISTER    threshold, keys [key]
    NAME_REGISTER        name
    NAME_CLAIM           name, holder, holder_nonce, expiry, authorization [Entry]
    SHARE_DECLARE        share_bp, days, payout
    A proof of None is replaced by a stand-in when the transaction is encoded.
    """

    group: int
    typ: int
    nonce: int
    sender: bytes
    fee: int
    body: dict
    memo: bytes = b""
    witness: List[Entry] = field(default_factory=list)
    fmt: int = 1

    @property
    def kind(self) -> Tuple[int, int]:
        return (self.group, self.typ)


def _pk(key: bytes) -> bytes:
    return u8(SCHEME_MLDSA65) + u16(len(key)) + key


def _proof(sig: Optional[bytes], label: bytes) -> bytes:
    s = standin_signature(label) if sig is None else sig
    return u16(len(s)) + s


def encode_body(tx: Tx, ctx: Optional["SigContext"] = None) -> bytes:
    """The body bytes of the operation (operations.md, section 7).  A missing proof is filled
    with a stand-in (or zeros when `ctx` is None: the length is the same)."""
    k, b = tx.kind, tx.body

    def proof(sig, role, key):
        if sig is not None:
            return u16(len(sig)) + sig
        if ctx is None:
            return u16(SIG_LEN) + bytes(SIG_LEN)
        return _proof(None, ctx.pop_message(role, tx.sender, tx.nonce, key))

    if k == GENESIS_ISSUE:
        out = b["asset"] + u32(len(b["lines"]))
        for rec, amt in b["lines"]:
            out += rec + u128(amt)
        return out
    if k == SECOND_KEY_REGISTER:
        return _pk(b["key"]) + proof(b.get("proof"), ROLE_SECOND, b["key"])
    if k == VALIDATOR_REGISTER:
        r1, r2 = b.get("roles", (ROLE_CONSENSUS, ROLE_NODE))
        return (
            u8(len(b["name"]))
            + b["name"]
            + u8(r1)
            + _pk(b["consensus_key"])
            + proof(b.get("consensus_proof"), r1, b["consensus_key"])
            + u8(r2)
            + _pk(b["node_key"])
            + proof(b.get("node_proof"), r2, b["node_key"])
        )
    if k == TRANSFER:
        out = b["asset"] + u16(len(b["lines"]))
        for amt, rec in b["lines"]:
            out += u128(amt) + rec
        return out
    if k == VALIDATOR_RESIGN:
        return u8(b["kind"])
    if k == BURN:
        return b["asset"] + u128(b["amount"])
    if k == VOTE:
        out = u8(len(b["entries"]))
        for name, bp in b["entries"]:
            out += u8(len(name)) + name + u16(bp)
        return out
    if k == KEY_ROTATE:
        return u8(b["target"]) + _pk(b["key"]) + proof(b.get("proof"), b["target"], b["key"])
    if k == VALIDATOR_UPDATE:
        return u8(b["role"]) + _pk(b["key"]) + proof(b.get("proof"), b["role"], b["key"])
    if k == MULTISIG_REGISTER:
        return u8(b["threshold"]) + u8(len(b["keys"])) + b"".join(_pk(x) for x in b["keys"])
    if k == NAME_REGISTER:
        return u8(len(b["name"])) + b["name"]
    if k == SHARE_DECLARE:
        return u16(b["share_bp"]) + u8(b["days"]) + b["payout"]
    if k == NAME_CLAIM:
        out = u8(len(b["name"])) + b["name"] + b["holder"] + u64(b["holder_nonce"]) + u32(b["expiry"])
        auth = b["authorization"]
        msg = None
        if ctx is not None:
            msg = ctx.name_transfer_message(b["name"], b["holder"], tx.sender, b["holder_nonce"], b["expiry"])
        out += u8(len(auth))
        for e in auth:
            sig = e.sig if e.sig is not None else (standin_signature(msg + u8(e.member)) if msg else bytes(SIG_LEN))
            out += u8(SCHEME_MLDSA65) + u8(e.member) + u16(0) + u16(len(sig)) + sig
        return out
    raise Refusal("unknown_type")


def encode_u(tx: Tx, ctx: Optional["SigContext"] = None) -> bytes:
    """The unsigned bytes U (transactions.md, Layout of U)."""
    return (
        u8(tx.fmt)
        + u32(tx.group)
        + u16(tx.typ)
        + u64(tx.nonce)
        + tx.sender
        + u128(tx.fee)
        + u8(len(tx.memo))
        + tx.memo
        + encode_body(tx, ctx)
    )


def txid_of(u_bytes: bytes) -> bytes:
    return th(T_TX_ID, u_bytes)


def encode_w(tx: Tx, ctx: Optional["SigContext"], txid: bytes) -> bytes:
    """The witness W (primitives.md, Witness).  The genesis issuance has the single byte 00."""
    if tx.kind == GENESIS_ISSUE:
        return b"\x00"
    out = u8(len(tx.witness))
    for e in tx.witness:
        key = e.key or b""
        if e.sig is not None:
            sig = e.sig
        elif ctx is None:
            sig = bytes(SIG_LEN)
        else:
            sig = standin_signature(ctx.tx_message(txid) + u8(e.member))
        out += u8(SCHEME_MLDSA65) + u8(e.member) + u16(len(key)) + key + u16(len(sig)) + sig
    return out


def encode_t(tx: Tx, ctx: Optional["SigContext"] = None) -> bytes:
    u = encode_u(tx, ctx)
    return u + encode_w(tx, ctx, txid_of(u))


def tx_length(tx: Tx) -> int:
    """len(T), computed from the structure."""
    return len(encode_t(tx, None))


def signature_count(tx: Tx) -> int:
    """w of fees.md section 2: witness entries, proofs of possession, authorization entries."""
    k = tx.kind
    if k == GENESIS_ISSUE:
        return 0
    w = len(tx.witness)
    if k in (SECOND_KEY_REGISTER, KEY_ROTATE, VALIDATOR_UPDATE):
        w += 1
    elif k == VALIDATOR_REGISTER:
        w += 2
    elif k == NAME_CLAIM:
        w += len(tx.body["authorization"])
    return w


@dataclass
class SigContext:
    """The signing context of a network: chain id and the 32-byte context (the genesis hash above
    height 1, the ceremony id inside the genesis block).  Builds the messages a signer would sign."""

    chain_id: int
    context: bytes

    def tx_message(self, txid: bytes) -> bytes:
        return sm(S_TX, self.chain_id, self.context, txid)

    def pop_digest(self, role: int, account: bytes, nonce: int, key: bytes) -> bytes:
        return th(T_POP_BODY, u8(role) + account + u64(nonce) + u8(SCHEME_MLDSA65) + key)

    def pop_message(self, role: int, account: bytes, nonce: int, key: bytes) -> bytes:
        return sm(S_POP, self.chain_id, self.context, self.pop_digest(role, account, nonce, key))

    def name_transfer_digest(self, name: bytes, holder: bytes, recipient: bytes, hnonce: int, expiry: int) -> bytes:
        return th(T_NAME_TRANSFER, u8(len(name)) + name + holder + recipient + u64(hnonce) + u32(expiry))

    def name_transfer_message(self, name, holder, recipient, hnonce, expiry) -> bytes:
        return sm(S_NAME_TRANSFER, self.chain_id, self.context,
                  self.name_transfer_digest(name, holder, recipient, hnonce, expiry))

    def block_message(self, block_id: bytes) -> bytes:
        return sm(S_BLOCK, self.chain_id, self.context, block_id)


# ---- decoding ------------------------------------------------------------------------------


class Reader:
    """Strict reader: every read of missing bytes is `truncated`."""

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise Refusal("truncated")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def int(self, n: int) -> int:
        return int.from_bytes(self.take(n), "little")

    def left(self) -> int:
        return len(self.data) - self.pos


def _read_pk(r: Reader) -> bytes:
    if r.int(1) != SCHEME_MLDSA65:
        raise Refusal("bad_scheme")
    if r.int(2) != KEY_LEN:
        raise Refusal("bad_key_length")
    key = r.take(KEY_LEN)
    if not any(key[32:]):
        raise Refusal("key_t1_zero")
    return key


def _read_proof(r: Reader) -> bytes:
    if r.int(2) != SIG_LEN:
        raise Refusal("bad_signature_length")
    return r.take(SIG_LEN)


def _read_name(r: Reader, allow_empty: bool = False) -> bytes:
    n = r.int(1)
    if n == 0 and allow_empty:
        return b""
    if not 1 <= n <= 20:
        raise Refusal("bad_name")
    name = r.take(n)
    if any(not 0x61 <= b <= 0x7A for b in name):
        raise Refusal("bad_name")
    return name


def _read_witness(r: Reader, allow_keys: bool, max_keys: int = 5) -> List[Entry]:
    count = r.int(1)
    if count == 0:
        raise Refusal("witness_count_zero")
    if count > max_keys:
        raise Refusal("witness_count_high")
    out: List[Entry] = []
    prev = -1
    for _ in range(count):
        if r.int(1) != SCHEME_MLDSA65:
            raise Refusal("bad_scheme")
        m = r.int(1)
        if m >= max_keys:
            raise Refusal("member_out_of_range")
        if m <= prev:
            raise Refusal("member_order")
        prev = m
        kl = r.int(2)
        if kl not in (0, KEY_LEN):
            raise Refusal("bad_key_length")
        key = r.take(kl) if kl else None
        if r.int(2) != SIG_LEN:
            raise Refusal("bad_signature_length")
        out.append(Entry(m, key, r.take(SIG_LEN)))
    return out


# operations.md, section 2: the pairs that are reserved (not yet active) and the four types
# a genesis block admits (section 8).
def reserved_pair(group: int, typ: int) -> bool:
    return (group, typ) == (0, 1) or (group == 3 and typ <= 12) or group >= 5


GENESIS_KINDS = frozenset({GENESIS_ISSUE, MULTISIG_REGISTER, NAME_REGISTER, VALIDATOR_REGISTER})


def decode_t(data: bytes, listed_formats=(1,), max_tx_bytes: int = 32768, genesis: bool = False,
             max_keys: int = 5) -> Tx:
    """Decode T = U || W in the order of transactions.md, Decoding order.  `genesis`: the transaction
    is read for the genesis block, where a known type outside the four is refused as soon as the pair
    is read (operations.md, section 8)."""
    if len(data) > max_tx_bytes:
        raise Refusal("tx_too_large")
    r = Reader(data)
    fmt = r.int(1)
    if fmt not in listed_formats:
        raise Refusal("format_unlisted")
    group, typ = r.int(4), r.int(2)
    kind = (group, typ)
    if kind not in TYPE_NAMES or kind == EVIDENCE:
        if reserved_pair(group, typ):
            raise Refusal("reserved_type")
        raise Refusal("unknown_type")
    if genesis and kind not in GENESIS_KINDS:
        # The same rule is applied to already decoded transactions by apply_genesis_block
        # (GROUP_ORDER); both must answer the same code for the same pair.
        raise Refusal("genesis_type_not_allowed")
    nonce = r.int(8)
    if kind == GENESIS_ISSUE:
        if nonce != 0:
            raise Refusal("nonce_zero_only")
    elif nonce == 0:
        raise Refusal("nonce_zero")
    sender = r.take(32)
    if kind == GENESIS_ISSUE and sender != ZERO32:
        raise Refusal("sender_not_zero")
    fee = r.int(16)
    if kind == GENESIS_ISSUE and fee != 0:
        raise Refusal("fee_not_zero")
    memo_len = r.int(1)
    if kind == GENESIS_ISSUE and memo_len != 0:
        raise Refusal("memo_not_empty")
    memo = r.take(memo_len)
    try:
        memo.decode("utf-8")
    except UnicodeDecodeError:
        raise Refusal("bad_utf8")
    body: dict = {}
    if kind == GENESIS_ISSUE:
        body["asset"] = r.take(32)
        if body["asset"] != ROOT:
            raise Refusal("asset_not_accepted")
        n = r.int(4)
        if not 1 <= n <= (32768 - 101) // 48:
            raise Refusal("count_out_of_range")
        lines = []
        prev = None
        for _ in range(n):
            rec = r.take(32)
            if prev is not None and rec <= prev:
                raise Refusal("not_increasing")
            prev = rec
            amt = r.int(16)
            if amt == 0:
                raise Refusal("amount_zero")
            lines.append((rec, amt))
        body["lines"] = lines
    elif kind == SECOND_KEY_REGISTER:
        body["key"] = _read_pk(r)
        body["proof"] = _read_proof(r)
    elif kind == VALIDATOR_REGISTER:
        body["name"] = _read_name(r, allow_empty=True)
        roles = []
        for want, key_name, proof_name in ((ROLE_CONSENSUS, "consensus_key", "consensus_proof"),
                                           (ROLE_NODE, "node_key", "node_proof")):
            role = r.int(1)
            if role == 4:
                raise Refusal("retired_role")
            if role >= 5:
                raise Refusal("unknown_role")
            if role != want:
                raise Refusal("role_mismatch")
            roles.append(role)
            body[key_name] = _read_pk(r)
            body[proof_name] = _read_proof(r)
    elif kind == TRANSFER:
        body["asset"] = r.take(32)
        if body["asset"] != ROOT:
            raise Refusal("asset_not_accepted")
        n = r.int(2)
        if not 1 <= n <= 256:
            raise Refusal("count_out_of_range")
        lines = []
        for _ in range(n):
            amt = r.int(16)
            if amt == 0:
                raise Refusal("amount_zero")
            lines.append((amt, r.take(32)))
        body["lines"] = lines
        checked(sum(a for a, _ in lines) + fee)
    elif kind == VALIDATOR_RESIGN:
        body["kind"] = r.int(1)
        if body["kind"] > 2:
            raise Refusal("bad_flag")
    elif kind == BURN:
        body["asset"] = r.take(32)
        if body["asset"] != ROOT:
            raise Refusal("asset_not_accepted")
        body["amount"] = r.int(16)
        if body["amount"] == 0:
            raise Refusal("amount_zero")
    elif kind == VOTE:
        n = r.int(1)
        entries = []
        # the count is judged against the milestone values by check_vote_body (it needs them)
        for _ in range(n):
            name = _read_name(r)
            entries.append((name, r.int(2)))
        body["entries"] = entries
    elif kind == KEY_ROTATE:
        body["target"] = r.int(1)
        if body["target"] > 1:
            raise Refusal("bad_flag")
        body["key"] = _read_pk(r)
        body["proof"] = _read_proof(r)
    elif kind == VALIDATOR_UPDATE:
        role = r.int(1)
        if role == 4:
            raise Refusal("retired_role")
        if role >= 5:
            raise Refusal("unknown_role")
        if role in (0, 1):
            raise Refusal("role_mismatch")
        body["role"] = role
        body["key"] = _read_pk(r)
        body["proof"] = _read_proof(r)
    elif kind == MULTISIG_REGISTER:
        threshold = r.int(1)
        count = r.int(1)
        if not 2 <= count <= max_keys:
            raise Refusal("count_out_of_range")
        if not 1 <= threshold <= count:
            raise Refusal("threshold_range")
        keys = [_read_pk(r) for _ in range(count)]
        if len({key_id(k) for k in keys}) != count:
            raise Refusal("duplicate_member")
        body["threshold"], body["keys"] = threshold, keys
    elif kind == NAME_REGISTER:
        body["name"] = _read_name(r)
    elif kind == NAME_CLAIM:
        body["name"] = _read_name(r)
        body["holder"] = r.take(32)
        body["holder_nonce"] = r.int(8)
        body["expiry"] = r.int(4)
        body["authorization"] = _read_witness(r, allow_keys=False, max_keys=max_keys)
        if any(e.key for e in body["authorization"]):
            raise Refusal("key_not_allowed")
    elif kind == SHARE_DECLARE:
        body["share_bp"] = r.int(2)
        if body["share_bp"] > 10000:
            raise Refusal("share_range")
        body["days"] = r.int(1)
        if body["days"] not in (1, 7):
            raise Refusal("bad_flag")
        body["payout"] = r.take(32)
    witness: List[Entry] = []
    if kind == GENESIS_ISSUE:
        if r.int(1) != 0:
            raise Refusal("witness_count_unexpected")
    else:
        witness = _read_witness(r, allow_keys=True, max_keys=max_keys)
        first = witness[0]
        if nonce == 1:
            if first.member != 0 or first.key is None:
                raise Refusal("key_missing")
            if not any(first.key[32:]):
                raise Refusal("key_t1_zero")
            if address_of(first.key) != sender:
                raise Refusal("key_address_mismatch")
            if any(e.key for e in witness[1:]):
                raise Refusal("key_not_allowed")
        elif any(e.key for e in witness):
            raise Refusal("key_not_allowed")
    if r.left():
        raise Refusal("trailing_bytes")
    tx = Tx(group, typ, nonce, sender, fee, body, memo, witness, fmt)
    return tx


# ======================================================================================
# 3. Configuration and state records
# ======================================================================================

ONE_ROOT = 10**18

DEFAULT_RESERVED = frozenset(
    ["admin", "support", "official", "team", "moderator", "security",
     "root", "validator", "system", "help", "staff"]
)  # names.md section 3 (PROVISIONAL (banned-words))

DEFAULT_ADDON_BYTES = {  # fees.md section 3.2, the base rate of the first milestone entry
    TRANSFER: 85,
    SECOND_KEY_REGISTER: 99,
    KEY_ROTATE: 99,
    MULTISIG_REGISTER: 16,
    VOTE: 98,
    VALIDATOR_UPDATE: 0,
    VALIDATOR_REGISTER: 8_000_000,
    NAME_REGISTER: 4_000_000,
    NAME_CLAIM: 4_000_000,
    SHARE_DECLARE: 800_000,
}


@dataclass
class Config:
    """The milestone values in force (README.md, economics.md, votes.md, fees.md, blocks.md)."""

    chain_id: int = 27668
    active_validators: int = 53
    block_time: int = 8
    max_transactions: int = 150
    max_payload: int = 4_194_304
    max_tx_bytes: int = 32_768
    reward_tiers: Tuple[int, ...] = (
        1_800_000_000_000_000_000,
        1_900_000_000_000_000_000,
        2_000_000_000_000_000_000,
        2_100_000_000_000_000_000,
        2_200_000_000_000_000_000,
    )
    reward_secondary: int = 1_800_000_000_000_000_000
    donations: List[Tuple[bytes, int]] = field(default_factory=list)
    fee_basis_points: int = 9000
    burn_minimum: int = 20_000_000_000_000_000
    vote_min_entries: int = 20
    vote_max_entries: int = 53
    vote_max_bp: int = 500
    vote_max_content: int = 1280
    supply_threshold_bp: int = 500
    multisig_max_keys: int = 5
    min_fee: int = 31_250_000_000_000
    witness_allowance: int = 3000
    addon_bytes: Dict[Tuple[int, int], int] = field(default_factory=lambda: dict(DEFAULT_ADDON_BYTES))
    revoke_delay: int = 106
    reserved_names: frozenset = DEFAULT_RESERVED
    banned_roots: Tuple[str, ...] = ()
    genesis_supply: int = SUPPLY
    # finality.roundsBySlot from height 1 (a fresh genesis): a round is `active_validators` consecutive
    # slots, the round of a block follows from its slot, and the first block of a round opens it
    rounds_by_slot: bool = False
    # finality.fieldsFrom (finality.md section 5): the headers carry the finality fields from the lift (the first
    # block above the genesis block), the state holds the implied-vote tally and the digest its ninth section
    fields_from: bool = False
    # finality.rulesFrom (finality.md sections 5 and 13): rules 2 and 3 of the header are enforced and the stall
    # rule applies, with the two thresholds of the first entry (finality.stallAlertRounds, finality.stallPauseRounds)
    rules_from: bool = False
    stall_alert_rounds: int = 4
    stall_pause_rounds: int = 24
    # finality.electionCheckRounds (finality.md section 11), the cadence of the election check of a chain that
    # enforces finality; 24 when absent. The model carries no gated set change: a check that would record one
    # stops it (finality.NotModelled)
    election_check_rounds: int = 24

    def tier(self, rank: int) -> int:
        """Index of the reward tier of a seated rank 1..53: 10 + 11 + 11 + 11 + 10 seats."""
        for i, upper in enumerate((10, 21, 32, 43, 53)):
            if rank <= upper:
                return i
        raise Refusal("round_start_failed", "rank without a reward tier")

    def validate(self) -> None:
        """Loader checks on the donation list (economics.md, Donations) and on the finality keys."""
        bad = FIN.config_errors(self)
        if bad is not None:
            raise Refusal(bad)
        prev = None
        total = 0
        for addr, bp in self.donations:
            if prev is not None and addr == prev:
                raise Refusal("donations_duplicate")
            if prev is not None and addr < prev:
                raise Refusal("donations_unsorted")
            prev = addr
            total += bp
        if total > 10_000:
            raise Refusal("donations_total")
        if len(self.donations) > 255:
            raise Refusal("donations_too_many")


@dataclass
class Account:
    nonce: int = 0
    balances: Dict[bytes, int] = field(default_factory=dict)
    # None | ("key", kid) | ("key2", kid, kid2) | ("multi", threshold, (kid, ...))
    auth: Optional[tuple] = None
    name: Optional[bytes] = None
    vote: Optional[List[Tuple[bytes, int]]] = None
    ever_validator: bool = False

    def exists(self) -> bool:
        """state.md, Records: an account exists with a credit, a nonce above 0, a key, a name, a
        vote or the validator flag."""
        return bool(
            any(v > 0 for v in self.balances.values())
            or self.nonce > 0
            or self.auth is not None
            or self.name is not None
            or self.vote
            or self.ever_validator
        )

    def root(self) -> int:
        return self.balances.get(ROOT, 0)


@dataclass
class Validator:
    account: bytes
    name: bytes
    consensus: Tuple[bytes, int]  # (key id, since)
    node: Tuple[bytes, int]
    pending: Optional[Tuple[bytes, int, int]] = None  # (key id, since, at_round)
    status: int = 0  # 0 active, 1 resigned temporarily, 2 resigned permanently
    terms: Optional[Tuple[int, int, bytes, int]] = None  # (share_bp, days, payout, changed)
    registered: int = 0
    produced: int = 0
    forged_fees: int = 0
    burned_fees: int = 0
    forged_rewards: int = 0
    donations: int = 0
    last_block: Optional[bytes] = None
    resigned_at: int = 0  # the height of the latest VALIDATOR_RESIGN (any kind); in the validators section of CSD-2


@dataclass
class NameRec:
    holder: bytes
    registered: int
    transfers: int = 0
    last_claim: int = 0


@dataclass
class RoundState:
    number: int = 0
    seated: List[bytes] = field(default_factory=list)  # validator accounts in rank order
    order: List[bytes] = field(default_factory=list)  # validator accounts in forging order
    produced: Dict[bytes, int] = field(default_factory=dict)  # blocks produced in this round


def new_supply_record(root: bool) -> Dict[str, int]:
    rec = {"issued": 0, "burned": 0, "migrated_out": 0, "hosted": 0}
    if root:
        rec.update({"block_rewards": 0, "burned_fees": 0, "donations": 0})
    return rec


@dataclass
class State:
    height: int = 0
    last_id: bytes = ZERO32
    last_timestamp: int = 0
    accounts: Dict[bytes, Account] = field(default_factory=dict)
    validators: Dict[bytes, Validator] = field(default_factory=dict)
    names: Dict[bytes, NameRec] = field(default_factory=dict)
    key_index: Dict[bytes, Set[Tuple[int, bytes]]] = field(default_factory=dict)
    supply: Dict[bytes, Dict[str, int]] = field(default_factory=lambda: {ROOT: new_supply_record(True)})
    round: RoundState = field(default_factory=RoundState)
    missed: List[Tuple[int, bytes]] = field(default_factory=list)  # (slot start time, account)
    key_bytes: Dict[bytes, bytes] = field(default_factory=dict)  # kid -> key, kept for verifiers only
    genesis_hash: bytes = ZERO32  # the id of the genesis block: the signing context above height 1
    fin: Optional["FIN.FinState"] = None  # the tally and the stall record, on a chain with finality.fieldsFrom

    def copy(self) -> "State":
        return copy.deepcopy(self)


# ---- helpers on the state ---------------------------------------------------------------------


def members_of(st: State, kid: bytes) -> Set[Tuple[int, bytes]]:
    return st.key_index.get(kid, set())


def add_membership(st: State, kid: bytes, code: int, holder: bytes) -> None:
    st.key_index.setdefault(kid, set()).add((code, holder))


def remove_membership(st: State, kid: bytes, code: int, holder: bytes) -> None:
    s = st.key_index.get(kid)
    if s is not None:
        s.discard((code, holder))
        if not s:
            del st.key_index[kid]


def has_server(st: State, kid: bytes) -> bool:
    return any(c in SERVER_SIDE for c, _ in members_of(st, kid))


def has_account_side(st: State, kid: bytes) -> bool:
    return any(c in ACCOUNT_SIDE for c, _ in members_of(st, kid))


def get_account(st: State, addr: bytes) -> Account:
    a = st.accounts.get(addr)
    if a is None:
        a = st.accounts[addr] = Account()
    return a


def credit(st: State, addr: bytes, amount: int, asset: bytes = ROOT) -> None:
    """Credit an account; a credit of zero creates nothing (state.md, open point 8)."""
    if amount == 0:
        return
    a = get_account(st, addr)
    a.balances[asset] = checked(a.balances.get(asset, 0) + amount)
    rec = st.supply[asset]
    rec["hosted"] = checked(rec["hosted"] + amount)


def debit(st: State, addr: bytes, amount: int, asset: bytes = ROOT) -> None:
    if amount == 0:
        return
    a = st.accounts.get(addr)
    if a is None or a.balances.get(asset, 0) < amount:
        raise Refusal("insufficient_balance")
    a.balances[asset] -= amount
    if a.balances[asset] == 0:
        del a.balances[asset]
    st.supply[asset]["hosted"] -= amount


def supply_now(st: State) -> int:
    """S = issued(ROOT) - burned(ROOT) (economics.md, Supply)."""
    r = st.supply[ROOT]
    return r["issued"] - r["burned"]


def active_validator_count(st: State) -> int:
    return sum(1 for v in st.validators.values() if v.status == 0)


def enactment_round(height: int, seats: int) -> int:
    """operations.md, VALIDATOR_UPDATE: the round whose start enacts a consensus key carried at
    `height`.  With r = ceil(h / L): round r + 1, except round r + 2 for the last block of a round."""
    r = -(-height // seats)
    return r + 2 if height == r * seats else r + 1


def split_shares(balance: int, basis_points: List[int]) -> List[int]:
    """votes.md section 2, The split: floor shares, then the leftover units one each to the first
    entries in body order."""
    shares = [mul_div(balance, bp, 10_000) for bp in basis_points]
    for i in range(balance - sum(shares)):
        shares[i] += 1
    return shares


# ---- the forging order (blocks.md) ---------------------------------------------------------


def pending_key_due(since: int, parent: Optional[Tuple[int, int]], opened: int) -> bool:
    """Rounds by slot (finality.md section 4): whether the consensus key carried by the block at height
    `since` is enacted at the start of round `opened`, which the block after `parent` (its height and
    round) opens.  A key carried before the parent is due at the first round start after its block.
    A key carried by the parent itself, the last block of its round, is due only when a whole round
    stayed empty in between (`opened` is two or more past the parent's round); otherwise it waits."""
    if parent is not None and since == parent[0]:
        return opened - parent[1] >= 2
    return True


def forging_order(n: int, round_no: int) -> List[int]:
    """Durstenfeld shuffle of indices 0..n-1 driven by the hash stream of blocks.md: plain SHA-256, the one
    consensus hash without a domain tag (README.md, Hashes)."""
    blk = sha256(str(round_no).encode("ascii"))
    nxt = sha256
    words: List[int] = []

    def word() -> int:
        nonlocal blk, words
        if not words:
            words = [int.from_bytes(blk[i : i + 4], "little") for i in range(0, 32, 4)]
            words.reverse()  # pop() takes the first word first
            blk = nxt(blk)
        return words.pop()

    def draw(b: int) -> int:
        limit = 2**32 - (2**32 % b)
        while True:
            r = word()
            if r < limit:
                return r % b

    order = list(range(n))
    for i in range(n - 1, 0, -1):
        j = draw(i + 1)
        order[i], order[j] = order[j], order[i]
    return order


# ======================================================================================
# 4. The rules
# ======================================================================================

Verifier = Callable[[bytes, Optional[bytes], bytes], bool]


def accept_all(message: bytes, key: Optional[bytes], sig: bytes) -> bool:
    """The default verifier: signatures are taken as given (ML-DSA is out of reach of this file)."""
    return True


@dataclass
class TxResult:
    txid: bytes
    fee: int
    burned: int


class Model:
    """The rules model.  `apply_tx`, `apply_genesis` and `apply_block` mutate or return states; a
    refusal raises `Refusal` and `apply_block` leaves the input state untouched."""

    def __init__(self, cfg: Config, verifier: Verifier = accept_all):
        cfg.validate()
        self.cfg = cfg
        self.verifier = verifier

    # ---- stage 1: stateless checks of a transaction object --------------------------------

    def check_stateless(self, tx: Tx) -> None:
        cfg = self.cfg
        k = tx.kind
        FIN.refuse_unmodelled_kind(cfg, k)   # EVIDENCE on a chain that enforces finality: not modelled
        if k in TYPE_NAMES and k != EVIDENCE:
            if tx_length(tx) > cfg.max_tx_bytes:
                raise Refusal("tx_too_large")
        if tx.fmt != 1:
            raise Refusal("format_unlisted")
        if k not in TYPE_NAMES or k == EVIDENCE:
            if reserved_pair(tx.group, tx.typ):
                raise Refusal("reserved_type")
            raise Refusal("unknown_type")
        if k == GENESIS_ISSUE:
            if tx.nonce != 0:
                raise Refusal("nonce_zero_only")
            if tx.sender != ZERO32:
                raise Refusal("sender_not_zero")
            if tx.fee != 0:
                raise Refusal("fee_not_zero")
            if tx.memo:
                raise Refusal("memo_not_empty")
        elif tx.nonce == 0:
            raise Refusal("nonce_zero")
        if len(tx.sender) != 32 or not 0 <= tx.fee <= U128_MAX:
            raise Refusal("amount_overflow")
        if len(tx.memo) > 255:
            raise Refusal("bad_utf8", "memo longer than 255 bytes")
        try:
            tx.memo.decode("utf-8")
        except UnicodeDecodeError:
            raise Refusal("bad_utf8")
        self._check_body(tx)
        self._check_witness_shape(tx)

    def _check_body(self, tx: Tx) -> None:
        cfg, k, b = self.cfg, tx.kind, tx.body

        def need_pk(key):
            check_public_key(key)

        def proof_len(p):
            if p is not None and len(p) != SIG_LEN:
                raise Refusal("bad_signature_length")

        if k == GENESIS_ISSUE:
            if b["asset"] != ROOT:
                raise Refusal("asset_not_accepted")
            if not 1 <= len(b["lines"]) <= (cfg.max_tx_bytes - 101) // 48:
                raise Refusal("count_out_of_range")
            prev = None
            for rec, amt in b["lines"]:
                if prev is not None and rec <= prev:
                    raise Refusal("not_increasing")
                prev = rec
                if amt == 0:
                    raise Refusal("amount_zero")
                checked(amt)
        elif k == SECOND_KEY_REGISTER:
            need_pk(b["key"])
            proof_len(b.get("proof"))
        elif k == VALIDATOR_REGISTER:
            check_name_syntax(b["name"], allow_empty=True)
            r1, r2 = b.get("roles", (ROLE_CONSENSUS, ROLE_NODE))
            for want, role in ((ROLE_CONSENSUS, r1), (ROLE_NODE, r2)):
                if role == 4:
                    raise Refusal("retired_role")
                if role >= 5:
                    raise Refusal("unknown_role")
                if role != want:
                    raise Refusal("role_mismatch")
            need_pk(b["consensus_key"])
            proof_len(b.get("consensus_proof"))
            need_pk(b["node_key"])
            proof_len(b.get("node_proof"))
        elif k == TRANSFER:
            if b["asset"] != ROOT:
                raise Refusal("asset_not_accepted")
            if not 1 <= len(b["lines"]) <= 256:
                raise Refusal("count_out_of_range")
            tot = 0
            for amt, rec in b["lines"]:
                if amt == 0:
                    raise Refusal("amount_zero")
                if len(rec) != 32:
                    raise ValueError("recipient must be 32 bytes")
                tot += checked(amt)
            checked(tot + tx.fee)
        elif k == VALIDATOR_RESIGN:
            if b["kind"] > 2:
                raise Refusal("bad_flag")
        elif k == BURN:
            if b["asset"] != ROOT:
                raise Refusal("asset_not_accepted")
            if b["amount"] == 0:
                raise Refusal("amount_zero")
            checked(b["amount"])
        elif k == VOTE:
            self.check_vote_body(b["entries"])
        elif k == KEY_ROTATE:
            if b["target"] > 1:
                raise Refusal("bad_flag")
            need_pk(b["key"])
            proof_len(b.get("proof"))
        elif k == VALIDATOR_UPDATE:
            role = b["role"]
            if role == 4:
                raise Refusal("retired_role")
            if role >= 5:
                raise Refusal("unknown_role")
            if role in (0, 1):
                raise Refusal("role_mismatch")
            need_pk(b["key"])
            proof_len(b.get("proof"))
        elif k == MULTISIG_REGISTER:
            count = len(b["keys"])
            if not 2 <= count <= cfg.multisig_max_keys:
                raise Refusal("count_out_of_range")
            if not 1 <= b["threshold"] <= count:
                raise Refusal("threshold_range")
            for key in b["keys"]:
                need_pk(key)
            if len({key_id(x) for x in b["keys"]}) != count:
                raise Refusal("duplicate_member")
        elif k == NAME_REGISTER:
            check_name_syntax(b["name"])
        elif k == NAME_CLAIM:
            check_name_syntax(b["name"])
            if len(b["holder"]) != 32:
                raise ValueError("holder must be 32 bytes")
            auth = b["authorization"]
            if not 1 <= len(auth) <= 5:
                raise Refusal("witness_count_zero" if not auth else "witness_count_high")
            prev = -1
            for e in auth:
                if e.member >= 5:
                    raise Refusal("member_out_of_range")
                if e.member <= prev:
                    raise Refusal("member_order")
                prev = e.member
                if e.key is not None:
                    raise Refusal("key_not_allowed")
        elif k == SHARE_DECLARE:
            if b["share_bp"] > 10_000:
                raise Refusal("share_range")
            if b["days"] not in (1, 7):
                raise Refusal("bad_flag")

    def check_vote_body(self, entries: List[Tuple[bytes, int]]) -> None:
        """votes.md section 1.1, in order."""
        cfg = self.cfg
        n = len(entries)
        if n != 0 and not cfg.vote_min_entries <= n <= cfg.vote_max_entries:
            raise Refusal("count_out_of_range")
        prev = None
        total = 0
        size = 1
        for name, bp in entries:
            check_name_syntax(name)
            if not 1 <= bp <= cfg.vote_max_bp:
                raise Refusal("vote_share_range")
            if prev is not None and name <= prev:
                raise Refusal("not_increasing")
            prev = name
            total += bp
            size += 1 + len(name) + 2
        if size > cfg.vote_max_content:
            raise Refusal("vote_too_large")
        if n and total != 10_000:
            raise Refusal("vote_sum")

    def _check_witness_shape(self, tx: Tx) -> None:
        if tx.kind == GENESIS_ISSUE:
            if tx.witness:
                raise Refusal("witness_count_unexpected")
            return
        n = len(tx.witness)
        if n == 0:
            raise Refusal("witness_count_zero")
        if n > self.cfg.multisig_max_keys:
            raise Refusal("witness_count_high")
        prev = -1
        for e in tx.witness:
            if e.member >= self.cfg.multisig_max_keys:
                raise Refusal("member_out_of_range")
            if e.member <= prev:
                raise Refusal("member_order")
            prev = e.member
            if e.key is not None and len(e.key) != KEY_LEN:
                raise Refusal("bad_key_length")
            if e.sig is not None and len(e.sig) != SIG_LEN:
                raise Refusal("bad_signature_length")

    # ---- fees (fees.md) ---------------------------------------------------------------

    def fee_floor(self, tx: Tx, height: int) -> int:
        if height == 1:
            return 0
        k = tx.kind
        if k == VALIDATOR_RESIGN or (k == BURN and tx.body["asset"] == ROOT):
            return 0
        w = signature_count(tx)
        size = max(tx_length(tx) - self.cfg.witness_allowance * w, 0)
        units = self.cfg.addon_bytes.get(k, 0) + (size + 1) // 2
        return checked(units * self.cfg.min_fee)

    def burned_part(self, fee: int) -> int:
        return mul_div(fee, self.cfg.fee_basis_points, 10_000)

    # ---- names (names.md) -------------------------------------------------------------

    def check_new_name(self, st: State, name: bytes, height: int) -> None:
        if height != 1 and (b"iceroot" in name or b"heartwood" in name):
            raise Refusal("name_forbidden_substring")
        if name.decode("ascii") in self.cfg.reserved_names:
            raise Refusal("name_reserved")
        if any(root.encode("ascii") in name for root in self.cfg.banned_roots):
            raise Refusal("name_banned")
        if name in st.names:
            raise Refusal("name_taken")

    # ---- keys (operations.md section 6) ------------------------------------------------

    def check_intro(self, st: State, kid: bytes, kind: str, sender: bytes,
                    carried: Optional[bytes]) -> None:
        """Uniqueness rules for the introduction of a key.  kind is one of: account (the key
        carried at nonce 1), second (a second key or the new key of a rotation), member,
        consensus, node."""
        ms = members_of(st, kid)
        if kind in ("account", "second"):
            if has_server(st, kid):
                raise Refusal("key_is_validator_key")
            # the carried first-use key has no proof, so naming it as a member (which has no proof
            # either) must not reserve it against the account it belongs to (operations.md, section 6)
            if any(c in ACCOUNT_SIDE and not (kind == "account" and c == M_MEMBER) for c, _ in ms):
                raise Refusal("key_in_use")
        elif kind == "member":
            if has_server(st, kid):
                raise Refusal("key_is_validator_key")
            if (M_ACCOUNT, sender) in ms or (M_SECOND, sender) in ms or kid == carried:
                raise Refusal("key_equals_account_key")
            if any(c in (M_ACCOUNT, M_SECOND) and h != sender for c, h in ms):
                raise Refusal("key_in_use")
        elif kind == "consensus":
            if ms or kid == carried:
                raise Refusal("key_in_use")
        elif kind == "node":
            if any(c != M_NODE for c, _ in ms) or kid == carried:
                raise Refusal("key_in_use")
        else:
            raise AssertionError(kind)

    # ---- one transaction ------------------------------------------------------------------

    def sig_context(self, st_height_of_block: int, genesis_context: bytes) -> SigContext:
        return SigContext(self.cfg.chain_id, genesis_context)

    def apply_tx(self, st: State, tx: Tx, height: int, context: bytes) -> TxResult:
        """Judge and apply one transaction at `height` (the block's height).  `context` is the
        genesis hash above height 1 and the ceremony id at height 1.  Mutates `st`; the caller
        works on a copy and discards it on a refusal."""
        cfg = self.cfg
        # stage 1
        self.check_stateless(tx)
        sc = SigContext(cfg.chain_id, context)
        u = encode_u(tx, sc)
        txid = txid_of(u)
        sender = tx.sender
        acct = st.accounts.get(sender)
        carried = None  # the account key carried by this transaction
        if tx.kind != GENESIS_ISSUE:
            carried = self._stage2(st, tx, txid, sc, acct)
        # stage 3
        carried_kid = key_id(carried) if carried else None
        self._stage3(st, tx, height, carried_kid, acct)
        # stage 4
        if carried is not None:
            self.check_intro(st, carried_kid, "account", sender, None)
        if tx.kind == GENESIS_ISSUE:
            moved = 0
        else:
            if height == 1:
                if tx.fee != 0:
                    raise Refusal("genesis_fee")
            elif tx.fee < self.fee_floor(tx, height):
                raise Refusal("fee_too_low")
            cur = acct.nonce if acct else 0
            if tx.nonce != cur + 1:
                raise Refusal("bad_nonce")
            moved = self._moved(tx)
            bal = acct.root() if acct else 0
            if bal < checked(tx.fee + moved):
                raise Refusal("insufficient_balance")
        # stage 5: embedded signatures (proofs of possession, name-transfer authorization)
        self._stage5(st, tx, sc, acct)
        # effects (operations.md section 4)
        if tx.kind == GENESIS_ISSUE:
            self._effects_issue(st, tx)
            return TxResult(txid, 0, 0)
        acct = get_account(st, sender)
        if carried is not None:
            acct.auth = ("key", carried_kid)
            st.key_bytes[carried_kid] = carried
            add_membership(st, carried_kid, M_ACCOUNT, sender)
        debit(st, sender, tx.fee)
        acct.nonce = tx.nonce
        self._effects(st, tx, height, carried_kid)
        return TxResult(txid, tx.fee, self.burned_part(tx.fee))

    @staticmethod
    def _moved(tx: Tx) -> int:
        if tx.kind == TRANSFER:
            return sum(a for a, _ in tx.body["lines"])
        if tx.kind == BURN:
            return tx.body["amount"]
        return 0

    # stage 2 -------------------------------------------------------------------------------

    def _stage2(self, st: State, tx: Tx, txid: bytes, sc: SigContext, acct: Optional[Account]) -> Optional[bytes]:
        """Witness: the required members, the key carriage, then the signatures.  Returns the
        account key carried by the transaction, if any."""
        auth = acct.auth if acct else None
        members = [e.member for e in tx.witness]
        if auth is None:
            if tx.nonce != 1:
                # operations.md, section 3: no authentication record, a nonce other than 1
                raise Refusal("bad_nonce")
            if members != [0]:
                raise Refusal("witness_members") if members and members[0] == 0 else Refusal("key_missing")
        elif auth[0] == "key":
            if members != [0]:
                raise Refusal("witness_members")
        elif auth[0] == "key2":
            if members != [0, 1]:
                raise Refusal("witness_members")
        else:
            _, threshold, kids = auth
            if len(members) < threshold or any(m >= len(kids) for m in members):
                raise Refusal("witness_members")
        # key carriage
        carried = None
        if tx.nonce == 1:
            first = tx.witness[0]
            if first.member != 0 or first.key is None:
                raise Refusal("key_missing")
            check_public_key(first.key)
            if address_of(first.key) != tx.sender:
                raise Refusal("key_address_mismatch")
            if any(e.key is not None for e in tx.witness[1:]):
                raise Refusal("key_not_allowed")
            carried = first.key
        elif any(e.key is not None for e in tx.witness):
            raise Refusal("key_not_allowed")
        # signatures, member 0 first (witness order)
        msg = sc.tx_message(txid)
        for e in tx.witness:
            key = e.key
            if key is None and acct is not None and acct.auth is not None:
                kid = self._member_kid(acct.auth, e.member)
                key = st.key_bytes.get(kid) if kid else None
            sig = e.sig if e.sig is not None else standin_signature(msg + u8(e.member))
            if not self.verifier(msg, key, sig):
                raise Refusal("bad_signature")
        return carried

    @staticmethod
    def _member_kid(auth: tuple, member: int) -> Optional[bytes]:
        if auth[0] == "key":
            return auth[1] if member == 0 else None
        if auth[0] == "key2":
            return auth[1 + member] if member in (0, 1) else None
        kids = auth[2]
        return kids[member] if member < len(kids) else None

    # stage 3 -------------------------------------------------------------------------------

    def _stage3(self, st: State, tx: Tx, height: int, carried_kid: Optional[bytes], acct: Optional[Account]) -> None:
        k, b, sender = tx.kind, tx.body, tx.sender
        cfg = self.cfg
        # on a network that enforces finality, first: a block that is paused takes only the kinds of the pause list
        # (operations.md stage 3; finality.md section 13)
        if cfg.rules_from and FIN.paused(cfg, st) and FIN.pause_kind(tx) is None:
            raise Refusal("paused")
        cur_auth = acct.auth if acct else None
        if k == GENESIS_ISSUE:
            if height != 1:
                raise Refusal("genesis_only")
        elif k == SECOND_KEY_REGISTER:
            if cur_auth and cur_auth[0] == "multi":
                raise Refusal("multisig_account")
            if cur_auth and cur_auth[0] == "key2":
                raise Refusal("second_key_exists")
            kid = key_id(b["key"])
            own = cur_auth[1] if cur_auth else carried_kid
            if kid == own or kid == carried_kid:
                raise Refusal("key_equals_account_key")
            self.check_intro(st, kid, "second", sender, carried_kid)
        elif k == VALIDATOR_REGISTER:
            if sender in st.validators:
                raise Refusal("already_validator")
            held = acct.name if acct else None
            name = b["name"]
            if name and held is not None:
                raise Refusal("name_given_but_held")
            if not name and held is None:
                raise Refusal("name_missing")
            if name:
                self.check_new_name(st, name, height)
            if acct and acct.vote:
                raise Refusal("has_active_vote")
            ck, nk = key_id(b["consensus_key"]), key_id(b["node_key"])
            if ck == nk:
                raise Refusal("duplicate_key")
            self.check_intro(st, ck, "consensus", sender, carried_kid)
            self.check_intro(st, nk, "node", sender, carried_kid)
        elif k == TRANSFER:
            pass  # TR-1 is the balance rule of stage 4
        elif k == VALIDATOR_RESIGN:
            self._resign_rules(st, tx, height)
        elif k == BURN:
            if b["amount"] < cfg.burn_minimum:
                raise Refusal("burn_below_minimum")
        elif k == VOTE:
            v = st.validators.get(sender)
            if v is not None and v.status != 2:
                raise Refusal("validator_cannot_vote")
            entries = b["entries"]
            if not entries:
                if not (acct and acct.vote):
                    raise Refusal("no_vote_to_withdraw")
            else:
                if acct and acct.vote == list(entries):
                    raise Refusal("vote_unchanged")
                for name, _ in entries:
                    rec = st.names.get(name)
                    if rec is None or rec.holder not in st.validators:
                        raise Refusal("unknown_validator")
        elif k == KEY_ROTATE:
            if cur_auth and cur_auth[0] == "multi":
                raise Refusal("multisig_account")
            if b["target"] == 1 and not (cur_auth and cur_auth[0] == "key2"):
                raise Refusal("no_second_key")
            kid = key_id(b["key"])
            account_kid = cur_auth[1] if cur_auth else carried_kid
            second_kid = cur_auth[2] if cur_auth and cur_auth[0] == "key2" else None
            replaced, other = (account_kid, second_kid) if b["target"] == 0 else (second_kid, account_kid)
            if kid == replaced:
                raise Refusal("key_unchanged")
            if kid == other:
                raise Refusal("key_equals_other_key")
            self.check_intro(st, kid, "second", sender, carried_kid)
        elif k == VALIDATOR_UPDATE:
            v = st.validators.get(sender)
            if v is None:
                raise Refusal("not_validator")
            kid = key_id(b["key"])
            if b["role"] == ROLE_CONSENSUS:
                current = v.consensus[0]
            else:
                current = v.node[0]
            if kid == current:
                raise Refusal("key_unchanged")
            self.check_intro(st, kid, "consensus" if b["role"] == ROLE_CONSENSUS else "node", sender, carried_kid)
            if b["role"] == ROLE_CONSENSUS and v.pending is not None:
                raise Refusal("update_pending")
        elif k == MULTISIG_REGISTER:
            own = set()
            if cur_auth and cur_auth[0] in ("key", "key2"):
                own = set(cur_auth[1:])
            if carried_kid:
                own.add(carried_kid)
            for key in b["keys"]:
                kid = key_id(key)
                if kid in own:
                    raise Refusal("key_equals_account_key")
            for key in b["keys"]:
                self.check_intro(st, key_id(key), "member", sender, carried_kid)
        elif k == NAME_REGISTER:
            if acct and acct.name is not None:
                raise Refusal("already_has_name")
            self.check_new_name(st, b["name"], height)
        elif k == NAME_CLAIM:
            if tx.nonce != 1:
                raise Refusal("claim_not_first")
            rec = st.names.get(b["name"])
            if rec is None or rec.holder != b["holder"]:
                raise Refusal("not_holder")
            holder = st.accounts.get(b["holder"])
            if (holder.nonce if holder else 0) != b["holder_nonce"]:
                raise Refusal("stale_authorization")
            if not height < b["expiry"]:
                raise Refusal("authorization_expired")
            if holder and holder.ever_validator:
                raise Refusal("holder_was_validator")
        elif k == SHARE_DECLARE:
            if sender not in st.validators:
                raise Refusal("not_validator")

    def _resign_rules(self, st: State, tx: Tx, height: int) -> None:
        v = st.validators.get(tx.sender)
        kind = tx.body["kind"]
        if v is None:
            raise Refusal("not_validator")
        if v.status == 2:
            raise Refusal("already_permanently_resigned" if kind == 1 else "resignation_irrevocable")
        if v.status == 1:
            if kind == 0:
                raise Refusal("already_temporarily_resigned")
            if kind == 2 and (height - 1) - v.resigned_at < self.cfg.revoke_delay:
                raise Refusal("revoke_too_early")
        else:
            if kind == 2:
                raise Refusal("not_resigned")
            if active_validator_count(st) - 1 < self.cfg.active_validators:
                raise Refusal("too_few_validators")

    # stage 5 -------------------------------------------------------------------------------

    def _stage5(self, st: State, tx: Tx, sc: SigContext, acct: Optional[Account]) -> None:
        k, b = tx.kind, tx.body
        sender, nonce = tx.sender, tx.nonce

        def check(role, key, sig):
            msg = sc.pop_message(role, sender, nonce, key)
            sig = sig if sig is not None else standin_signature(msg)
            if not self.verifier(msg, key, sig):
                raise Refusal("bad_proof")

        if k == SECOND_KEY_REGISTER:
            check(ROLE_SECOND, b["key"], b.get("proof"))
        elif k == VALIDATOR_REGISTER:
            check(ROLE_CONSENSUS, b["consensus_key"], b.get("consensus_proof"))
            check(ROLE_NODE, b["node_key"], b.get("node_proof"))
        elif k == KEY_ROTATE:
            check(b["target"], b["key"], b.get("proof"))
        elif k == VALIDATOR_UPDATE:
            check(b["role"], b["key"], b.get("proof"))
        elif k == NAME_CLAIM:
            holder = st.accounts.get(b["holder"])
            auth = holder.auth if holder else None
            members = [e.member for e in b["authorization"]]
            ok = False
            if auth is not None:
                if auth[0] == "key":
                    ok = members == [0]
                elif auth[0] == "key2":
                    ok = members == [0, 1]
                else:
                    ok = len(members) >= auth[1] and all(m < len(auth[2]) for m in members)
            if not ok:
                raise Refusal("bad_authorization")
            msg = sc.name_transfer_message(b["name"], b["holder"], sender, b["holder_nonce"], b["expiry"])
            for e in b["authorization"]:
                kid = self._member_kid(auth, e.member)
                key = st.key_bytes.get(kid) if kid else None
                sig = e.sig if e.sig is not None else standin_signature(msg + u8(e.member))
                if not self.verifier(msg, key, sig):
                    raise Refusal("bad_authorization")

    # effects -------------------------------------------------------------------------------

    def _effects_issue(self, st: State, tx: Tx) -> None:
        total = 0
        for rec, amt in tx.body["lines"]:
            credit(st, rec, amt)
            total = checked(total + amt)
        st.supply[ROOT]["issued"] = checked(st.supply[ROOT]["issued"] + total)

    def _effects(self, st: State, tx: Tx, height: int, carried_kid: Optional[bytes]) -> None:
        k, b, sender = tx.kind, tx.body, tx.sender
        acct = get_account(st, sender)
        if k == SECOND_KEY_REGISTER:
            kid = key_id(b["key"])
            acct.auth = ("key2", acct.auth[1], kid)
            st.key_bytes[kid] = b["key"]
            add_membership(st, kid, M_SECOND, sender)
            add_membership(st, kid, M_PROVEN, sender)
        elif k == VALIDATOR_REGISTER:
            name = b["name"]
            if name:
                acct.name = name
                st.names[name] = NameRec(sender, height)
            ck, nk = key_id(b["consensus_key"]), key_id(b["node_key"])
            st.key_bytes[ck], st.key_bytes[nk] = b["consensus_key"], b["node_key"]
            st.validators[sender] = Validator(sender, acct.name, (ck, height), (nk, height), registered=height)
            acct.ever_validator = True
            add_membership(st, ck, M_CONSENSUS, sender)
            add_membership(st, nk, M_NODE, sender)
        elif k == TRANSFER:
            debit(st, sender, sum(a for a, _ in b["lines"]))
            for amt, rec in b["lines"]:
                credit(st, rec, amt)
        elif k == VALIDATOR_RESIGN:
            v = st.validators[sender]
            v.status = {0: 1, 1: 2, 2: 0}[b["kind"]]
            v.resigned_at = height
        elif k == BURN:
            debit(st, sender, b["amount"])
            st.supply[ROOT]["burned"] = checked(st.supply[ROOT]["burned"] + b["amount"])
        elif k == VOTE:
            acct.vote = list(b["entries"]) if b["entries"] else None
        elif k == KEY_ROTATE:
            kid = key_id(b["key"])
            st.key_bytes[kid] = b["key"]
            if b["target"] == 0:
                old = acct.auth[1]
                remove_membership(st, old, M_ACCOUNT, sender)
                acct.auth = (acct.auth[0], kid) + tuple(acct.auth[2:])
                add_membership(st, kid, M_ACCOUNT, sender)
            else:
                old = acct.auth[2]
                remove_membership(st, old, M_SECOND, sender)
                acct.auth = ("key2", acct.auth[1], kid)
                add_membership(st, kid, M_SECOND, sender)
            add_membership(st, kid, M_PROVEN, sender)
        elif k == VALIDATOR_UPDATE:
            v = st.validators[sender]
            kid = key_id(b["key"])
            st.key_bytes[kid] = b["key"]
            if b["role"] == ROLE_NODE:
                v.node = (kid, height)
                add_membership(st, kid, M_NODE, sender)
            else:
                v.pending = (kid, height, enactment_round(height, self.cfg.active_validators))
                add_membership(st, kid, M_CONSENSUS, sender)
        elif k == MULTISIG_REGISTER:
            if acct.auth is not None:
                if acct.auth[0] in ("key", "key2"):
                    remove_membership(st, acct.auth[1], M_ACCOUNT, sender)
                    if acct.auth[0] == "key2":
                        remove_membership(st, acct.auth[2], M_SECOND, sender)
                else:
                    for kid in acct.auth[2]:
                        remove_membership(st, kid, M_MEMBER, sender)
            kids = []
            for key in b["keys"]:
                kid = key_id(key)
                kids.append(kid)
                st.key_bytes[kid] = key
                add_membership(st, kid, M_MEMBER, sender)
            acct.auth = ("multi", b["threshold"], tuple(kids))
        elif k == NAME_REGISTER:
            acct.name = b["name"]
            st.names[b["name"]] = NameRec(sender, height)
        elif k == NAME_CLAIM:
            holder = get_account(st, b["holder"])
            holder.name = None
            holder.nonce += 1
            rec = st.names[b["name"]]
            rec.holder = sender
            rec.transfers += 1
            rec.last_claim = height
            acct.name = b["name"]
        elif k == SHARE_DECLARE:
            st.validators[sender].terms = (b["share_bp"], b["days"], b["payout"], height)


# ======================================================================================
# 4b. Rounds, blocks and the genesis block (blocks.md, economics.md, votes.md, genesis.md)
# ======================================================================================

HEADER_LEN_249 = 249
BLOCK_WITNESS_GENESIS = b"\x00\x00\x00"


@dataclass
class Header:
    """Header version 1 (blocks.md), 249 bytes."""

    timestamp: int
    height: int
    previous: bytes
    number_of_transactions: int
    total_fee: int
    reward: int
    payload_length: int
    payload_root: bytes
    witness_root: bytes
    economics_hash: bytes
    producer: bytes
    version: int = 1
    max_height_previously_forged: int = 0
    max_height_prevoted: int = 0
    validator_set_hash: bytes = ZERO32

    def encode(self) -> bytes:
        return (
            u8(self.version) + u32(self.timestamp) + u32(self.height) + self.previous
            + u32(self.number_of_transactions) + u128(self.total_fee) + u128(self.reward)
            + u32(self.payload_length) + self.payload_root + self.witness_root
            + self.economics_hash + self.producer
            + u32(self.max_height_previously_forged) + u32(self.max_height_prevoted)
            + self.validator_set_hash
        )

    def block_id(self) -> bytes:
        return th(T_BLOCK_ID, self.encode())


def decode_header(data: bytes) -> Header:
    want = HEADER_LEN_249
    if len(data) != want:
        raise Refusal("truncated" if len(data) < want else "trailing_bytes")
    r = Reader(data)
    version = r.int(1)
    if version != 1:
        raise Refusal("header_version_unlisted")
    h = Header(
        timestamp=r.int(4), height=r.int(4), previous=r.take(32), number_of_transactions=r.int(4),
        total_fee=r.int(16), reward=r.int(16), payload_length=r.int(4), payload_root=r.take(32),
        witness_root=r.take(32), economics_hash=r.take(32), producer=r.take(32), version=version,
        max_height_previously_forged=r.int(4), max_height_prevoted=r.int(4), validator_set_hash=r.take(32),
    )
    return h


def economics_hash(burned_fees: int, donations: List[Tuple[bytes, int]], producer: bytes, payout: int) -> bytes:
    """economics.md, The economic-results hash.  The donations are hashed in ascending address order."""
    ds = sorted(donations)
    body = u128(burned_fees) + u8(len(ds)) + b"".join(a + u128(m) for a, m in ds) + producer + u128(payout)
    return th(T_ECONOMICS, body)


@dataclass
class Block:
    header: Header
    witness: bytes
    txs: List[Tx]

    def encode(self, sc: SigContext) -> bytes:
        out = self.header.encode() + self.witness
        ts = [encode_t(tx, sc) for tx in self.txs]
        return out + b"".join(u32(len(t)) for t in ts) + b"".join(ts)


@dataclass
class BlockResult:
    block_id: bytes
    reward: int
    total_fee: int
    burned_fees: int
    donations: List[Tuple[bytes, int]]
    forger_payout: int
    economics: bytes
    txids: List[bytes]


def block_witness(sig: Optional[bytes]) -> bytes:
    sig = sig if sig is not None else bytes(SIG_LEN)
    return u8(SCHEME_MLDSA65) + u16(len(sig)) + sig


def assemble_genesis(txs: List[Tx], ceremony: bytes, chain_id: int) -> Block:
    """The genesis block of genesis.md (Header and witness) around the given transactions.  It
    applies no rule: `ChainModel.apply_genesis` judges the transactions."""
    sc = SigContext(chain_id, ceremony)
    ids = [txid_of(encode_u(t, sc)) for t in txs]
    ws = [th(T_WITNESS_LEAF, encode_w(t, sc, i)) for t, i in zip(txs, ids)]
    header = Header(
        timestamp=0, height=1, previous=ceremony, number_of_transactions=len(txs), total_fee=0, reward=0,
        payload_length=sum(len(encode_t(t, sc)) for t in txs), payload_root=merkle_root(ids),
        witness_root=merkle_root(ws), economics_hash=economics_hash(0, [], ZERO32, 0), producer=ZERO32,
    )
    return Block(header, BLOCK_WITNESS_GENESIS, txs)


class ChainModel(Model):
    """Rounds, blocks and the genesis block on top of the transaction rules."""

    # ---- votes and ranking (votes.md sections 2 to 4) -----------------------------------

    def vote_weights(self, st: State) -> Dict[bytes, int]:
        """Weight of each validator account at a snapshot, a pure function of the state."""
        S = supply_now(st)
        threshold = mul_div(S, self.cfg.supply_threshold_bp, 10_000)
        w: Dict[bytes, int] = {}
        for addr, a in st.accounts.items():
            if not a.vote:
                continue
            v = st.validators.get(addr)
            if v is not None and v.status != 2:
                continue  # a validator account carries no weight
            B = a.root()
            if B > threshold:
                continue
            for (name, _), share in zip(a.vote, split_shares(B, [bp for _, bp in a.vote])):
                rec = st.names.get(name)
                if rec is None or rec.holder not in st.validators:
                    continue
                w[rec.holder] = w.get(rec.holder, 0) + share
        return w

    def start_round(self, st: State, number: int, parent: Optional[Tuple[int, int]] = None) -> None:
        """blocks.md, Round start: rank, seat, enact pending keys, shuffle, zero the counts.

        By height the start is made after the last block of the previous round and a pending key is
        enacted when its stored round is `number`.  By slot the start is made on the state after the
        parent (`parent` is the parent's height and round) before the block that opens the round is
        judged, and a pending key is enacted when `pending_key_due` says so."""
        weights = self.vote_weights(st)
        AV = self.cfg.active_validators
        # finality.md section 11: the election check of the start, on the state after the parent; the model
        # carries no gated set change and stops where one would be recorded
        FIN.refuse_unmodelled_change(self.cfg, st, number, weights)
        if self.cfg.rules_from and st.round.seated:
            # finality.md section 4: on a network that enforces finality the set seated by the genesis state is
            # sequence 0 and the set changes only through the gated set change (section 11, not modelled here): a
            # round start ranks the seated validators among themselves and seats the same set
            seated = sorted(st.round.seated, key=lambda a: (-weights.get(a, 0), a))
        else:
            ranked = sorted((a for a, v in st.validators.items() if v.status == 0),
                            key=lambda a: (-weights.get(a, 0), a))
            if len(ranked) < AV:
                raise Refusal("round_start_failed")
            seated = ranked[:AV]
        for v in st.validators.values():
            if v.pending is None:
                continue
            due = (pending_key_due(v.pending[1], parent, number) if self.cfg.rounds_by_slot
                   else v.pending[2] == number)
            if due:
                FIN.enact_key(st, v.account, v.consensus[0], number)   # the key history of the rules state
                v.consensus = (v.pending[0], v.pending[1])
                v.pending = None
        idx = forging_order(AV, number)
        st.round = RoundState(number, seated, [seated[i] for i in idx], {})

    def round_of(self, height: int) -> int:
        return (height - 1) // self.cfg.active_validators + 1

    def round_of_slot(self, slot: int) -> int:
        """Rounds by slot from a fresh genesis (the genesis block is in slot 0 and in round 1):
        round `1 + slot div N`, a function of the slot alone."""
        return 1 + slot // self.cfg.active_validators

    def scheduled(self, st: State, slot: int) -> bytes:
        return st.round.order[slot % self.cfg.active_validators]

    def reward_for(self, st: State, producer: bytes) -> int:
        """economics.md, Rewards.  By slot a validator has one slot per round, so the reward is always the
        tier of the seated rank and the secondary reward is read by no block."""
        if not self.cfg.rounds_by_slot and st.round.produced.get(producer, 0) > 0:
            return self.cfg.reward_secondary
        rank = st.round.seated.index(producer) + 1
        return self.cfg.reward_tiers[self.cfg.tier(rank)]

    # ---- the genesis block ---------------------------------------------------------------

    GROUP_ORDER = {GENESIS_ISSUE: 1, MULTISIG_REGISTER: 2, NAME_REGISTER: 3, VALIDATOR_REGISTER: 4}

    def apply_genesis(self, txs: List[Tx], ceremony: bytes) -> Tuple[State, Block]:
        """genesis.md.  Returns the state after the block and the (unsigned-header) block."""
        st = State()
        sc = SigContext(self.cfg.chain_id, ceremony)
        last_group = 0
        last_sender: Dict[int, bytes] = {}
        last_recipient: Optional[bytes] = None
        issued = 0
        validators = 0
        closed_issue = False
        for tx in txs:
            grp = self.GROUP_ORDER.get(tx.kind)
            if grp is None:
                # Same rule as decode_t(genesis=True), for transactions that were decoded without it.
                raise Refusal("genesis_type_not_allowed")
            if grp < last_group:
                raise Refusal("genesis_order")
            if grp > 1 and not closed_issue:
                closed_issue = True
                if issued != self.cfg.genesis_supply:
                    raise Refusal("genesis_supply")
            if tx.fee != 0:
                raise Refusal("genesis_fee")
            last_group = grp
            if grp in (2, 3, 4):
                if last_sender.get(grp) is not None and tx.sender <= last_sender[grp]:
                    raise Refusal("genesis_order")
                last_sender[grp] = tx.sender
            if grp == 1:
                lines = tx.body["lines"]
                if lines and last_recipient is not None and lines[0][0] <= last_recipient:
                    raise Refusal("not_increasing")
                if lines:
                    last_recipient = lines[-1][0]
                for _, amt in lines:
                    issued = checked(issued + amt)
            if grp == 4:
                validators += 1
            self.apply_tx(st, tx, 1, ceremony)
        if not closed_issue and issued != self.cfg.genesis_supply:
            raise Refusal("genesis_supply")
        if validators != self.cfg.active_validators:
            raise Refusal("genesis_validator_count")
        block = assemble_genesis(txs, ceremony, self.cfg.chain_id)
        header = block.header
        bid = header.block_id()
        st.height, st.last_id, st.last_timestamp, st.genesis_hash = 1, bid, 0, bid
        self.start_round(st, 1)
        if self.cfg.fields_from:
            st.fin = FIN.anchor(self.cfg, st)
        self.check_conservation(st)
        return st, block

    # ---- forging and applying a block ----------------------------------------------------

    def forge_block(self, st: State, txs: List[Tx], timestamp: int, producer: Optional[bytes] = None,
                    sig: Optional[bytes] = None) -> Block:
        """Build the block that the rules say the producer of the slot makes: every header field
        is computed from the state and the transactions.  Does not apply the block."""
        cfg = self.cfg
        sc = SigContext(cfg.chain_id, st.genesis_hash)
        height = st.height + 1
        slot = timestamp // cfg.block_time
        work = st.copy()
        self._ensure_round(work, height, slot)
        producer = producer or self.scheduled(work, slot)
        us = [encode_u(t, sc) for t in txs]
        ids = [txid_of(u) for u in us]
        ts = [encode_t(t, sc) for t in txs]
        ws = [th(T_WITNESS_LEAF, encode_w(t, sc, i)) for t, i in zip(txs, ids)]
        total_fee = checked(sum(t.fee for t in txs))
        burned = sum(self.burned_part(t.fee) for t in txs)
        reward = self.reward_for(work, producer)
        dons = [(a, mul_div(reward, bp, 10_000)) for a, bp in cfg.donations]
        payout = reward - sum(m for _, m in dons) + total_fee - burned
        header = Header(
            timestamp=timestamp, height=height, previous=st.last_id, number_of_transactions=len(txs),
            total_fee=total_fee, reward=reward, payload_length=sum(len(t) for t in ts),
            payload_root=merkle_root(ids), witness_root=merkle_root(ws),
            economics_hash=economics_hash(burned, dons, producer, payout), producer=producer,
        )
        if cfg.fields_from:  # the honest fields of the lift, over the state the block extends
            header.max_height_previously_forged, header.max_height_prevoted = FIN.honest_fields(cfg, work, producer)
            header.validator_set_hash = FIN.set_hash(cfg, work)
        if sig is None:
            sig = standin_signature(sc.block_message(header.block_id()))
        return Block(header, block_witness(sig), txs)

    def _ensure_round(self, st: State, height: int, slot: Optional[int] = None) -> None:
        """Make `st` hold the round of the block at `height` (in `slot`, which rounds by slot need): by
        slot the block that opens a round does the round start first, on the state after its parent."""
        if self.cfg.rounds_by_slot:
            number = self.round_of_slot(slot)
            if number > st.round.number:
                self.start_round(st, number, (st.height, st.round.number))
        elif st.round.number != self.round_of(height):
            self.start_round(st, self.round_of(height))

    def apply_block(self, st: State, block: Block) -> Tuple[State, BlockResult]:
        """blocks.md, Validity: the first failing row names the refusal.  Returns the new state;
        `st` is not modified."""
        cfg = self.cfg
        h = block.header
        new = st.copy()
        sc = SigContext(cfg.chain_id, st.genesis_hash)
        # 1 to 3
        if h.height != st.height + 1:
            raise Refusal("bad_height")
        if h.previous != st.last_id:
            raise Refusal("bad_previous")
        if h.version != 1:
            raise Refusal("header_version_unlisted")
        if not cfg.fields_from and (h.max_height_previously_forged or h.max_height_prevoted
                                    or h.validator_set_hash != ZERO32):
            raise Refusal("reserved_field_nonzero")
        # 4, 5
        slot = h.timestamp // cfg.block_time
        if slot <= st.last_timestamp // cfg.block_time:
            raise Refusal("bad_slot")
        self._ensure_round(new, h.height, slot)
        if h.producer != self.scheduled(new, slot) or h.producer not in new.validators:
            raise Refusal("wrong_producer")
        # 5a, from the lift: rules 1 and 4 of finality.md section 5, then rules 2 and 3 on a chain that enforces
        if cfg.fields_from:
            code = FIN.judge_header(cfg, new, h)
            if code is not None:
                raise Refusal(code)
        # 6, in the order of blocks.md
        ids = [txid_of(encode_u(t, sc)) for t in block.txs]
        ts = [encode_t(t, sc) for t in block.txs]
        if h.payload_length != sum(len(t) for t in ts):
            raise Refusal("payload_length_mismatch")
        if len(block.txs) > cfg.max_transactions:
            raise Refusal("too_many_transactions")
        if h.number_of_transactions != len(block.txs):
            raise Refusal("truncated" if h.number_of_transactions > len(block.txs) else "trailing_bytes")
        if h.payload_length > cfg.max_payload:
            raise Refusal("payload_too_large")
        total_fee = checked(sum(t.fee for t in block.txs))
        if h.total_fee != total_fee:
            raise Refusal("total_fee_mismatch")
        if h.payload_root != merkle_root(ids):
            raise Refusal("payload_root_mismatch")
        ws = [th(T_WITNESS_LEAF, encode_w(t, sc, i)) for t, i in zip(block.txs, ids)]
        if h.witness_root != merkle_root(ws):
            raise Refusal("witness_root_mismatch")
        # 7
        if len(block.witness) < 3 or block.witness[0] != SCHEME_MLDSA65:
            raise Refusal("bad_scheme")
        if int.from_bytes(block.witness[1:3], "little") != SIG_LEN or len(block.witness) != 3 + SIG_LEN:
            raise Refusal("bad_signature_length")
        bid = h.block_id()
        ckid = new.validators[h.producer].consensus[0]
        if not self.verifier(sc.block_message(bid), new.key_bytes.get(ckid), block.witness[3:]):
            raise Refusal("bad_block_signature")
        # 8
        burned = 0
        for tx in block.txs:
            res = self.apply_tx(new, tx, h.height, st.genesis_hash)
            burned += res.burned
        # 9
        reward = self.reward_for(new, h.producer)
        dons = [(a, mul_div(reward, bp, 10_000)) for a, bp in cfg.donations]
        payout = checked(reward - sum(m for _, m in dons) + total_fee - burned)
        if h.reward != reward:
            raise Refusal("bad_reward")
        eco = economics_hash(burned, dons, h.producer, payout)
        if h.economics_hash != eco:
            raise Refusal("bad_economics")
        # effects of the block
        credit(new, h.producer, payout)
        for a, m in dons:
            credit(new, a, m)
        root = new.supply[ROOT]
        root["issued"] = checked(root["issued"] + reward)
        root["burned"] = checked(root["burned"] + burned)
        root["block_rewards"] += reward
        root["burned_fees"] += burned
        root["donations"] += sum(m for _, m in dons)
        v = new.validators[h.producer]
        v.produced += 1
        v.forged_fees += total_fee
        v.burned_fees += burned
        v.forged_rewards += reward
        v.donations += sum(m for _, m in dons)
        v.last_block = bid
        new.round.produced[h.producer] = new.round.produced.get(h.producer, 0) + 1
        # missed slots (state.md): strictly between the parent's slot and this one
        parent_slot = st.last_timestamp // cfg.block_time
        if cfg.rounds_by_slot:
            new.missed = self._missed_by_slot(st, new, parent_slot, slot)
        else:
            new.missed = [(s * cfg.block_time, self.scheduled(new, s)) for s in range(parent_slot + 1, slot)]
        new.height, new.last_id, new.last_timestamp = h.height, bid, h.timestamp
        if cfg.fields_from:  # the tally step is the last step of a block: the votes of its header, the record
            FIN.apply_header(cfg, new, h)
        # 10
        self.check_conservation(new)
        if not cfg.rounds_by_slot and h.height % cfg.active_validators == 0:
            self.start_round(new, self.round_of(h.height + 1))
        return new, BlockResult(bid, reward, total_fee, burned, dons, payout, eco, ids)

    def _missed_by_slot(self, before: State, new: State, parent_slot: int, slot: int) -> list:
        """state.md, Missed slots, under rounds by slot: each slot strictly between the parent's and the
        block's is assigned by its own round, to the validator at the producer index of the slot in that
        round's forging order.  The round is the parent's (`before`), the block's (`new`), or a round
        between them that no block opened, whose order is the shuffle of the block's seated validators
        for that round number."""
        N = self.cfg.active_validators
        out = []
        cache: Dict[int, List[bytes]] = {}
        for s in range(parent_slot + 1, slot):
            rnd = self.round_of_slot(s)
            if rnd == new.round.number:
                order = new.round.order
            elif rnd == before.round.number:
                order = before.round.order
            else:
                if rnd not in cache:
                    cache[rnd] = [new.round.seated[i] for i in forging_order(N, rnd)]
                order = cache[rnd]
            out.append((s * self.cfg.block_time, order[s % N]))
        return out

    def check_conservation(self, st: State) -> None:
        for asset, rec in st.supply.items():
            if rec["hosted"] != rec["issued"] - rec["burned"] - rec["migrated_out"]:
                raise Refusal("conservation_violation", f"height {st.height}")
        # model self-check: the accumulated counter equals the sum of the balances
        total = sum(a.balances.get(ROOT, 0) for a in st.accounts.values())
        if total != st.supply[ROOT]["hosted"]:
            raise Refusal("conservation_violation", "hosted differs from the sum of balances")


def replay(model: "ChainModel", state: State, blocks: List[Block]) -> Tuple[State, ChainDigest]:
    """Apply blocks one after the other from `state`, feeding the running digest.  The digest starts
    with the height of `state`; returns the last state and the digest."""
    cd = ChainDigest()
    cd.update(state)
    for blk in blocks:
        state, _ = model.apply_block(state, blk)
        cd.update(state)
    return state, cd


# ======================================================================================
# 5. CSD-2, the canonical state digest  (state.md)
# ======================================================================================

CSD_SECTIONS = ["blocks", "supply", "rounds", "missed", "accounts", "validators", "key_index", "names"]


def _name_field(n: Optional[bytes]) -> bytes:
    return b"\x00" if n is None else u8(len(n)) + n


def _auth_field(a: Optional[tuple]) -> bytes:
    if a is None:
        return b"\x00"
    if a[0] == "key":
        return b"\x01" + a[1]
    if a[0] == "key2":
        return b"\x02" + a[1] + a[2]
    return b"\x03" + u8(a[1]) + u8(len(a[2])) + b"".join(a[2])


def _vote_field(v) -> bytes:
    if not v:
        return b"\x00"
    return u8(len(v)) + b"".join(_name_field(n) + u16(bp) for n, bp in v)


def csd2_payloads(st: State) -> List[Tuple[str, bytes]]:
    """The section payloads of state.md, in order: the eight sections and, from the lift of a chain with
    finality.fieldsFrom, the ninth (the finality section), and on a chain with finality.rulesFrom also the tenth
    (the finality-rules section)."""
    out: List[Tuple[str, bytes]] = []
    out.append(("blocks", u32(st.height) + st.last_id + u32(st.last_timestamp)))

    sup = u32(len(st.supply))
    for asset in sorted(st.supply):
        r = st.supply[asset]
        sup += asset + u128(r["issued"]) + u128(r["burned"]) + u128(r["migrated_out"]) + u128(r["hosted"])
        if asset == ROOT:
            sup += u128(r["block_rewards"]) + u128(r["burned_fees"]) + u128(r["donations"])
    out.append(("supply", sup))

    rd = st.round
    prod = sorted((a, n) for a, n in rd.produced.items() if n > 0)
    out.append((
        "rounds",
        u32(rd.number) + u32(len(rd.seated)) + b"".join(rd.seated)
        + u32(len(rd.order)) + b"".join(rd.order)
        + u32(len(prod)) + b"".join(a + u32(n) for a, n in prod),
    ))

    out.append(("missed", u32(len(st.missed)) + b"".join(u32(t) + a for t, a in st.missed)))

    accts = sorted((a, acc) for a, acc in st.accounts.items() if acc.exists())
    pay = u32(len(accts))
    for addr, acc in accts:
        bal = sorted((k, v) for k, v in acc.balances.items() if v > 0)
        pay += (addr + u64(acc.nonce) + u32(len(bal)) + b"".join(k + u128(v) for k, v in bal)
                + _auth_field(acc.auth) + _name_field(acc.name) + _vote_field(acc.vote)
                + u8(1 if acc.ever_validator else 0))
    out.append(("accounts", pay))

    vals = sorted(st.validators.items())
    pay = u32(len(vals))
    for addr, v in vals:
        pend = b"\x00" if v.pending is None else b"\x01" + v.pending[0] + u32(v.pending[1]) + u32(v.pending[2])
        terms = (b"\x00" if v.terms is None
                 else b"\x01" + u16(v.terms[0]) + u8(v.terms[1]) + v.terms[2] + u32(v.terms[3]))
        last = b"\x00" if v.last_block is None else b"\x01" + v.last_block
        pay += (addr + _name_field(v.name) + v.consensus[0] + u32(v.consensus[1]) + v.node[0] + u32(v.node[1])
                + pend + u8(v.status) + u32(v.resigned_at) + terms + u32(v.registered) + u32(v.produced)
                + u128(v.forged_fees) + u128(v.burned_fees) + u128(v.forged_rewards) + u128(v.donations) + last)
    out.append(("validators", pay))

    kis = sorted((k, s) for k, s in st.key_index.items() if s)
    pay = u32(len(kis))
    for kid, s in kis:
        ms = sorted(s)
        pay += kid + u32(len(ms)) + b"".join(u8(c) + h for c, h in ms)
    out.append(("key_index", pay))

    nm = sorted(st.names.items())
    pay = u32(len(nm))
    for name, r in nm:
        pay += _name_field(name) + r.holder + u32(r.registered) + u32(r.transfers) + u32(r.last_claim)
    out.append(("names", pay))
    if st.fin is not None and st.height >= 2:   # from the lift (state.md, The finality section)
        out.append(("finality", FIN.tally_payload(st)))
    if FIN.rules_written(st):   # from the lift of a chain that enforces (state.md, The finality-rules section)
        out.append(("finality-rules", FIN.rules_payload(st)))
    return out


def csd2_section_hash(name: str, payload: bytes) -> bytes:
    nb = name.encode("ascii")
    return th(T_CSD_SECTION, u8(len(nb)) + nb + payload)


def csd2_height_digest(height: int, section_hashes: List[bytes]) -> bytes:
    return th(T_CSD_HEIGHT, u32(height) + b"".join(section_hashes))


def csd2_chain_digest(prev: bytes, height_digest: bytes) -> bytes:
    return th(T_CSD_CHAIN, prev + height_digest)


@dataclass
class Csd2:
    sections: List[Tuple[str, bytes]]
    section_hashes: List[bytes]
    height_digest: bytes


def csd2(st: State) -> Csd2:
    """The digest of one state: the sections, their hashes and the height digest."""
    secs = csd2_payloads(st)
    hs = [csd2_section_hash(n, p) for n, p in secs]
    return Csd2(secs, hs, csd2_height_digest(st.height, hs))


class ChainDigest:
    """The running digest over heights: chain_digest(0) is 32 zero bytes."""

    def __init__(self) -> None:
        self.value = ZERO32
        self.history: List[Tuple[int, bytes, bytes]] = []

    def update(self, st: State) -> bytes:
        d = csd2(st).height_digest
        self.value = csd2_chain_digest(self.value, d)
        self.history.append((st.height, d, self.value))
        return self.value
