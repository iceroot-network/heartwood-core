"""Integers, tagged hashes, signing messages, strict readers and synthetic fixtures.

Everything here follows docs/spec/README.md (conventions, tag registry) and docs/spec/primitives.md
(synthetic fixtures). Integers are fixed width and little-endian.
"""

import hashlib

U8, U16, U32, U64, U128 = 2 ** 8 - 1, 2 ** 16 - 1, 2 ** 32 - 1, 2 ** 64 - 1, 2 ** 128 - 1
ROOT_ASSET = bytes(32)
SCHEME_MLDSA65 = 2
PUBLIC_KEY_LEN = 1952
SIGNATURE_LEN = 3309
MAX_TAG_LEN = 64


class Refusal(Exception):
    """A typed refusal. `code` is the stable lowercase code of the specification."""

    def __init__(self, code, detail=""):
        super().__init__(code if not detail else f"{code}: {detail}")
        self.code = code
        self.detail = detail


def u8(x):
    if not 0 <= x <= U8:
        raise ValueError("u8")
    return bytes([x])


def u16(x):
    if not 0 <= x <= U16:
        raise ValueError("u16")
    return x.to_bytes(2, "little")


def u32(x):
    if not 0 <= x <= U32:
        raise ValueError("u32")
    return x.to_bytes(4, "little")


def u64(x):
    if not 0 <= x <= U64:
        raise ValueError("u64")
    return x.to_bytes(8, "little")


def u128(x):
    if not 0 <= x <= U128:
        raise ValueError("u128")
    return x.to_bytes(16, "little")


def sha256(b):
    return hashlib.sha256(b).digest()


# Hash tags (docs/spec/README.md). Four of them belong to the asset layer.
TAGS = {
    "address": "heartwood/address/v1",
    "key_id": "heartwood/key-id/v1",
    "tx_id": "heartwood/tx-id/v1",
    "asset_id_native": "heartwood/asset-id/native/v1",
    "escrow_time_lock": "heartwood/escrow/time-lock/v1",
    "offer_id": "heartwood/offer-id/v1",
    "csd2_section": "heartwood/csd2/section/v1",
    "csd2_height": "heartwood/csd2/height/v1",
}
SIGNING_TAGS = {
    "tx": "heartwood/sign/tx/v1",
    "offer": "heartwood/sign/offer/v1",
}
ASSET_TAGS = ("heartwood/asset-id/native/v1", "heartwood/escrow/time-lock/v1", "heartwood/offer-id/v1",
              "heartwood/sign/offer/v1")


def th(tag, data):
    """TH(tag, x) = SHA-256(u8(len(tag)) || tag || x)."""
    raw = tag.encode("ascii")
    if not 0 < len(raw) <= MAX_TAG_LEN:
        raise ValueError("tag length")
    return sha256(bytes([len(raw)]) + raw + data)


def sm(tag, chain_id, context, digest):
    """SM(tag, d) = u8(len(tag)) || tag || u64 chain_id || context || d."""
    raw = tag.encode("ascii")
    if not 0 < len(raw) <= MAX_TAG_LEN or len(context) != 32 or len(digest) != 32:
        raise ValueError("signing message input")
    return bytes([len(raw)]) + raw + u64(chain_id) + context + digest


class Reader:
    """A strict reader. `take` raises `truncated` when the bytes are not there."""

    def __init__(self, data):
        self.data = bytes(data)
        self.pos = 0

    def take(self, n):
        if self.pos + n > len(self.data):
            raise Refusal("truncated")
        out = self.data[self.pos:self.pos + n]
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

    def rest(self):
        return len(self.data) - self.pos

    def done(self):
        if self.pos != len(self.data):
            raise Refusal("trailing_bytes")


# Keys and signatures come from the key provider in use (`keys.py`); the default provider gives the synthetic stand-ins of
# exact length that vectors/ac/README.md defines.
def stream(seed, n):
    out = bytearray()
    i = 0
    while len(out) < n:
        out += sha256(seed + u32(i))
        i += 1
    return bytes(out[:n])


def synth_key(label):
    """The public key of `label`, from the provider in use."""
    from . import keys
    return keys.current().key(label)


def synth_sig(key, message):
    """The signature of `message` by `key`, from the provider in use."""
    from . import keys
    return keys.current().sign(key, message)


def signature_ok(key, message, signature):
    """Whether `signature` signs `message` for `key`, as the provider in use judges it."""
    from . import keys
    return keys.current().verify(key, message, signature)


def filler_sig(key, message):
    """Bytes of the length of a signature for a place that verifies none: the stand-in stream, whatever provider is in use."""
    from . import keys
    return keys.StandIn().sign(key, message)


def address_of(key, scheme=SCHEME_MLDSA65):
    return th(TAGS["address"], u8(scheme) + key)


def key_id_of(key, scheme=SCHEME_MLDSA65):
    return th(TAGS["key_id"], u8(scheme) + key)


def account_key(label):
    """The published vectors read an account label `x` as the key label `account/x`."""
    return synth_key("account/" + label)


def account_address(label):
    return address_of(account_key(label))


def amount_text(x):
    return str(x)


def parse_amount(s):
    """A decimal string of base units, as docs/spec/primitives.md defines it."""
    if not isinstance(s, str) or not s or not s.isascii() or not s.isdigit() or (len(s) > 1 and s[0] == "0"):
        raise Refusal("bad_amount_text")
    if len(s) > 39:
        raise Refusal("amount_overflow")
    v = int(s)
    if v > U128:
        raise Refusal("amount_overflow")
    return v
