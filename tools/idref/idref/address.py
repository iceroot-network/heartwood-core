"""Keys, key ids, node ids, addresses and address text (docs/spec/primitives.md)."""

from . import bech32m, tags

SCHEME_ML_DSA_65 = 0x02
PUBLIC_KEY_LEN = 1952
SIGNATURE_LEN = 3309
RHO_LEN = 32

PREFIX_MAINNET = "ice"
PREFIX_OTHER = "tice"
ADDRESS_SYMBOLS = 52

# Key roles.
ROLE_ACCOUNT, ROLE_SECOND, ROLE_CONSENSUS, ROLE_NODE = 0, 1, 2, 3
RETIRED_ROLE = 4

NETWORKS = {
    "mainnet": (7668, PREFIX_MAINNET),
    "public_test": (17668, PREFIX_OTHER),
    "development": (27668, PREFIX_OTHER),
}


class AddressError(ValueError):
    def __init__(self, code, detail=""):
        super().__init__(code + (": " + detail if detail else ""))
        self.code = code


def check_scheme(scheme):
    if scheme != SCHEME_ML_DSA_65:
        raise AddressError("bad_scheme")


def check_public_key(scheme, key):
    """Refusals, in order: bad_scheme, bad_key_length, key_t1_zero."""
    check_scheme(scheme)
    if len(key) != PUBLIC_KEY_LEN:
        raise AddressError("bad_key_length")
    if not any(key[RHO_LEN:]):
        raise AddressError("key_t1_zero")


def check_role(role):
    """Role byte: 0..3 valid; 4 retired_role; above 4 unknown_role."""
    if role == RETIRED_ROLE:
        raise AddressError("retired_role")
    if role > RETIRED_ROLE:
        raise AddressError("unknown_role")
    return role


def key_id(scheme, key):
    return tags.th(tags.KEY_ID, bytes([scheme]) + bytes(key))


def node_id(scheme, key):
    return tags.th(tags.NODE_ID, bytes([scheme]) + bytes(key))


def address(scheme, key):
    """The 32-byte address of a key (no length prefix on the key bytes)."""
    return tags.th(tags.ADDRESS, bytes([scheme]) + bytes(key))


def example_key(label):
    """Example key for a text label: first 1952 bytes of the SHA-256 stream
    over "spec-example/key/" || label (primitives.md, "Example keys")."""
    seed = ("spec-example/key/" + label).encode("utf-8")
    out = b""
    n = 0
    while len(out) < PUBLIC_KEY_LEN:
        out += tags.sha256(seed + n.to_bytes(4, "little"))
        n += 1
    return out[:PUBLIC_KEY_LEN]


def address_text(addr, prefix):
    """Bech32m text of a 32-byte address: 52 symbols, no version symbol."""
    if len(addr) != 32:
        raise AddressError("bad_length")
    if prefix not in (PREFIX_MAINNET, PREFIX_OTHER):
        raise AddressError("bad_format", "prefix")
    data = bech32m.convertbits(list(addr), 8, 5, True)
    assert len(data) == ADDRESS_SYMBOLS
    return bech32m.encode(prefix, data)


def parse_address_text(text, expected_prefix):
    """Return the 32 address bytes, or raise AddressError with the first
    failing check of the specification's table:
    mixed_case, bad_format, bad_checksum, wrong_network, bad_length, bad_padding.
    """
    try:
        hrp, data = bech32m.decode(text)
    except bech32m.Bech32Error as e:
        raise AddressError(e.code, str(e)) from None
    if hrp in (PREFIX_MAINNET, PREFIX_OTHER):
        if hrp != expected_prefix:
            raise AddressError("wrong_network")
    else:
        raise AddressError("bad_format", "prefix")
    if len(data) != ADDRESS_SYMBOLS:
        raise AddressError("bad_length")
    # The last symbol carries 4 padding bits, which must be zero.
    if data[-1] & 0x0F:
        raise AddressError("bad_padding")
    raw = bech32m.convertbits(data, 5, 8, False)
    if raw is None or len(raw) != 32:
        raise AddressError("bad_padding")
    return bytes(raw)
