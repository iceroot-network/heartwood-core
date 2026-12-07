"""Bech32m (BIP-350) text coding, with the refusal codes of docs/spec/primitives.md.

Adapted from the BIP-350 reference implementation:
  Copyright (c) 2017, 2020 Pieter Wuille
  Released under the MIT licence (see NOTICE in this directory).

The refusal order is the one of the specification (address text, table of
parsing checks): mixed_case, then bad_format, then bad_checksum.
"""

BECH32M_CONST = 0x2BC830A3
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
MAX_LENGTH = 90
CHECKSUM_LENGTH = 6


class Bech32Error(ValueError):
    """code is the stable refusal code."""

    def __init__(self, code, detail=""):
        super().__init__(code + (": " + detail if detail else ""))
        self.code = code


def polymod(values):
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ value
        for i in range(5):
            chk ^= generator[i] if ((top >> i) & 1) else 0
    return chk


def hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def verify_checksum(hrp, data):
    return polymod(hrp_expand(hrp) + data) == BECH32M_CONST


def create_checksum(hrp, data):
    values = hrp_expand(hrp) + data
    pm = polymod(values + [0] * CHECKSUM_LENGTH) ^ BECH32M_CONST
    return [(pm >> 5 * (5 - i)) & 31 for i in range(CHECKSUM_LENGTH)]


def encode(hrp, data):
    """Text for a lowercase hrp and a list of 5-bit symbols."""
    if not hrp or any(ord(c) < 33 or ord(c) > 126 for c in hrp):
        raise Bech32Error("bad_format", "hrp")
    if hrp != hrp.lower():
        raise Bech32Error("mixed_case", "hrp must be lowercase to encode")
    if any(not 0 <= d < 32 for d in data):
        raise Bech32Error("bad_format", "symbol out of range")
    combined = data + create_checksum(hrp, data)
    text = hrp + "1" + "".join(CHARSET[d] for d in combined)
    if len(text) > MAX_LENGTH:
        raise Bech32Error("bad_format", "longer than 90")
    return text


def decode(text):
    """Return (hrp, data symbols without the checksum), or raise Bech32Error."""
    # 1. mixed case (only ASCII letters count)
    has_lower = any("a" <= c <= "z" for c in text)
    has_upper = any("A" <= c <= "Z" for c in text)
    if has_lower and has_upper:
        raise Bech32Error("mixed_case")
    # 2. format
    if any(ord(c) < 33 or ord(c) > 126 for c in text):
        raise Bech32Error("bad_format", "character out of range")
    if len(text) > MAX_LENGTH:
        raise Bech32Error("bad_format", "longer than 90")
    text = text.lower()
    pos = text.rfind("1")
    if pos < 1:
        raise Bech32Error("bad_format", "no separator or empty prefix")
    if len(text) - pos - 1 < CHECKSUM_LENGTH:
        raise Bech32Error("bad_format", "fewer than 6 data characters")
    if any(c not in CHARSET for c in text[pos + 1:]):
        raise Bech32Error("bad_format", "character outside the alphabet")
    hrp = text[:pos]
    data = [CHARSET.find(c) for c in text[pos + 1:]]
    # 3. checksum
    if not verify_checksum(hrp, data):
        raise Bech32Error("bad_checksum")
    return hrp, data[:-CHECKSUM_LENGTH]


def convertbits(data, frombits, tobits, pad=True):
    """General power-of-2 base conversion (BIP-350 reference)."""
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret
