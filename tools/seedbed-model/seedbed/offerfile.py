"""The off-chain file form of a swap offer (docs/spec/assets.md, "The offer file").

A JSON object {version, maker, give {assetId, amount}, want {assetId, amount}, expiryHeight, makerNonce,
witness, offerId?}: addresses in Bech32m text, AssetIDs and the witness in lowercase hex, amounts as decimal
strings of base units. A reader recomputes the offer id and refuses a file whose `offerId` differs.
"""

import json

from . import base, codec, ids
from .base import Refusal, Reader

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32M_CONST = 0x2BC830A3


def _polymod(values):
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def _hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _regroup(data, frm, to, pad):
    acc, bits, out, maxv = 0, 0, [], (1 << to) - 1
    for v in data:
        acc = (acc << frm) | v
        bits += frm
        while bits >= to:
            bits -= to
            out.append((acc >> bits) & maxv)
    if pad and bits:
        out.append((acc << (to - bits)) & maxv)
    elif not pad and (bits >= frm or (acc << (to - bits)) & maxv):
        return None
    return out


def address_text(addr, prefix):
    data = _regroup(addr, 8, 5, True)
    chk = _polymod(_hrp_expand(prefix) + data + [0] * 6) ^ BECH32M_CONST
    data += [(chk >> 5 * (5 - i)) & 31 for i in range(6)]
    return prefix + "1" + "".join(CHARSET[d] for d in data)


def parse_address(text, prefix):
    if text != text.lower() and text != text.upper():
        raise Refusal("mixed_case")
    text = text.lower()
    if not text.isascii() or "1" not in text or len(text) > 90:
        raise Refusal("bad_format")
    hrp, _, rest = text.rpartition("1")
    if not hrp or len(rest) < 6 or any(c not in CHARSET for c in rest):
        raise Refusal("bad_format")
    data = [CHARSET.index(c) for c in rest]
    if _polymod(_hrp_expand(hrp) + data) != BECH32M_CONST:
        raise Refusal("bad_checksum")
    if hrp != prefix:
        raise Refusal("wrong_network" if hrp in ("ice", "tice") else "bad_format")
    body = data[:-6]
    if len(body) != 52:
        raise Refusal("bad_length")
    raw = _regroup(body, 5, 8, False)
    if raw is None:
        raise Refusal("bad_padding")
    return bytes(raw)


def prefix_of(chain_id):
    return "ice" if chain_id == 7668 else "tice"


def to_file(offer, chain_id, with_id=True):
    pre = prefix_of(chain_id)
    f = {"version": offer["version"], "maker": address_text(offer["maker"], pre),
         "give": {"assetId": offer["give_asset"].hex(), "amount": str(offer["give_amount"])},
         "want": {"assetId": offer["want_asset"].hex(), "amount": str(offer["want_amount"])},
         "expiryHeight": offer["expiry_height"], "makerNonce": offer["maker_nonce"],
         "witness": codec.encode_witness(offer["witness"], validate=False).hex()}
    if with_id:
        f["offerId"] = ids.offer_id(offer).hex()
    return f


def _hex(text, length=None):
    """Lowercase hexadecimal text as bytes, by the rule of `primitives.md` (Hexadecimal text): a character outside `0-9a-f` is
    `bad_hex`, whatever the length; then, for a field of `length` bytes, any other length of text is `bad_length`, and for a field of
    no fixed size an odd length is `bad_hex` (the length of the decoded bytes is judged by the decoder of the field)."""
    if any(c not in "0123456789abcdef" for c in text):
        raise Refusal("bad_hex")
    if length is None:
        if len(text) % 2:
            raise Refusal("bad_hex")
    elif len(text) != 2 * length:
        raise Refusal("bad_length")
    return bytes.fromhex(text)


def from_file(f, chain_id):
    """Parse an offer file. After the shape is checked (every member present, an integer where an integer is written, text
    where text is written: otherwise `offer_file_malformed`), the fields are read in the order of the object: `version` (any
    integer other than 1 is `invalid_offer_version`), `maker`, `give.assetId`, `give.amount`, `want.assetId`, `want.amount`,
    `expiryHeight`, `makerNonce`, `witness`; then the offer's own rules (same asset, zero amount); then `offerId`, which
    when present must be the exact lowercase offer id (`offer_id_mismatch` for anything else, of any type or length). A
    field that is readable but breaks a consensus field rule keeps that rule's code (a hexadecimal text keeps those of
    `primitives.md`: `bad_hex`, `bad_length`); a field that cannot be read at all is `offer_file_malformed`."""
    is_int = lambda x: type(x) is int            # a JSON flag is not an integer
    try:
        version = f["version"]
        maker_text = f["maker"]
        give, want = f["give"], f["want"]
        give_asset, give_amount = give["assetId"], give["amount"]
        want_asset, want_amount = want["assetId"], want["amount"]
        expiry, nonce, witness_hex = f["expiryHeight"], f["makerNonce"], f["witness"]
        if not (is_int(version) and is_int(expiry) and is_int(nonce)
                and all(isinstance(x, str) for x in (maker_text, give_asset, give_amount, want_asset, want_amount, witness_hex))):
            raise TypeError
    except (KeyError, TypeError):
        raise Refusal("offer_file_malformed") from None
    if version != 1:
        raise Refusal("invalid_offer_version")
    maker = parse_address(maker_text, prefix_of(chain_id))
    ga = _hex(give_asset, 32)
    gam = base.parse_amount(give_amount)
    wa = _hex(want_asset, 32)
    wam = base.parse_amount(want_amount)
    if not 0 <= expiry <= base.U32 or not 0 <= nonce <= base.U64:
        raise Refusal("offer_file_malformed")
    raw = _hex(witness_hex)
    r = Reader(raw)
    witness = codec.decode_witness(r)
    r.done()
    codec.check_offer_carriage(witness)
    o = {"version": 1, "maker": maker, "give_asset": ga, "give_amount": gam, "want_asset": wa, "want_amount": wam,
         "expiry_height": expiry, "maker_nonce": nonce, "witness": witness}
    if ga == wa:
        raise Refusal("swap_same_asset")
    if gam < 1 or wam < 1:
        raise Refusal("amount_zero")
    if "offerId" in f and f["offerId"] != ids.offer_id(o).hex():
        raise Refusal("offer_id_mismatch")
    return o


def dumps(f):
    return json.dumps(f, sort_keys=True, separators=(",", ":"))
