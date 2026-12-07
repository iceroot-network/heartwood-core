"""Field rules of the asset operations (docs/spec/assets.md, "Field rules").

Each parser takes bytes, returns the parsed value, and raises a Refusal with the code of the field.
"""

from .base import Refusal, U128

# Code points a name may never contain. The table is part of the specification and is never taken from a
# Unicode library: a later Unicode version changes nothing. Inclusive ranges.
REFUSED_RANGES = (
    (0x0000, 0x001F), (0x007F, 0x009F),                    # C0 and C1 controls, DEL
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C),  # default-ignorable code points
    (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F),
    (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F),
    (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
    (0x2028, 0x2029),                                      # line and paragraph separators
    (0xFFF9, 0xFFFB),                                      # interlinear annotation characters
    (0x2800, 0x2800),                                      # braille blank
)

# The space separators (Unicode category Zs) other than U+0020. A name may hold U+0020 between visible characters
# and no other space. Like the table above this list is part of the specification.
SPACE_SEPARATORS = (0x00A0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A,
                    0x202F, 0x205F, 0x3000)

NAME_MAX, SYMBOL_MAX = 32, 12
DECIMALS_MAX = 18
URI_MIN, URI_MAX = 8, 256
URI_SCHEMES = (b"https://", b"ipfs://")
BLOCK_TIME = 8
HEADER_TIMESTAMP_MAX = 2 ** 32 - 1
LAST_SLOT = HEADER_TIMESTAMP_MAX // BLOCK_TIME  # 536,870,911
SECRET_LEN = HASH_LEN = CONTENT_HASH_LEN = 32


def is_refused(cp):
    return any(lo <= cp <= hi for lo, hi in REFUSED_RANGES)


def parse_name(b):
    """1 to 32 bytes of well-formed UTF-8 with none of the refused code points and none of the other space separators;
    U+0020 only between visible characters (not first, not last, never two in a row)."""
    if not 1 <= len(b) <= NAME_MAX:
        raise Refusal("invalid_asset_name", "length")
    try:
        text = b.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise Refusal("invalid_asset_name", "utf8") from None
    if any(is_refused(ord(c)) for c in text):
        raise Refusal("invalid_asset_name", "code point")
    if any(ord(c) in SPACE_SEPARATORS for c in text):
        raise Refusal("invalid_asset_name", "space separator")
    if text.startswith(" ") or text.endswith(" ") or "  " in text:
        raise Refusal("invalid_asset_name", "space")
    return text


def parse_symbol(b):
    """1 to 12 bytes, each in A to Z or 0 to 9."""
    if not 1 <= len(b) <= SYMBOL_MAX or any(not (0x41 <= c <= 0x5A or 0x30 <= c <= 0x39) for c in b):
        raise Refusal("invalid_asset_symbol")
    return b.decode("ascii")


def check_decimals(d):
    if not 0 <= d <= DECIMALS_MAX:
        raise Refusal("invalid_decimals")
    return d


def check_supply(s):
    if not 1 <= s <= U128:
        raise Refusal("invalid_supply")
    return s


def check_flag(f):
    if f not in (0, 1):
        raise Refusal("bad_flag")
    return f


def parse_uri(b):
    """8 to 256 bytes, each 0x21 to 0x7E, beginning with https:// or ipfs:// and longer than its prefix."""
    if not URI_MIN <= len(b) <= URI_MAX:
        raise Refusal("invalid_metadata_uri", "length")
    if any(not 0x21 <= c <= 0x7E for c in b):
        raise Refusal("invalid_metadata_uri", "character")
    prefix = next((p for p in URI_SCHEMES if b.startswith(p)), None)
    if prefix is None or len(b) <= len(prefix):
        raise Refusal("invalid_metadata_uri", "scheme")
    return b.decode("ascii")


def check_role(r):
    """Role 0 is the asset authority; the byte stays so that no later role needs a new type. Any other value is refused."""
    if r != 0:
        raise Refusal("invalid_role")
    return r


def check_unlock_slot(s):
    if s > LAST_SLOT:
        raise Refusal("invalid_unlock_slot")
    return s


DIST_MAX = 256


def check_distribution_count(n):
    if n > DIST_MAX:
        raise Refusal("count_out_of_range", "distribution list")
    return n


def check_distribution_entry(recipient, amount, previous, running, supply):
    """One entry of the distribution list, checked as it is read: the recipient strictly above the previous one
    (`invalid_distribution`, which covers a repeat), the amount at least 1 (`invalid_distribution`), and the running
    sum at most the supply (`distribution_exceeds_supply`). Returns the new running sum."""
    if previous is not None and recipient <= previous:
        raise Refusal("invalid_distribution", "order")
    if amount < 1:
        raise Refusal("invalid_distribution", "amount")
    running += amount
    if running > supply:
        raise Refusal("distribution_exceeds_supply")
    return running


def check_exit_amount(a):
    if a < 1:
        raise Refusal("invalid_exit_amount")
    return a
