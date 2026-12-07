"""Vector classes ac-fields, ac-bodies, ac-ids and ac-fees: stateless operations on bytes and numbers."""

import hashlib

from . import base, codec, fields, ids, milestones
from .base import PUBLIC_KEY_LEN, ROOT_ASSET, SIGNATURE_LEN, Reader, Refusal
from . import desc as D
from .fees import fee_floor, fee_floor_parts
from .jsonform import body_to_json
from .params import OPS, SURCHARGE_ROOT, Params, addon_bytes

P = Params()
ROOT_UNIT = 10 ** 18


def out_of(fn, *a):
    try:
        return fn(*a)
    except Refusal as r:
        return {"error": r.code}


def h32(tag):
    return hashlib.sha256(tag.encode()).digest()


# ---------------------------------------------------------------------------------------------------------
# ac-fields

def class_fields():
    recs = []
    add = lambda op, inp, out, note=None: recs.append({"op": op, "input": inp, "output": out, **({"note": note} if note else {})})

    def name_case(b, note=None):
        r = out_of(lambda: {"ok": True, "chars": len(fields.parse_name(b))}, )
        try:
            fields.parse_name(b)
            r = {"ok": True}
        except Refusal as e:
            r = {"error": e.code}
        add("field.name", {"hex": b.hex()}, r, note)

    # lengths
    for n in (0, 1, 2, 31, 32, 33, 34, 64, 255):
        name_case(b"a" * n, f"{n} ASCII bytes")
    name_case("\u00e9".encode() * 16, "16 two-byte characters, 32 bytes")
    name_case("\u00e9".encode() * 16 + b"a", "33 bytes")
    name_case("\u20ac".encode() * 10 + "\u00e9".encode(), "32 bytes, mixed widths")
    name_case("\U0001F600".encode() * 8, "eight four-byte characters, 32 bytes")
    name_case("\U0001F600".encode() * 8 + b"a", "33 bytes")
    # every refused range: the code point before, the first, the last, the one after
    for lo, hi in fields.REFUSED_RANGES:
        for cp, why in ((lo - 1, "before"), (lo, "first"), (hi, "last"), (hi + 1, "after")):
            if cp < 0 or 0xD800 <= cp <= 0xDFFF:
                continue
            name_case(("a" + chr(cp) + "b").encode("utf-8"), f"U+{cp:04X}, {why} the range U+{lo:04X} to U+{hi:04X}")
    # inside a long range, a few more
    for cp in (0x0001, 0x001F, 0x0020, 0x007E, 0x007F, 0x0080, 0x009F, 0x00A0, 0x00AC, 0x00AE, 0x2000, 0x200A, 0x2066,
               0xFE0F, 0xFE10, 0xE0100, 0xE0FFF, 0xE1000, 0x10FFFF):
        name_case(chr(cp).encode("utf-8"), f"the single code point U+{cp:04X}")
    # ordinary text from other scripts is allowed (look-alikes are not defended in consensus)
    for text in ("Gold", "Gold Coin", "\u0410\u0412\u0421", "\u9ec4\u91d1", "\u0645\u0627\u0644", "e\u0301", "a b", "a\tb"):
        name_case(text.encode("utf-8"), "text")
    # spaces: U+0020 only between visible characters, no other space separator at all
    for text, why in ((" ", "a single space"), ("  ", "two spaces"), (" GOLD", "a leading space"), ("GOLD ", "a trailing space"),
                      ("GO LD", "one inner space"), ("GO  LD", "two inner spaces in a row"), ("G O L D", "single inner spaces"),
                      ("a b c d", "three inner spaces apart"), ("GOLD\u00a0", "a trailing no-break space"), ("A\u00a0B", "an inner no-break space"),
                      ("\u3000\u2003", "two blank separators"), ("A\u1680B", "an Ogham space mark"), ("A\u202fB", "a narrow no-break space"),
                      ("A\u205fB", "a medium mathematical space"), ("A\u180eB", "the Mongolian vowel separator"),
                      ("A\u0600B", "an Arabic number sign (a format character that is not default-ignorable)"),
                      ("\u00e9", "precomposed e with acute")):
        name_case(text.encode("utf-8"), why)
    for cp in fields.SPACE_SEPARATORS:
        name_case(("A" + chr(cp) + "B").encode("utf-8"), f"the space separator U+{cp:04X} between letters")
    for cp in (0x00A0 - 1, 0x00A0 + 1, 0x1680 - 1, 0x1680 + 1, 0x2000 - 1, 0x200A + 1, 0x202F - 1, 0x202F + 1, 0x205F - 1, 0x205F + 1, 0x3000 - 1, 0x3000 + 1):
        name_case(("A" + chr(cp) + "B").encode("utf-8"), f"U+{cp:04X}, next to a space separator")
    # malformed UTF-8
    for raw, why in ((b"\xff", "invalid byte"), (b"\xc0\x80", "overlong NUL"), (b"\xc1\xbf", "overlong"),
                     (b"\xe0\x80\x80", "overlong three bytes"), (b"\xed\xa0\x80", "surrogate U+D800"),
                     (b"\xed\xbf\xbf", "surrogate U+DFFF"), (b"\xf4\x90\x80\x80", "above U+10FFFF"),
                     (b"\xf5\x80\x80\x80", "invalid lead byte"), (b"\xc3", "truncated sequence"),
                     (b"\xe2\x82", "truncated sequence"), (b"a\x80", "stray continuation byte"), (b"\xef\xbf\xbe", "U+FFFE")):
        name_case(raw, why)

    # symbols
    def sym(b, note=None):
        try:
            fields.parse_symbol(b)
            r = {"ok": True}
        except Refusal as e:
            r = {"error": e.code}
        add("field.symbol", {"hex": b.hex()}, r, note)

    for n in (0, 1, 11, 12, 13, 32):
        sym(b"A" * n, f"{n} bytes")
    for c in (0x2F, 0x30, 0x39, 0x3A, 0x40, 0x41, 0x5A, 0x5B, 0x60, 0x61, 0x7A, 0x7B, 0x20, 0x2D, 0x5F, 0x7F, 0x80):
        sym(b"A" + bytes([c]) + b"B", f"byte 0x{c:02x} inside")
    sym("\u0410".encode(), "Cyrillic capital A")
    sym(b"AB12CD34EF56", "twelve mixed")
    sym(b"ab", "lowercase")

    # metadata uri
    def uri(b, note=None):
        try:
            fields.parse_uri(b)
            r = {"ok": True}
        except Refusal as e:
            r = {"error": e.code}
        add("field.uri", {"hex": b.hex()}, r, note)

    uri(b"https://a", "shortest https")
    uri(b"ipfs://abc", "shortest ipfs")
    uri(b"https://", "prefix only")
    uri(b"ipfs://", "prefix only")
    uri(b"https:/a", "seven bytes")
    uri(b"https://" + b"a" * 248, "256 bytes")
    uri(b"https://" + b"a" * 249, "257 bytes")
    uri(b"ipfs://" + b"a" * 249, "256 bytes")
    uri(b"ipfs://" + b"a" * 250, "257 bytes")
    uri(b"http://example.com", "http is not allowed")
    uri(b"HTTPS://example.com", "scheme is case sensitive")
    uri(b"ftp://example.com", "other scheme")
    uri(b"https://example.com/a b", "space")
    uri(b"https://example.com/\x1f", "control byte")
    uri(b"https://example.com/\x7f", "DEL")
    uri("https://example.com/\u00e9".encode(), "non-ASCII")
    uri(b"https://example.com/%C3%A9", "percent-encoded")
    uri(b"https://example.com/!~", "0x21 and 0x7e")
    uri(b"https://user:pw@host:8080/p?q=1&r=2#f", "all punctuation of a URL")
    uri(b" https://example.com", "leading space")

    # scalar fields
    for d in (0, 1, 17, 18, 19, 255):
        add("field.decimals", {"value": d}, out_of(lambda d=d: {"ok": fields.check_decimals(d)}))
    for s in (0, 1, 2, 2 ** 64, 2 ** 127, 2 ** 128 - 1):
        add("field.supply", {"value": str(s)}, out_of(lambda s=s: {"ok": str(fields.check_supply(s))}))
    for f in (0, 1, 2, 255):
        add("field.flag", {"value": f}, out_of(lambda f=f: {"ok": fields.check_flag(f)}))
    for r in (0, 1, 2, 255):
        add("field.role", {"value": r}, out_of(lambda r=r: {"ok": fields.check_role(r)}))
    for n in (0, 1, 2, 255, 256, 257, 65535):
        add("field.distribution_count", {"value": n}, out_of(lambda n=n: {"ok": fields.check_distribution_count(n)}))
    R = lambda i: i.to_bytes(32, "big")
    for note, prev, rec, amount, running, supply in (
            ("the first entry", None, R(1), 1, 0, 10), ("a recipient one above the previous", R(5), R(6), 1, 1, 10),
            ("the same recipient as the previous", R(5), R(5), 1, 1, 10), ("a recipient one below the previous", R(5), R(4), 1, 1, 10),
            ("a recipient far below the previous", R(5), R(0), 1, 1, 10),
            ("the lowest possible recipient first", None, bytes(32), 1, 0, 10), ("the highest possible recipient last", R(1), b"\xff" * 32, 1, 1, 10),
            ("byte order, not numeric text order", bytes([1]) + bytes(31), bytes([0, 255]) + bytes(30), 1, 1, 10),
            ("an amount of zero", None, R(1), 0, 0, 10), ("an amount of zero after a bad order", R(5), R(4), 0, 1, 10),
            ("the sum equals the supply", R(1), R(2), 4, 6, 10), ("the sum is one above the supply", R(1), R(2), 5, 6, 10),
            ("one entry equal to the supply", None, R(1), 10, 0, 10), ("one entry above the supply", None, R(1), 11, 0, 10),
            ("the sum passes 2^128 (no wrap)", R(1), R(2), 2 ** 128 - 1, 2, 2 ** 128 - 1),
            ("the largest amount as the first entry", None, R(1), 2 ** 128 - 1, 0, 2 ** 128 - 1),
            ("a bad order and a sum above the supply: the order is judged first", R(5), R(4), 99, 1, 10)):
        add("field.distribution_entry", {"previous_hex": None if prev is None else prev.hex(), "recipient_hex": rec.hex(),
                                          "amount": str(amount), "running_sum": str(running), "supply": str(supply)},
            out_of(lambda: {"running_sum": str(fields.check_distribution_entry(rec, amount, prev, running, supply))}), note)
    for a in (0, 1, 2, 2 ** 128 - 1):
        add("field.exit_amount", {"value": str(a)}, out_of(lambda a=a: {"ok": str(fields.check_exit_amount(a))}))
    for slot in (0, 1, 8, 1000, 2 ** 28, fields.LAST_SLOT - 1, fields.LAST_SLOT, fields.LAST_SLOT + 1, 2 ** 32 - 1):
        add("field.unlock_slot", {"value": slot}, out_of(lambda slot=slot: {"ok": fields.check_unlock_slot(slot)}),
            "the last slot a header can express is 536,870,911" if slot == fields.LAST_SLOT else None)
    for slot in (0, 1, 3600, fields.LAST_SLOT):
        add("field.unlock_time", {"slot": slot, "block_time": 8}, {"seconds_after_epoch": slot * 8})
    # amount text
    for t in ("1", "0", "340282366920938463463374607431768211455", "340282366920938463463374607431768211456",
              "01", "-1", "1e3", "", " 1", "1 ", "1.0", "\u0661", "9" * 40, "9" * 5000):
        add("field.amount_text", {"text": t}, out_of(lambda t=t: {"ok": str(base.parse_amount(t))}))
    # entry minimum
    for dec in (0, 1, 6, 8, 18):
        for whole in (1, 2, 1000, 2 ** 64 - 1):
            add("field.entry_minimum", {"decimals": dec, "min_entry_whole_units": whole},
                {"base_units": str(whole * 10 ** dec), "fits_u128": whole * 10 ** dec <= base.U128})

    # milestone loader
    import copy

    def ms(chain, entries, note):
        add("milestone.check", {"chain_id": chain, "entries": entries}, out_of(lambda: {"ok": milestones.check(chain, entries) is None}), note)

    FEAT = ["assets", "timeLocks", "htlc", "swaps"]
    first = {"height": 1, "set": {}}
    # a file that turns hash locks on enforces finality from its first entry (rule 2), unless the record is about that rule
    first_enf = {"height": 1, "set": dict(milestones.ENFORCING)}
    full = {"height": 1, "set": {**milestones.ENFORCING, **milestones.devnet_entry(1, FEAT)["set"]}}

    def mut(**changes):
        """The full entry with keys replaced (a value of the string "<absent>" removes the key)."""
        e = copy.deepcopy(full)
        for k, v in changes.items():
            key = k.replace("__", ".")
            if v == "<absent>":
                e["set"].pop(key, None)
            else:
                e["set"][key] = v
        return [e]

    ms(27668, [full], "a devnet file with every feature from height 1")
    # the bound on the fee floor: a time-locked transfer pays its surcharge for every entry
    big_fee = str(2 ** 80)
    bound = lambda tlt, entries=256, fee=big_fee, **extra: [{**full, "set": {**full["set"], "dynamicFees.minFee": fee, "timeLocks.maxEntries": entries,
                                                                             "dynamicFees.addonBytes.timeLockTransfer": tlt, **extra}}]
    ms(27668, bound(2 ** 40, 1), "a surcharge of 2^40 per entry, one entry, and a base rate of 2^80: the floor fits")
    ms(27668, bound(2 ** 40, 256), "a surcharge of 2^40 per entry, 256 entries, and a base rate of 2^80: the floor of the largest transfer overflows")
    ms(27668, bound(2 ** 40 - 1, 256), "a surcharge one below, 256 entries, a base rate of 2^80: the floor of the largest transfer still overflows")
    ms(27668, bound(2 ** 32, 256), "a surcharge of 2^32 per entry, 256 entries, a base rate of 2^80: the floor fits")
    ms(27668, bound(2 ** 40, 255), "a surcharge of 2^40 per entry, 255 entries, a base rate of 2^80: the floor of the largest transfer still fits (255 x 2^120 + 2^94)")
    ms(27668, bound(2 ** 40, 128, fee=str(2 ** 80 - 1)), "a surcharge of 2^40, 128 entries, a base rate just below 2^80: the floor fits")
    ms(27668, bound(0, 256, **{"dynamicFees.addonBytes.assetCreate": 2 ** 40}), "the largest surcharge is that of a creation, which pays for one unit")
    ms(27668, bound(0, 256, fee=str(2 ** 100), **{"dynamicFees.addonBytes.assetCreate": 2 ** 40}), "a creation's surcharge of 2^40 and a base rate of 2^100 overflow")
    ms(27668, [first_enf, milestones.devnet_entry(2, FEAT)], "every feature from height 2")
    ms(27668, [first_enf, milestones.devnet_entry(2, ["assets"]), milestones.devnet_entry(54, ["timeLocks"]), milestones.devnet_entry(80, ["htlc"]),
               milestones.devnet_entry(107, ["swaps"])], "one feature at a time, in the order of the milestones")
    ms(27668, [first_enf, milestones.devnet_entry(2, ["assets", "swaps"]), milestones.devnet_entry(9, ["timeLocks", "htlc"])], "swaps before time locks")
    ms(27668, [first, milestones.devnet_entry(2, ["assets"]), {"height": 3, "set": {"seedbed.assets": True}}], "a feature set true again")
    ms(27668, [milestones.devnet_entry(2, FEAT)], "the first entry is not at height 1")
    ms(27668, [first, {"height": 5, "set": {}}, {"height": 5, "set": {}}], "two entries at one height")
    ms(27668, [first, {"height": 5, "set": {}}, {"height": 3, "set": {}}], "heights going down")
    for h in (0, 2 ** 32, -1, "1"):
        ms(27668, [{"height": h, "set": {}}], f"height {h!r}")
    # omitted keys keep their inherited value
    ms(27668, [full, {"height": 100, "set": {"protocolVersion": 2}}], "a later entry that omits every key of the layer keeps them")
    ms(27668, [full, {"height": 100, "set": {"seedbed.assets": True}}], "a later entry names a feature again")
    # feature values
    for v in (False, None, 1, "true", 0):
        ms(27668, mut(seedbed__assets=v), f"a feature set to {v!r}")
    ms(27668, [full, {"height": 9, "set": {"seedbed.assets": False}}], "switched off later")
    ms(27668, [full, {"height": 9, "set": {"seedbed.swaps": None}}], "removed later")
    # the minimum lock
    for chain, v in ((27668, 1), (27668, 0), (27668, 10), (27668, -3), (17668, 899), (17668, 900), (7668, 899), (7668, 900), (7668, 5000)):
        ms(chain, mut(htlc__minLockBlocks=v), f"minLockBlocks {v} on chain {chain}")
    for v in (2 ** 32 - 1, 2 ** 32, 2 ** 64 - 1, 2 ** 64):
        ms(27668, mut(htlc__minLockBlocks=v), f"minLockBlocks {v}")
    ms(27668, mut(htlc__minLockBlocks="10"), "minLockBlocks as text")
    ms(27668, mut(htlc__minLockBlocks=True), "minLockBlocks as a flag")
    for v in (0, 1, 256, 257, -1, "256", 2.5, True):
        ms(27668, mut(timeLocks__maxEntries=v), f"maxEntries {v!r}")
    for v in (0, 1, 2 ** 64 - 1, 2 ** 64, -3, True, "1"):
        ms(27668, mut(timeLocks__minEntryWholeUnits=v), f"minEntryWholeUnits {v!r}")
    for v in (0, 32000, 2 ** 40, 2 ** 40 + 1, -1, 1.5, "7", None):
        ms(27668, mut(dynamicFees__addonBytes__assetCreate=v), f"addonBytes {v!r}")
    ms(27668, mut(dynamicFees__addonBytes__mint=5), "an unknown surcharge key")
    ms(27668, mut(dynamicFees__addonBytes__swap=0), "a swap with no surcharge")
    # required keys and dependencies
    required = [k for f in milestones.FEATURE_KEYS for k in milestones.FEATURE_REQUIRES[f]]
    for k in required:
        ms(27668, mut(**{k.replace(".", "__"): "<absent>"}), f"the required key {k} is absent")
    ms(27668, [first_enf, milestones.devnet_entry(2, ["htlc"])], "time locks are required for hash locks")
    ms(27668, [first, milestones.devnet_entry(2, ["timeLocks"])], "assets are required for time locks")
    ms(27668, [first, milestones.devnet_entry(2, ["swaps"])], "assets are required for swaps")
    ms(27668, [first_enf, milestones.devnet_entry(2, ["assets"]), milestones.devnet_entry(3, ["htlc"])], "hash locks before time locks")
    ms(27668, [first, milestones.devnet_entry(2, ["assets"]), {"height": 3, "set": {"seedbed.timeLocks": True, **{k: v for k, v in milestones.devnet_entry(3, ["timeLocks"])["set"].items() if k != "seedbed.timeLocks"}}}],
       "a feature entry with its keys")
    ms(27668, [first, milestones.devnet_entry(2, ["assets"]), {"height": 3, "set": {"timeLocks.maxEntries": 16}}, milestones.devnet_entry(4, ["timeLocks"])],
       "a parameter before its feature")
    ms(27668, [first, milestones.devnet_entry(2, ["assets", "timeLocks"]), {"height": 3, "set": {"timeLocks.maxEntries": 16}}], "a parameter changed after its feature")
    ms(27668, [first, {"height": 2, "set": {"htlc.minLockBlocks": 10}}], "a parameter with no feature at all")
    # the order of the checks
    ms(27668, [first, milestones.devnet_entry(3, ["timeLocks"]), {"height": 2, "set": {"timeLocks.maxEntries": 300}}],
       "a value error before the order of heights")
    ms(27668, [milestones.devnet_entry(2, FEAT), {"height": 2, "set": {}}], "the first height before the order of heights")
    ms(27668, mut(dynamicFees__addonBytes__mint=5, seedbed__assets=False), "an unknown surcharge key before a feature value")
    ms(27668, mut(seedbed__assets=False, htlc__minLockBlocks=0), "the feature value before the lock minimum (table order)")
    ms(27668, mut(htlc__minLockBlocks=0, timeLocks__maxEntries=300), "the entry limit before the lock minimum (table order)")
    ms(27668, [first, {"height": 2, "set": {"timeLocks.maxEntries": 5, "seedbed.htlc": True}}], "a parameter before its feature before a missing dependency")
    ms(27668, mut(timeLocks__maxEntries="<absent>", dynamicFees__addonBytes__timeLockClaim="<absent>"), "the first missing required key is the one reported")
    pe = [first, milestones.devnet_entry(2, ["assets"]), milestones.devnet_entry(54, ["timeLocks"])]
    p = milestones.params_at(54, 27668, pe)
    add("milestone.params_at", {"chain_id": 27668, "height": 54, "entries": pe},
        {"features": p.features, "max_entries": p.max_entries, "addon": {k: str(v) for k, v in sorted(p.addon.items())}})
    for sur, rate in ((75, 31_250_000_000_000), (1, 31_250_000_000_000), (75, 62_500_000_000_000), (1, 50_000_000_000_000),
                      (75, 7), (1, 3)):
        try:
            r = {"addon_bytes": str(addon_bytes(sur, rate))}
        except ValueError:
            r = {"error": "addon_not_exact"}
        add("fee.addon_bytes", {"surcharge_root": sur, "min_fee": str(rate)}, r)
    # the ten names of `dynamicFees.addonBytes` that config.md lists, set in a file of this layer (appended: no earlier record moves)
    ten = [n for n in milestones.CONFIG_ADDON_NAMES]
    ms(27668, mut(**{"dynamicFees__addonBytes__" + n: (0, 85, 125, 2 ** 40, 7, 1, 2, 3, 4, 5)[i] for i, n in enumerate(ten)}),
       "the ten names of config.md under dynamicFees.addonBytes, each with a value in range: the file loads")
    ms(27668, mut(dynamicFees__addonBytes__transfer=85), "the name transfer of config.md alone is a legal name")
    ms(27668, mut(dynamicFees__addonBytes__nameClaim=2 ** 40 + 1), "a name of config.md with a value above 2^40")
    ms(27668, mut(dynamicFees__addonBytes__nameClaim="7"), "a name of config.md with a value of the wrong type")
    ms(27668, mut(dynamicFees__addonBytes__vote=-1), "a name of config.md with a negative value")
    ms(27668, mut(dynamicFees__addonBytes__transfers=5), "a name that is not one of the twenty-three is unknown")
    ms(27668, mut(dynamicFees__addonBytes__transfer=2 ** 40 + 1, seedbed__assets=False),
       "a name of config.md is examined before the keys of this layer: its value error comes first")
    ms(27668, mut(dynamicFees__addonBytes__transfer=2 ** 40 + 1, dynamicFees__addonBytes__mint=5),
       "an unknown name under dynamicFees.addonBytes comes before any value")
    ms(27668, [{**full, "set": {**full["set"], "dynamicFees.minFee": str(2 ** 100), "dynamicFees.addonBytes.transfer": 2 ** 40}}],
       "a surcharge of 2^40 for a name of config.md and a base rate of 2^100 overflow the floor bound")
    ms(27668, [{**full, "set": {**full["set"], "dynamicFees.minFee": str(2 ** 80), "dynamicFees.addonBytes.transfer": 2 ** 40}}],
       "a surcharge of 2^40 for a name of config.md and a base rate of 2^80: the floor bound holds")
    # the order of the loader (assets.md section 7): config.md's checks of an entry, then this layer's rules of that entry
    # (appended: no earlier record moves)
    ms(27668, mut(seedbed__assets=False, timeLocks__maxEntries="1"), "a switch that is false and a parameter of the wrong type: the type comes first")
    ms(27668, mut(seedbed__swaps=False, dynamicFees__addonBytes__assetCreate=2 ** 41), "a switch that is false and a surcharge above 2^40: the surcharge range comes first")
    ms(27668, mut(timeLocks__maxEntries=0, htlc__minLockBlocks="10"), "an entry limit of zero and a lock minimum of the wrong type: the type of the later parameter comes first")
    ms(27668, mut(timeLocks__maxEntries=0, timeLocks__minEntryWholeUnits=0, htlc__minLockBlocks=0), "the three ranges together: the entry limit is reported")
    ms(27668, mut(seedbed__swaps=False, timeLocks__maxEntries=0), "a switch that is false before the range of a parameter")
    ms(27668, [mut(timeLocks__maxEntries=300)[0], {"height": 2, "set": {"seedbed.assets": "yes"}}], "the rules of an entry before the checks of the next entry")
    ms(27668, [{**full, "height": 2}, {"height": 1, "set": {"timeLocks.maxEntries": 300}}], "the rules of every entry before the order of heights")
    ms(27668, mut(seedbed__lifecycle=True), "a key of this layer's namespaces that no table names")
    ms(27668, mut(timeLocks__maxEntry=4), "a parameter name that is not one of the three")
    ms(27668, [{**full, "set": {**full["set"], "dynamicFees.addonBytes.transfer": 2 ** 40, "block.maxTransactionBytes": 2 ** 32 - 1}}],
       "a surcharge of 2^40 and the largest block limit with no base rate in force: no bound is checked")
    ms(27668, [{"height": 1, "set": {**full["set"], "dynamicFees.minFee": str(2 ** 100)}}, {"height": 2, "set": {"dynamicFees.addonBytes.transfer": 2 ** 40}}],
       "a base rate set by the first entry bounds a surcharge set by the second")
    ms(27668, [full, {"height": 2, "set": {"dynamicFees.addonBytes.transfer": 2 ** 40}}], "the same surcharge with no base rate in force: accepted")
    # the object `dynamicFees.addonBytes` (its names, then its values) is judged before the switches and the parameters (appended)
    ms(27668, [{"height": 1, "set": {"seedbed.assets": "yes", "dynamicFees.addonBytes.bogus": 1}}],
       "a switch of the wrong type and an unknown name under dynamicFees.addonBytes: the name comes first")
    ms(27668, [{"height": 1, "set": {"timeLocks.maxEntries": "4", "dynamicFees.addonBytes.bogus": 1}}],
       "a parameter of the wrong type and an unknown name under dynamicFees.addonBytes: the name comes first")
    # the bound on the fee floor is made where config.md's loader makes it: after config.md's checks of an entry, before this
    # layer's value rules of the entry and before the rules over the file (appended)
    over = {"dynamicFees.minFee": str(2 ** 110), "dynamicFees.addonBytes.assetCreate": 2 ** 40}
    ms(27668, [{"height": 2, "set": dict(over)}], "a first entry at height 2 whose floor overflows: the bound comes before the first-height rule")
    ms(27668, [{"height": 1, "set": dict(over)}, {"height": 1, "set": {}}], "an entry whose floor overflows, then an entry at the same height: the bound comes before the order of heights")
    ms(27668, [{"height": 1, "set": dict(over)}, {"height": 2, "set": {"timeLocks.maxEntries": 300}}],
       "an entry whose floor overflows, then an entry with an entry limit of 300: the first entry's bound comes first")
    ms(27668, bound(2 ** 40, 300), "a surcharge of 2^40 per entry, an entry limit of 300 and a base rate of 2^80: the bound comes before the range of the limit")
    ms(27668, bound(2 ** 40, 0, fee=str(2 ** 100)),
       "a surcharge of 2^40 per entry, an entry limit of 0 and a base rate of 2^100: the bound counts the surcharge once, before the range of the limit")
    ms(27668, bound(2 ** 40, 0), "a surcharge of 2^40 per entry, an entry limit of 0 and a base rate of 2^80: the floor fits and the range of the limit answers")
    # rule 2: hash locks need finality.rulesFrom in force where they become true; config.md lets only the first entry turn it on
    # (appended)
    plain = milestones.devnet_entry(1, FEAT)
    ms(27668, [plain], "every feature from height 1 on a network that does not enforce finality: hash locks need it")
    ms(27668, [{"height": 1, "set": {"finality.roundsBySlot": True, "finality.fieldsFrom": True, **plain["set"]}}],
       "every feature from height 1 on a network that lifts the finality fields without enforcing finality")
    ms(7668, [milestones.devnet_entry(1, FEAT, min_lock_blocks=900)], "every feature on the mainnet profile, a lock minimum of 900, without enforced finality")
    ms(27668, [milestones.devnet_entry(1, ["assets", "timeLocks", "swaps"])], "the features other than hash locks need no enforced finality")
    ms(27668, [first, milestones.devnet_entry(2, ["assets", "timeLocks"]), milestones.devnet_entry(9, ["htlc"])],
       "hash locks turned on by a later entry of a network that does not enforce finality")
    ms(27668, [{"height": 1, "set": {k: v for k, v in plain["set"].items() if k != "htlc.minLockBlocks"}}],
       "hash locks without enforced finality and without their lock minimum: the dependency comes before the required key")
    ms(27668, [{"height": 1, "set": {k: v for k, v in full["set"].items() if k != "htlc.minLockBlocks"}}],
       "hash locks with enforced finality and without their lock minimum: the required key")
    # rule 2 before rule 3: a feature that lacks both a dependency and a required key (appended)
    ms(27668, [{"height": 1, "set": {"seedbed.timeLocks": True}}], "time locks alone: no assets and none of their keys, the dependency is answered")
    ms(27668, [{"height": 1, "set": {"seedbed.swaps": True}}], "swaps alone: no assets and no surcharge, the dependency is answered")
    # a parameter has no default: the entry limit that no entry in force sets is written as absent (appended: the earlier record,
    # whose entries set it, is unchanged)
    p = milestones.params_at(2, 27668, pe[:2])
    add("milestone.params_at", {"chain_id": 27668, "height": 2, "entries": pe[:2]},
        {"features": p.features, "max_entries": p.max_entries, "addon": {k: str(v) for k, v in sorted(p.addon.items())}},
        "assets alone: no time locks, so the entry limit is unset and is absent (null), never 256; the surcharges of the other features are 0")
    return recs


# ---------------------------------------------------------------------------------------------------------
# ac-bodies

A32, B32, C32 = h32("a"), h32("b"), h32("c")
R32 = lambda i: i.to_bytes(32, "big")
MD = {"uri": b"https://example.org/meta.json", "content_hash": h32("doc")}


def dist(n):
    """A distribution list of n entries, recipients strictly increasing, one base unit each."""
    return [{"recipient": (i + 1).to_bytes(32, "big"), "amount": i + 1} for i in range(n)]


def sample_bodies():
    big_md = {"uri": b"https://" + b"a" * 248, "content_hash": h32("big")}
    ent = lambda n: [{"amount": 10 ** 18 + i, "recipient": h32(f"r{i}"), "unlock_slot": 1000 + i} for i in range(n)]
    off = lambda n, key=False: {"version": 1, "maker": A32, "give_asset": B32, "give_amount": 5, "want_asset": ROOT_ASSET,
                                "want_amount": 7, "expiry_height": 400, "maker_nonce": 3,
                                "witness": [codec.WitnessEntry(m, (base.synth_key("m") if key and m == 0 else b""),
                                                               base.filler_sig(base.synth_key("m"), b"x")) for m in range(n)]}
    return [
        ("asset_create", "minimum", {"name": b"a", "symbol": b"A", "decimals": 0, "supply": 1, "metadata": None}),
        ("asset_create", "typical", {"name": b"Gold Coin", "symbol": b"GLD", "decimals": 18, "supply": 10 ** 24, "metadata": MD}),
        ("asset_create", "maximum", {"name": b"n" * 32, "symbol": b"S" * 12, "decimals": 18, "supply": 2 ** 128 - 1, "metadata": big_md}),
        ("asset_create", "no metadata", {"name": "Or".encode(), "symbol": b"OR9", "decimals": 8, "supply": 21 * 10 ** 14, "metadata": None}),
        ("asset_metadata_update", "set", {"asset": A32, "metadata": MD}),
        ("asset_metadata_update", "clear", {"asset": A32, "metadata": None}),
        ("asset_metadata_update", "maximum", {"asset": A32, "metadata": big_md}),
        ("authority_propose", "asset role", {"asset": A32, "role": 0, "holder": B32}),
        ("authority_propose", "to another holder", {"asset": A32, "role": 0, "holder": C32}),
        ("authority_accept", "asset role", {"asset": A32, "role": 0}),
        ("authority_accept", "another asset", {"asset": B32, "role": 0}),
        ("authority_cancel", "asset role", {"asset": A32, "role": 0}),
        ("authority_renounce", "asset role", {"asset": A32, "role": 0}),
        ("time_lock_transfer", "one entry", {"asset": A32, "entries": ent(1)}),
        ("time_lock_transfer", "sixteen entries", {"asset": A32, "entries": ent(16)}),
        ("time_lock_transfer", "256 entries", {"asset": A32, "entries": ent(256)}),
        ("time_lock_transfer", "last slot", {"asset": A32, "entries": [{"amount": 1, "recipient": B32, "unlock_slot": fields.LAST_SLOT}]}),
        ("time_lock_claim", "one", {"asset": A32, "ids": [B32]}),
        ("time_lock_claim", "50", {"asset": A32, "ids": [h32(f"e{i}") for i in range(50)]}),
        ("time_lock_claim", "256", {"asset": A32, "ids": [h32(f"e{i}") for i in range(256)]}),
        ("htlc_lock", "minimum", {"asset": A32, "recipient": B32, "amount": 1, "hash_lock": C32, "expiry_height": 0}),
        ("htlc_lock", "typical", {"asset": ROOT_ASSET, "recipient": B32, "amount": 10 ** 18, "hash_lock": base.sha256(b"s" * 32), "expiry_height": 100000}),
        ("htlc_lock", "maximum", {"asset": A32, "recipient": B32, "amount": 2 ** 128 - 1, "hash_lock": C32, "expiry_height": 2 ** 32 - 1}),
        ("htlc_claim", "typical", {"asset": A32, "escrow_id": B32, "secret": C32}),
        ("htlc_refund", "typical", {"asset": A32, "escrow_id": B32}),
        ("swap", "one signature", {"offer": off(1)}),
        ("swap", "one signature with a carried key", {"offer": off(1, True)}),
        ("swap", "three signatures", {"offer": off(3)}),
        ("swap", "five signatures", {"offer": off(5)}),
        ("transfer", "asset transfer", {"asset": A32, "items": [{"amount": 5, "recipient": B32}, {"amount": 6, "recipient": C32}]}),
        ("burn", "asset burn", {"asset": A32, "amount": 12345}),
        ("asset_create", "one list entry", {"name": b"Gold Coin", "symbol": b"GLD", "decimals": 18, "supply": 10 ** 24, "metadata": MD,
                                            "distribution": [{"recipient": B32, "amount": 5}]}),
        ("asset_create", "256 list entries", {"name": b"n" * 32, "symbol": b"S" * 12, "decimals": 18, "supply": 2 ** 128 - 1, "metadata": big_md,
                                              "distribution": dist(256)}),
        ("asset_create", "list without metadata", {"name": b"Or", "symbol": b"OR9", "decimals": 8, "supply": 21 * 10 ** 14, "metadata": None,
                                                   "distribution": dist(16)}),
        ("asset_exit", "minimum", {"asset": A32, "amount": 1}),
        ("asset_exit", "typical", {"asset": B32, "amount": 10 ** 18}),
        ("asset_exit", "maximum", {"asset": A32, "amount": 2 ** 128 - 1}),
    ]


def decode_one(kind, data, params=P):
    r = Reader(data)
    b = codec.decode_body(kind, r, params)
    r.done()
    return b


def class_bodies():
    recs = []
    add = lambda op, inp, out, note=None: recs.append({"op": op, "input": inp, "output": out, **({"note": note} if note else {})})
    for kind, why, body in sample_bodies():
        raw = codec.encode_body(kind, body)
        add("body.encode", {"kind": kind, "body": body_to_json(kind, body)}, {"hex": raw.hex(), "length": len(raw)}, why)
        add("body.decode", {"kind": kind, "hex": raw.hex()},
            out_of(lambda: {"body": body_to_json(kind, decode_one(kind, raw))}), why)
        # trailing byte, and every truncation for bodies up to 70 bytes (a prefix of length 0 included)
        add("body.decode", {"kind": kind, "hex": (raw + b"\x00").hex()}, out_of(lambda: decode_one(kind, raw + b"\x00")), "one trailing byte")
        cuts = range(len(raw)) if len(raw) <= 70 else sorted({0, 1, 2, 3, 33, 34, 35, 36, len(raw) - 1})
        for cut in cuts:
            if cut < len(raw):
                add("body.decode", {"kind": kind, "hex": raw[:cut].hex()},
                    out_of(lambda cut=cut: {"body": body_to_json(kind, decode_one(kind, raw[:cut]))}), f"cut after {cut} bytes")
    # field refusals inside bodies, built from valid bytes with one field changed
    base_create = codec.encode_body("asset_create", {"name": b"Gold", "symbol": b"GLD", "decimals": 18, "supply": 5, "metadata": MD})
    def patch(raw, off, new):
        return raw[:off] + new + raw[off + len(new):]
    cases = [
        ("asset_create", "name length zero", b"\x00" + base_create[1:]),
        ("asset_create", "name length 33", bytes([33]) + base_create[1:]),
        ("asset_create", "name with right-to-left override", b"\x06G\xe2\x80\xaeol" + base_create[5:]),
        ("asset_create", "symbol length zero", patch(base_create, 5, b"\x00")),
        ("asset_create", "symbol length 13", patch(base_create, 5, b"\x0d")),
        ("asset_create", "symbol lowercase", patch(base_create, 6, b"gld")),
        ("asset_create", "decimals 19", patch(base_create, 9, b"\x13")),
        ("asset_create", "supply zero", patch(base_create, 10, bytes(16))),
        ("asset_create", "metadata flag 2", patch(base_create, 26, b"\x02")),
        ("asset_create", "uri length 7", patch(base_create, 27, b"\x07\x00")),
        ("asset_create", "uri length 257", patch(base_create, 27, b"\x01\x01")),
        ("asset_create", "uri with space", patch(base_create, 29, b"https://exa mple")),
        ("asset_create", "uri scheme http", patch(base_create, 29, b"http://exam")),
    ]
    for kind, why, raw in cases:
        add("body.decode", {"kind": kind, "hex": raw.hex()}, out_of(lambda: {"body": body_to_json(kind, decode_one(kind, raw))}), why)
    for why, raw in (("metadata flag 2", A32 + b"\x02"), ("metadata flag 255", A32 + b"\xff"),
                     ("uri length 7", A32 + b"\x01" + base.u16(7) + b"https:/" + bytes(32)),
                     ("uri length 257", A32 + b"\x01" + base.u16(257) + b"https://" + b"a" * 249 + bytes(32)),
                     ("uri with a space", A32 + b"\x01" + base.u16(10) + b"https://a b" [:10] + bytes(32)),
                     ("uri scheme ftp", A32 + b"\x01" + base.u16(12) + b"ftp://abcdef" + bytes(32)),
                     ("uri prefix only", A32 + b"\x01" + base.u16(8) + b"https://" + bytes(32)),
                     ("no metadata", A32 + b"\x00")):
        add("body.decode", {"kind": "asset_metadata_update", "hex": raw.hex()},
            out_of(lambda raw=raw: {"body": body_to_json("asset_metadata_update", decode_one("asset_metadata_update", raw))}), why)
    # the distribution list, built on a creation of supply 5 whose list is empty (the last two bytes are the count)
    head = base_create[:-2]
    de = lambda i, amt: R32(i) + base.u128(amt)
    dl = lambda n, entries=(): head + base.u16(n) + b"".join(entries)
    for why, raw in (("list count 0", dl(0)), ("list count 1", dl(1, [de(1, 5)])), ("list of two entries", dl(2, [de(1, 2), de(2, 3)])),
                     ("list count 256 with no entries", dl(256)), ("list count 257 with no entries", dl(257)),
                     ("list count 65535 with no entries", dl(65535)), ("list count 1 with the entry cut after its recipient", dl(1, [R32(1)])),
                     ("list count 1 with the entry cut one byte short", dl(1, [de(1, 5)[:-1]])),
                     ("list count 2 with one entry", dl(2, [de(1, 5)])), ("list entries without a count (the earlier layout)", head),
                     ("list with a trailing byte", dl(1, [de(1, 5)]) + b"\x00"),
                     ("recipients equal", dl(2, [de(1, 2), de(1, 3)])), ("recipients descending", dl(2, [de(2, 2), de(1, 3)])),
                     ("recipients in byte order, not in numeric text order", dl(2, [bytes([0, 255]) + bytes(30) + base.u128(1), bytes([1]) + bytes(31) + base.u128(1)])),
                     ("the first amount zero", dl(1, [de(1, 0)])), ("the second amount zero", dl(2, [de(1, 2), de(2, 0)])),
                     ("the sum equals the supply", dl(2, [de(1, 2), de(2, 3)])), ("the sum is one above the supply", dl(2, [de(1, 3), de(2, 3)])),
                     ("one amount above the supply", dl(1, [de(1, 6)])), ("one amount at 2^128 - 1", dl(1, [de(1, 2 ** 128 - 1)])),
                     ("the order of the second entry is judged before its amount", dl(2, [de(2, 2), de(1, 99)])),
                     ("the sum is judged before a later zero amount", dl(2, [de(1, 99), de(2, 0)]))):
        add("body.decode", {"kind": "asset_create", "hex": raw.hex()},
            out_of(lambda raw=raw: {"body": body_to_json("asset_create", decode_one("asset_create", raw))}), why)
    ex_ = lambda asset, amt: asset + base.u128(amt)
    for why, raw in (("exit of one base unit", ex_(A32, 1)), ("exit of the largest amount", ex_(A32, 2 ** 128 - 1)), ("exit amount zero", ex_(A32, 0)),
                     ("exit naming ROOT is a well-formed body (the rule refuses it)", ex_(bytes(32), 1)),
                     ("exit naming ROOT with amount zero", ex_(bytes(32), 0)), ("exit cut after the asset", A32), ("exit cut one byte short", ex_(A32, 1)[:-1]),
                     ("exit with a trailing byte", ex_(A32, 1) + b"\x00"), ("exit with the asset only 31 bytes", A32[:31])):
        add("body.decode", {"kind": "asset_exit", "hex": raw.hex()},
            out_of(lambda raw=raw: {"body": body_to_json("asset_exit", decode_one("asset_exit", raw))}), why)
    for kind, mk in (("authority_propose", lambda r: A32 + bytes([r]) + B32), ("authority_accept", lambda r: A32 + bytes([r])),
                     ("authority_cancel", lambda r: A32 + bytes([r])), ("authority_renounce", lambda r: A32 + bytes([r]))):
        for role in (0, 1, 2, 255):
            raw = mk(role)
            add("body.decode", {"kind": kind, "hex": raw.hex()}, out_of(lambda raw=raw, kind=kind: {"body": body_to_json(kind, decode_one(kind, raw))}), f"role {role}")
    tl = lambda n, e=None: A32 + base.u16(n) + b"".join(e or [])
    one = lambda amt=1, slot=5: base.u128(amt) + B32 + base.u32(slot)
    for why, raw in (("count zero", tl(0)), ("count 257", tl(257)), ("count 256 with no entries", tl(256)),
                     ("amount zero", tl(1, [one(0)])), ("slot after the last", tl(1, [one(1, fields.LAST_SLOT + 1)])),
                     ("slot at the last", tl(1, [one(1, fields.LAST_SLOT)])), ("slot u32 max", tl(1, [one(1, 2 ** 32 - 1)])),
                     ("second entry bad", tl(2, [one(), one(0)])), ("second entry slot bad", tl(2, [one(), one(1, 2 ** 31)]))):
        add("body.decode", {"kind": "time_lock_transfer", "hex": raw.hex()},
            out_of(lambda raw=raw: {"body": body_to_json("time_lock_transfer", decode_one("time_lock_transfer", raw))}), why)
    small = Params(max_entries=4)
    for n in (4, 5):
        raw = tl(n, [one() for _ in range(n)])
        add("body.decode", {"kind": "time_lock_transfer", "hex": raw.hex(), "max_entries": 4},
            out_of(lambda raw=raw: {"body": body_to_json("time_lock_transfer", decode_one("time_lock_transfer", raw, small))}),
            f"{n} entries where the milestone allows 4")
    cl = lambda n, ids_: A32 + base.u16(n) + b"".join(ids_)
    for why, raw in (("count zero", cl(0, [])), ("count 257", cl(257, [])), ("duplicate", cl(2, [B32, B32])),
                     ("duplicate far apart", cl(3, [B32, C32, B32])), ("two distinct", cl(2, [B32, C32]))):
        add("body.decode", {"kind": "time_lock_claim", "hex": raw.hex()},
            out_of(lambda raw=raw: {"body": body_to_json("time_lock_claim", decode_one("time_lock_claim", raw))}), why)
    lk = lambda amt: A32 + B32 + base.u128(amt) + C32 + base.u32(7)
    for why, raw in (("amount zero", lk(0)), ("amount one", lk(1))):
        add("body.decode", {"kind": "htlc_lock", "hex": raw.hex()},
            out_of(lambda raw=raw: {"body": body_to_json("htlc_lock", decode_one("htlc_lock", raw))}), why)
    # swap bodies
    off = next(b for k, w, b in sample_bodies() if k == "swap" and w == "one signature")["offer"]
    enc = lambda o: codec.encode_offer(o, validate=False)
    for why, fn in (("version 0", lambda o: {**o, "version": 0}), ("version 2", lambda o: {**o, "version": 2}),
                    ("same asset", lambda o: {**o, "want_asset": o["give_asset"]}), ("give amount zero", lambda o: {**o, "give_amount": 0}),
                    ("want amount zero", lambda o: {**o, "want_amount": 0}),
                    ("no witness entries", lambda o: {**o, "witness": []}),
                    ("six witness entries", lambda o: {**o, "witness": o["witness"] + [codec.WitnessEntry(m, b"", bytes(SIGNATURE_LEN)) for m in range(1, 6)]})):
        raw = enc(fn(off))
        add("body.decode", {"kind": "swap", "hex": raw.hex()},
            out_of(lambda raw=raw: {"body": body_to_json("swap", decode_one("swap", raw))}), why)
    sig = base.filler_sig(base.synth_key("m"), b"x")
    key = base.synth_key("m")
    unsigned = codec.encode_offer_unsigned({**off, "witness": []}, validate=False)
    def wit(*entries):
        return base.u8(len(entries)) + b"".join(entries)
    ent_ = lambda scheme, member, klen, key_, slen, sig_: base.u8(scheme) + base.u8(member) + base.u16(klen) + key_ + base.u16(slen) + sig_
    for why, w in (("bad scheme", wit(ent_(1, 0, 0, b"", SIGNATURE_LEN, sig))),
                   ("member out of range", wit(ent_(2, 5, 0, b"", SIGNATURE_LEN, sig))),
                   ("members not increasing", wit(ent_(2, 1, 0, b"", SIGNATURE_LEN, sig), ent_(2, 1, 0, b"", SIGNATURE_LEN, sig))),
                   ("key length 100", wit(ent_(2, 0, 100, bytes(100), SIGNATURE_LEN, sig))),
                   ("signature length 100", wit(ent_(2, 0, 0, b"", 100, bytes(100)))),
                   ("key on the second entry", wit(ent_(2, 0, 0, b"", SIGNATURE_LEN, sig), ent_(2, 1, PUBLIC_KEY_LEN, key, SIGNATURE_LEN, sig))),
                   ("key on member 1", wit(ent_(2, 1, PUBLIC_KEY_LEN, key, SIGNATURE_LEN, sig))),
                   ("weak key", wit(ent_(2, 0, PUBLIC_KEY_LEN, key[:32] + bytes(PUBLIC_KEY_LEN - 32), SIGNATURE_LEN, sig))),
                   ("key on member 0", wit(ent_(2, 0, PUBLIC_KEY_LEN, key, SIGNATURE_LEN, sig)))):
        raw = unsigned + w
        add("body.decode", {"kind": "swap", "hex": raw.hex()},
            out_of(lambda raw=raw: {"body": body_to_json("swap", decode_one("swap", raw))}), "offer witness: " + why)
    # asset-aware transfer and burn before and after the activation
    off_p = Params(features={"assets": False, "timeLocks": False, "htlc": False, "swaps": False})
    for kind, body in (("transfer", {"asset": A32, "items": [{"amount": 5, "recipient": B32}]}),
                       ("transfer", {"asset": ROOT_ASSET, "items": [{"amount": 5, "recipient": B32}]}),
                       ("burn", {"asset": A32, "amount": 5}), ("burn", {"asset": ROOT_ASSET, "amount": 5})):
        raw = codec.encode_body(kind, body)
        for label, prm in (("before the activation", off_p), ("after the activation", P)):
            add("body.decode", {"kind": kind, "hex": raw.hex(), "assets_active": prm is P},
                out_of(lambda raw=raw, prm=prm, kind=kind: {"body": body_to_json(kind, decode_one(kind, raw, prm))}),
                f"{'ROOT' if body['asset'] == ROOT_ASSET else 'another asset'} {label}")
    # whole transactions
    def txrec(d, why, params=P, params_note=None):
        tx = D.build_tx(d, params)
        raw = tx.encode(validate=False)
        inp = {"hex": raw.hex()}
        if params is not P:
            inp["features"] = params.features
        add("tx.decode", inp, out_of(lambda: {"kind": codec.decode_transaction(raw, params).kind, "length": len(raw), "txid": tx.txid().hex(),
                                               "signatures": codec.signature_count(tx)}), why)
        return raw
    for kind, why, body in sample_bodies():
        if kind in ("transfer", "burn") or why in ("maximum",) and kind == "asset_create" and False:
            continue
        d = {"kind": kind, "sender": "alice", "nonce": 2, "fee": "auto", "body": body_to_json(kind, body)}
        d["body"] = _hex_form(kind, body)
        raw = txrec(d, f"{kind}: {why}")
        add("tx.decode", {"hex": (raw + b"\x00").hex()}, out_of(lambda: codec.decode_transaction(raw + b"\x00", P)), f"{kind}: {why}, trailing byte")
    txrec({"kind": "htlc_claim", "sender": "alice", "nonce": 1, "fee": "auto", "body": _hex_form("htlc_claim", sample_bodies()[23][2])},
          "first transaction carries the key")
    txrec({"kind": "htlc_claim", "sender": "alice", "nonce": 2, "fee": "auto", "body": _hex_form("htlc_claim", sample_bodies()[23][2]),
           "signers": [{"member": 0, "carry": True}]}, "key carried at nonce 2")
    txrec({"kind": "htlc_claim", "sender": "alice", "nonce": 1, "fee": "auto", "body": _hex_form("htlc_claim", sample_bodies()[23][2]),
           "signers": [{"member": 0, "carry": False}]}, "no key at nonce 1")
    txrec({"kind": "htlc_claim", "sender": "alice", "nonce": 1, "fee": "auto", "body": _hex_form("htlc_claim", sample_bodies()[23][2]),
           "signers": [{"member": 0, "key": "bob", "carry": True}]}, "first transaction carries the key of another account")
    txrec({"kind": "asset_create", "sender": "alice", "nonce": 1, "fee": "auto", "body": _hex_form("asset_create", sample_bodies()[1][2]),
           "signers": [{"member": 0, "key": "bob", "carry": True}]}, "first transaction of a creation carries the key of another account")
    txrec({"kind": "htlc_claim", "sender": "alice", "nonce": 2, "memo": "x" * 255, "fee": "auto", "body": _hex_form("htlc_claim", sample_bodies()[23][2])},
          "full memo")
    for params in (Params(features={"assets": True, "timeLocks": False, "htlc": False, "swaps": False}),
                   Params(features={"assets": False, "timeLocks": False, "htlc": False, "swaps": False})):
        for kind, i in (("asset_create", 1), ("time_lock_claim", 17), ("htlc_claim", 23), ("swap", 25)):
            txrec({"kind": kind, "sender": "alice", "nonce": 2, "fee": "auto", "body": _hex_form(kind, sample_bodies()[i][2])},
                  f"{kind} with features {sorted(k for k, v in params.features.items() if v) or 'none'}", params)
    # envelope refusals
    good = D.build_tx({"kind": "htlc_claim", "sender": "alice", "nonce": 2, "fee": "auto",
                       "body": _hex_form("htlc_claim", sample_bodies()[23][2])}, P).encode()
    for why, raw in (("format 2", bytes([2]) + good[1:]), ("reserved type 0/1", good[:1] + base.u32(0) + base.u16(1) + good[7:]),
                     ("unknown type 3/13", good[:1] + base.u32(3) + base.u16(13) + good[7:]),
                     ("reserved group 5", good[:1] + base.u32(5) + base.u16(0) + good[7:]),
                     ("reserved group 6", good[:1] + base.u32(6) + base.u16(1) + good[7:]),
                     ("reserved group 4294967295", good[:1] + base.u32(2 ** 32 - 1) + base.u16(65535) + good[7:]),
                     ("unknown type 0/2", good[:1] + base.u32(0) + base.u16(2) + good[7:]),
                     ("unknown type 1/3", good[:1] + base.u32(1) + base.u16(3) + good[7:]),
                     ("unknown type 3/65535", good[:1] + base.u32(3) + base.u16(65535) + good[7:]),
                     ("nonce zero", good[:7] + bytes(8) + good[15:]),
                     ("memo not UTF-8", good[:63] + b"\x01\xff" + good[64:]),
                     ("empty", b""), ("too large", bytes(P.max_tx_bytes + 1))):
        inp = {"hex": raw.hex()} if len(raw) <= P.max_tx_bytes else {"zero_filled_length": len(raw)}
        add("tx.decode", inp, out_of(lambda raw=raw: {"kind": codec.decode_transaction(raw, P).kind}), "envelope: " + why)
    def full_decode(raw, params, genesis=False):
        tx = codec.decode_transaction(raw, params, genesis=genesis)
        return {"kind": tx.kind, "length": len(raw), "txid": tx.txid().hex(), "signatures": codec.signature_count(tx)}
    # the genesis block: the type decides before any later field is read; the record names the block height
    off_all = Params(features={"assets": False, "timeLocks": False, "htlc": False, "swaps": False})
    def at_height(why, raw, height, params=P):
        inp = {"hex": raw.hex(), "height": height}
        if params is not P:
            inp["features"] = params.features
        add("tx.decode", inp, out_of(lambda: full_decode(raw, params, height == 1)), "envelope: " + why)
    tx_of = lambda kind, body, nonce=2, **kw: D.build_tx({"kind": kind, "sender": "alice", "nonce": nonce, "fee": "auto",
                                                       "body": _hex_form(kind, body), **kw}, P).encode(validate=False)
    claim = sample_bodies()[23][2]
    at_height("an asset-layer transaction in the genesis block", good, 1)
    at_height("the same transaction above the genesis block", good, 2)
    at_height("a TRANSFER in the genesis block", tx_of("transfer", {"asset": ROOT_ASSET, "items": [{"amount": 5, "recipient": B32}]}), 1)
    at_height("a BURN in the genesis block", tx_of("burn", {"asset": ROOT_ASSET, "amount": 5}), 1)
    at_height("a swap in the genesis block", tx_of("swap", sample_bodies()[25][2]), 1)
    at_height("nonce zero in the genesis block: the type decides first", good[:7] + bytes(8) + good[15:], 1)
    at_height("nonce zero above the genesis block", good[:7] + bytes(8) + good[15:], 2)
    at_height("an inactive type in the genesis block is reserved", good, 1, off_all)
    at_height("an unknown type in the genesis block", good[:1] + base.u32(3) + base.u16(13) + good[7:], 1)
    at_height("a reserved group in the genesis block", good[:1] + base.u32(5) + base.u16(0) + good[7:], 1)
    at_height("format 2 in the genesis block: the format decides first", bytes([2]) + good[1:], 1)
    # the first transaction carries the key: the checks of the first entry come before a key on a later entry
    key_other = {"hex": base.synth_key("account/zed").hex()}
    key_weak = {"hex": (base.synth_key("account/alice")[:32] + bytes(base.PUBLIC_KEY_LEN - 32)).hex()}
    claim_body = _hex_form("htlc_claim", claim)
    for why, nonce, signers in (
            ("nonce 1: no key on the first entry and a key on the second", 1, [{"member": 0, "carry": False}, {"member": 1, "key": "bob", "carry": True}]),
            ("nonce 1: a weak key on the first entry and a key on the second", 1, [{"member": 0, "key": key_weak, "carry": True}, {"member": 1, "key": "bob", "carry": True}]),
            ("nonce 1: another account's key on the first entry and a key on the second", 1, [{"member": 0, "key": key_other, "carry": True}, {"member": 1, "key": "bob", "carry": True}]),
            ("nonce 1: the right key on the first entry and a key on the second", 1, [{"member": 0, "carry": True}, {"member": 1, "key": "bob", "carry": True}]),
            ("nonce 1: the key on member 1 only", 1, [{"member": 1, "key": "alice", "carry": True}]),
            ("nonce 2: keys on both entries", 2, [{"member": 0, "carry": True}, {"member": 1, "key": "bob", "carry": True}]),
            ("nonce 2: a key on the second entry only", 2, [{"member": 0}, {"member": 1, "key": "bob", "carry": True}])):
        raw = D.build_tx({"kind": "htlc_claim", "sender": "alice", "nonce": nonce, "fee": "auto", "body": claim_body, "signers": signers}, P).encode(validate=False)
        add("tx.decode", {"hex": raw.hex()}, out_of(lambda raw=raw: full_decode(raw, P)), "envelope, witness: " + why)
    # a TRANSFER of ROOT: the sum plus the fee is checked after the body and before the witness; another asset's sum is not joined to the fee
    def transfer_raw(asset, amounts, fee, count=None):
        items = [{"amount": a, "recipient": B32} for a in amounts]
        tx = codec.Transaction("transfer", 2, base.account_address("alice"), fee, b"", {"asset": asset, "items": items}, [codec.WitnessEntry(0, b"", bytes(base.SIGNATURE_LEN))])
        return tx.encode(validate=False)
    for why, asset, amounts, fee in (
            ("ROOT, the sum and the fee together are 2^128 - 1", ROOT_ASSET, [2 ** 128 - 2], 1),
            ("ROOT, the sum and the fee are 2^128", ROOT_ASSET, [2 ** 128 - 2], 2),
            ("ROOT, the largest amount and a fee of 1", ROOT_ASSET, [2 ** 128 - 1], 1),
            ("ROOT, two halves of 2^128 and no fee", ROOT_ASSET, [2 ** 127, 2 ** 127], 0),
            ("ROOT, the largest amount and no fee", ROOT_ASSET, [2 ** 128 - 1], 0),
            ("another asset, the largest amount and a fee of 1: the fee does not join the sum", A32, [2 ** 128 - 1], 1),
            ("another asset, the largest fee", A32, [2 ** 128 - 1], 2 ** 128 - 1)):
        raw = transfer_raw(asset, amounts, fee)
        add("tx.decode", {"hex": raw.hex()}, out_of(lambda raw=raw: full_decode(raw, P)), "TRANSFER: " + why)
    # the counts of a TRANSFER, read before any line
    for why, n in (("no items", 0), ("257 items", 257)):
        raw = codec.encode_body("transfer", {"asset": ROOT_ASSET, "items": []})[:32] + base.u16(n)
        add("body.decode", {"kind": "transfer", "hex": raw.hex()}, out_of(lambda raw=raw: {"body": body_to_json("transfer", decode_one("transfer", raw))}), "TRANSFER: " + why + " (the count is checked as soon as it is read)")
    # a count or a length is checked when it is read, though the bytes it announces are missing
    asset32 = A32
    for why, kind, raw in (
            ("a role of 1 and no new holder", "authority_propose", asset32 + b"\x01"),
            ("a role of 2 and the new holder cut short", "authority_propose", asset32 + b"\x02" + bytes(5)),
            ("a name length of 0 and nothing after it", "asset_create", b"\x00"),
            ("a name length of 33 and nothing after it", "asset_create", b"\x21"),
            ("a symbol length of 0 after a name and nothing more", "asset_create", b"\x01A\x00"),
            ("a time-lock count of 0", "time_lock_transfer", asset32 + base.u16(0)),
            ("a time-lock count of 257", "time_lock_transfer", asset32 + base.u16(257)),
            ("a time-lock entry with an amount of 0 and nothing after it", "time_lock_transfer", asset32 + base.u16(1) + base.u128(0)),
            ("a time-lock entry with an amount of 0, its recipient and an unlock slot above the last", "time_lock_transfer",
             asset32 + base.u16(1) + base.u128(0) + B32 + base.u32(fields.LAST_SLOT + 1)),
            ("a time-lock entry with an amount of 1, its recipient and an unlock slot above the last", "time_lock_transfer",
             asset32 + base.u16(1) + base.u128(1) + B32 + base.u32(fields.LAST_SLOT + 1)),
            ("a time-lock entry with an amount of 1 and the recipient cut short", "time_lock_transfer", asset32 + base.u16(1) + base.u128(1) + bytes(7)),
            ("a second time-lock entry with an amount of 0 after a whole first entry", "time_lock_transfer",
             asset32 + base.u16(2) + base.u128(1) + B32 + base.u32(21) + base.u128(0)),
            ("a claim count of 0", "time_lock_claim", asset32 + base.u16(0)),
            ("a claim count of 257", "time_lock_claim", asset32 + base.u16(257)),
            ("a hash-lock amount of 0 and nothing after it", "htlc_lock", asset32 + B32 + base.u128(0))):
        add("body.decode", {"kind": kind, "hex": raw.hex()}, out_of(lambda raw=raw, kind=kind: {"body": body_to_json(kind, decode_one(kind, raw))}), "read order: " + why)
    # the swap body in byte order: the give amount (offset 65) before the want asset (81) and the want amount (113)
    for why, fn in (("give amount zero and equal assets", lambda o: {**o, "give_amount": 0, "want_asset": o["give_asset"]}),
                    ("want amount zero and equal assets", lambda o: {**o, "want_amount": 0, "want_asset": o["give_asset"]}),
                    ("both amounts zero", lambda o: {**o, "give_amount": 0, "want_amount": 0}),
                    ("version 2 and give amount zero", lambda o: {**o, "version": 2, "give_amount": 0})):
        raw = enc(fn(off))
        add("body.decode", {"kind": "swap", "hex": raw.hex()},
            out_of(lambda raw=raw: {"body": body_to_json("swap", decode_one("swap", raw))}), "swap body in byte order: " + why)
    # the key checks of an offer witness, in the order of a transaction's: the first entry, then a key on a later entry
    weak = key[:32] + bytes(PUBLIC_KEY_LEN - 32)
    for why, w in (("a weak key on the first entry and a key on the second", wit(ent_(2, 0, PUBLIC_KEY_LEN, weak, SIGNATURE_LEN, sig),
                                                                                 ent_(2, 1, PUBLIC_KEY_LEN, key, SIGNATURE_LEN, sig))),
                   ("a key on member 1 of the first entry and a key on the second", wit(ent_(2, 1, PUBLIC_KEY_LEN, key, SIGNATURE_LEN, sig),
                                                                                       ent_(2, 2, PUBLIC_KEY_LEN, key, SIGNATURE_LEN, sig))),
                   ("a key on the first entry and a key on the second", wit(ent_(2, 0, PUBLIC_KEY_LEN, key, SIGNATURE_LEN, sig),
                                                                          ent_(2, 1, PUBLIC_KEY_LEN, key, SIGNATURE_LEN, sig)))):
        raw = unsigned + w
        add("body.decode", {"kind": "swap", "hex": raw.hex()},
            out_of(lambda raw=raw: {"body": body_to_json("swap", decode_one("swap", raw))}), "offer witness: " + why)
    # how a third party reads an exit: from the bytes of the transaction alone
    from .exitread import read_exit
    def exit_tx(kind, body, memo="", nonce=2, memo_hex=None):
        d = {"kind": kind, "sender": "alice", "nonce": nonce, "fee": "auto", "body": body}
        d["memo_hex" if memo_hex is not None else "memo"] = memo_hex if memo_hex is not None else memo
        return D.build_tx(d, P).encode(validate=False)
    asset_hex = A32.hex()
    reads = [("an exit with a memo", exit_tx("asset_exit", {"asset": asset_hex, "amount": "5"}, "chain-a:addr-1")),
             ("an exit with no memo", exit_tx("asset_exit", {"asset": asset_hex, "amount": "5"})),
             ("an exit with a memo of 255 bytes", exit_tx("asset_exit", {"asset": asset_hex, "amount": "5"}, "m" * 255)),
             ("an exit with a memo of multi-byte text", exit_tx("asset_exit", {"asset": asset_hex, "amount": "5"}, "\u00e9\u4e2d")),
             ("an exit with a memo that looks like a JSON object (never parsed)", exit_tx("asset_exit", {"asset": asset_hex, "amount": "5"}, '{"to":"0xab"}')),
             ("an exit of the largest amount", exit_tx("asset_exit", {"asset": asset_hex, "amount": str(2 ** 128 - 1)}, "x")),
             ("an exit naming ROOT decodes, and the reader counts nothing for it: no block can hold it", exit_tx("asset_exit", {"asset": "ROOT", "amount": "5"}, "x")),
             ("a burn with a memo is not an exit", exit_tx("burn", {"asset": asset_hex, "amount": "5"}, "chain-a:addr-1")),
             ("a transfer is not an exit", exit_tx("transfer", {"asset": asset_hex, "items": [{"amount": "5", "recipient": B32.hex()}]}, "chain-a:addr-1")),
             ("a creation is not an exit", exit_tx("asset_create", {"name": "A", "symbol": "A", "decimals": 0, "supply": "5", "metadata": None})),
             ("the same exit with another nonce has another transaction id", exit_tx("asset_exit", {"asset": asset_hex, "amount": "5"}, "chain-a:addr-1", nonce=3))]
    for why, raw in reads:
        add("exit.read", {"hex": raw.hex()}, out_of(lambda raw=raw: read_exit(raw, P)), why)
    good_exit = exit_tx("asset_exit", {"asset": asset_hex, "amount": "5"}, "chain-a:addr-1")
    for why, raw in (("an exit cut one byte short", good_exit[:-1]), ("an exit with a trailing byte", good_exit + b"\x00"),
                     ("an exit with a memo that is not UTF-8", exit_tx("asset_exit", {"asset": asset_hex, "amount": "5"}, memo_hex="ff")),
                     ("an exit with an amount of zero", exit_tx("asset_exit", {"asset": asset_hex, "amount": "0"}, "x")),
                     ("empty", b"")):
        add("exit.read", {"hex": raw.hex()}, out_of(lambda raw=raw: read_exit(raw, P)), why)
    # appended (no earlier record moves): an inactive type at height 1 keeps its registry answer before the nonce is read;
    # the transaction is built by the ordinary builder with a nonce of zero, no byte is cut or changed afterwards
    at_height("an inactive type in the genesis block with nonce zero: the registry answers first", tx_of("htlc_claim", claim, nonce=0), 1, off_all)
    # appended (no earlier record moves): an offer whose first entry carries the key and whose second entry has none; the
    # reader keeps the key on the first entry only
    raw = enc({**off, "witness": [codec.WitnessEntry(0, key, sig), codec.WitnessEntry(1, b"", sig)]})
    add("body.decode", {"kind": "swap", "hex": raw.hex()},
        out_of(lambda raw=raw: {"body": body_to_json("swap", decode_one("swap", raw))}),
        "offer witness: a key on the first entry and a second entry without one")
    return recs


def _hex_form(kind, body):
    """A description body that carries raw bytes in the *_hex forms the description reader accepts."""
    j = body_to_json(kind, body)
    if kind == "asset_create":
        j = {"name_hex": j["name_hex"], "symbol_hex": j["symbol_hex"], "decimals": j["decimals"], "supply": j["supply"],
             "metadata": None if j["metadata"] is None else {"uri_hex": j["metadata"]["uri_hex"], "content_hash": j["metadata"]["content_hash"]},
             "distribution": j["distribution"]}
    elif kind == "asset_metadata_update":
        m = j["metadata"]
        j = {"asset": j["asset"], "metadata": None if m is None else {"uri_hex": m["uri_hex"], "content_hash": m["content_hash"]}}
    elif kind == "htlc_lock":
        j = dict(j)
    elif kind == "swap":
        o = body["offer"]
        j = {"offer": {"version": o["version"], "maker": o["maker"].hex(), "give_asset": o["give_asset"].hex(),
                       "give_amount": str(o["give_amount"]), "want_asset": o["want_asset"].hex(), "want_amount": str(o["want_amount"]),
                       "expiry_height": o["expiry_height"], "maker_nonce": o["maker_nonce"], "maker_label": "m",
                       "signers": [{"member": e.member, "key": "m", "carry": bool(e.key)} for e in o["witness"]]}}
    return j


# ---------------------------------------------------------------------------------------------------------
# ac-ids

def th_offer(unsigned):
    return base.th(base.TAGS["offer_id"], unsigned)


def class_ids():
    recs = []
    add = lambda op, inp, out, note=None: recs.append({"op": op, "input": inp, "output": out, **({"note": note} if note else {})})
    gen_a, gen_b = h32("genesis-1"), h32("genesis-2")
    creators = [h32(f"creator{i}") for i in range(6)]
    for chain in (27668, 17668, 7668, 0, 2 ** 64 - 1):
        for g in (gen_a, gen_b):
            for nonce in (1, 2):
                a = ids.native_asset_id(chain, g, creators[0], nonce)
                add("id.asset", {"chain_id": chain, "genesis_hash": g.hex(), "creator": creators[0].hex(), "nonce": nonce}, {"asset_id": a.hex()})
    for i, c in enumerate(creators):
        for nonce in (1, 7, 2 ** 32, 2 ** 64 - 1):
            add("id.asset", {"chain_id": 27668, "genesis_hash": gen_a.hex(), "creator": c.hex(), "nonce": nonce},
                {"asset_id": ids.native_asset_id(27668, gen_a, c, nonce).hex()})
    add("id.asset", {"chain_id": 27668, "genesis_hash": gen_a.hex(), "creator": bytes(32).hex(), "nonce": 1},
        {"asset_id": ids.native_asset_id(27668, gen_a, bytes(32), 1).hex()}, "the zero address as creator")
    for k in range(8):
        txid = h32(f"tx{k}")
        for index in (0, 1, 2, 255, 256, 65535):
            add("id.entry", {"txid": txid.hex(), "index": index}, {"escrow_id": ids.time_lock_entry_id(txid, index).hex()})
    for k in range(6):
        txid = h32(f"lock{k}")
        add("id.htlc", {"txid": txid.hex()}, {"escrow_id": ids.htlc_lock_id(txid).hex()}, "a hash lock's id is its transaction's id")
    for s in (b"\x00" * 32, b"\xff" * 32, bytes(range(32)), b"s" * 32, h32("secret-a"), h32("secret-b")):
        add("hash_lock", {"secret": s.hex()}, {"hash_lock": ids.hash_lock(s).hex(), "plain_sha256": hashlib.sha256(s).hexdigest()})
    # offers
    def offer(i, **kw):
        o = {"version": 1, "maker": h32(f"maker{i}"), "give_asset": h32(f"give{i}"), "give_amount": 10 ** 18 + i,
             "want_asset": ROOT_ASSET, "want_amount": 5 + i, "expiry_height": 1000 + i, "maker_nonce": i, "witness": []}
        o.update(kw)
        return o

    cases = [("typical", offer(0)), ("amount max", offer(1, give_amount=2 ** 128 - 1)), ("expiry max", offer(2, expiry_height=2 ** 32 - 1)),
             ("expiry zero", offer(3, expiry_height=0)), ("nonce max", offer(4, maker_nonce=2 ** 64 - 1)), ("nonce zero", offer(5, maker_nonce=0)),
             ("both native", offer(6, want_asset=h32("w6"))), ("amounts one", offer(7, give_amount=1, want_amount=1))]
    for k in range(20):
        cases.append((f"variant {k}", offer(10 + k, give_amount=k + 1, want_amount=2 ** 100 + k)))
    for why, o in cases:
        unsigned = codec.encode_offer_unsigned(o)
        oid = ids.offer_id(o)
        add("id.offer", {"offer": {**{k: v for k, v in body_to_json("swap", {"offer": o})["offer"].items() if k != "witness"}}},
            {"unsigned_hex": unsigned.hex(), "unsigned_length": len(unsigned), "offer_id": oid.hex()}, why)
        for chain, g in ((27668, gen_a), (7668, gen_b)):
            add("sm.offer", {"chain_id": chain, "genesis_hash": g.hex(), "offer_id": oid.hex()},
                {"message_hex": ids.offer_signing_message(chain, g, oid).hex(), "length": 1 + 23 + 8 + 32 + 32}, why)
    # an offer id depends on every unsigned field
    base_o = offer(0)
    base_in = {k: v for k, v in body_to_json("swap", {"offer": base_o})["offer"].items() if k != "witness"}
    for field_, new in (("version", 2), ("maker", h32("x")), ("give_asset", h32("x")), ("give_amount", 99), ("want_asset", h32("x")),
                        ("want_amount", 99), ("expiry_height", 99), ("maker_nonce", 99)):
        o = {**base_o, field_: new}
        changed = {k: v for k, v in body_to_json("swap", {"offer": o})["offer"].items() if k != "witness"}
        unsigned_a, unsigned_b = codec.encode_offer_unsigned(base_o, False), codec.encode_offer_unsigned(o, False)
        add("id.offer_change", {"base": base_in, "changed": changed, "field": field_},
            {"base_offer_id": ids.offer_id(base_o).hex(), "changed_offer_id": th_offer(unsigned_b).hex(), "differs": unsigned_a != unsigned_b and
             th_offer(unsigned_a) != th_offer(unsigned_b)})
    # transaction ids over the unsigned bytes
    for kind, why, body in sample_bodies()[:12]:
        d = {"kind": kind, "sender": "alice", "nonce": 3, "fee": "1000", "body": _hex_form(kind, body)}
        tx = D.build_tx(d, P)
        u = tx.unsigned()
        add("id.tx", {"unsigned_hex": u.hex()}, {"txid": tx.txid().hex(), "unsigned_length": len(u)}, f"{kind}: {why}")
        tx2 = D.build_tx({**d, "fee": "1001"}, P)
        add("id.tx_fee_change", {"unsigned_hex_a": u.hex(), "unsigned_hex_b": tx2.unsigned().hex(), "kind": kind},
            {"txid_a": tx.txid().hex(), "txid_b": tx2.txid().hex(), "differs": tx2.txid() != tx.txid()}, f"{kind}: fee 1000 against 1001")
    # the tag registry
    tags = list(base.ASSET_TAGS) + ["heartwood/tx-id/v1", "heartwood/sign/tx/v1"]
    add("tags.registry", {"tags": tags},
        {"ascii": all(t.isascii() for t in tags), "max_length": max(len(t) for t in tags), "distinct": len(set(tags)) == len(tags),
         "none_a_prefix_of_another": not any(a != b and b.startswith(a) for a in tags for b in tags),
         "lengths": {t: len(t) for t in tags}})
    add("tags.signing_prefix", {"tag": "heartwood/sign/offer/v1"}, {"starts_with_heartwood_sign": True,
        "first_two_bytes": ids.offer_signing_message(27668, gen_a, A32)[:2].hex(), "tls_input_starts_with": "20" * 64,
        "can_equal_tls_input": False})
    return recs


# ---------------------------------------------------------------------------------------------------------
# ac-fees

def class_fees():
    recs = []
    add = lambda op, inp, out, note=None: recs.append({"op": op, "input": inp, "output": out, **({"note": note} if note else {})})
    # the formula from its parts
    for addon in (0, 85, 32_000, 2_400_000):
        for units in (1, 2, 16, 256):
            for length, w in ((3316 + 64 + 66, 1), (5000, 1), (3000, 1), (2999, 1), (3001, 1), (6000, 2), (6001, 2), (29000, 5), (100, 0)):
                p = P
                try:
                    u, f = fee_floor_parts("x", addon, units, length, w, p)
                    r = {"fee_units": str(u), "floor": str(f)}
                except Refusal as e:
                    r = {"error": e.code}
                if (addon, units) in ((0, 1), (32_000, 16), (2_400_000, 1), (85, 256), (32_000, 1)) or length in (3000, 3001):
                    add("fee.floor", {"addon_bytes": str(addon), "units": units, "length": length, "signatures": w,
                                      "min_fee": str(p.min_fee), "witness_allowance": p.witness_allowance}, r)
    # overflow
    for addon, units, mf in ((2 ** 127, 2, P.min_fee), (2 ** 64, 2 ** 64, 1), (2 ** 128 - 1, 1, 1), (2 ** 128 - 1, 1, 2),
                             (3, 1, 2 ** 127), (1, 1, 2 ** 128 - 1), (0, 1, 2 ** 128 - 1)):
        p = Params(min_fee=mf, addon={"x": 1})
        try:
            u, f = fee_floor_parts("x", addon, units, 3500, 1, p)
            r = {"fee_units": str(u), "floor": str(f)}
        except Refusal as e:
            r = {"error": e.code}
        add("fee.floor", {"addon_bytes": str(addon), "units": units, "length": 3500, "signatures": 1, "min_fee": str(mf),
                          "witness_allowance": p.witness_allowance}, r, "overflow edge")
    # whole transactions: every operation, with a key on record and as a first transaction
    for kind, why, body in sample_bodies():
        for nonce in (2, 1):
            if kind in ("transfer", "burn") and why != "asset transfer" and why != "asset burn":
                continue
            d = {"kind": kind, "sender": "alice", "nonce": nonce, "fee": "auto", "body": _hex_form(kind, body)}
            tx = D.build_tx(d, P)
            u, f = fee_floor(tx, P)
            add("fee.tx", {"kind": kind, "nonce": nonce, "length": len(tx.encode()), "signatures": codec.signature_count(tx),
                           "units_of_surcharge": 1 if kind != "time_lock_transfer" else len(body["entries"])},
                {"fee_units": str(u), "floor": str(f), "burned_part": str(f * 9000 // 10000)}, f"{kind}: {why}, nonce {nonce}")
    # the worked figures of the plan: a 10-byte name, a 4-byte symbol and a 40-byte URI, with and without a list; an exit
    meta_ = {"uri_hex": ("https://" + "a" * 32).encode().hex(), "content_hash": "00" * 32}
    plain = {"name_hex": (b"x" * 10).hex(), "symbol_hex": b"ABCD".hex(), "decimals": 3, "supply": "7000", "metadata": meta_}
    full_list = [{"recipient": R32(i + 1).hex(), "amount": "1"} for i in range(256)]
    for why, kind, body in (("an asset creation with an empty list", "asset_create", {**plain, "distribution": []}),
                            ("an asset creation with a 256-entry list", "asset_create", {**plain, "distribution": full_list}),
                            ("an asset exit without a memo", "asset_exit", {"asset": A32.hex(), "amount": "5"})):
        for memo in ("", "m" * 255) if kind == "asset_exit" else ("",):
            d = {"kind": kind, "sender": "alice", "nonce": 2, "fee": "auto", "body": body, "memo": memo}
            tx = D.build_tx(d, P)
            u, f = fee_floor(tx, P)
            add("fee.tx", {"kind": kind, "nonce": 2, "length": len(tx.encode()), "signatures": codec.signature_count(tx),
                           "units_of_surcharge": 1},
                {"fee_units": str(u), "floor": str(f), "burned_part": str(f * 9000 // 10000)},
                f"{why}{', a memo of 255 bytes' if memo else ''} (the figures of the plan)")
    # surcharges by operation at both candidate base rates
    for rate in (31_250_000_000_000, 62_500_000_000_000, 50_000_000_000_000):
        for name, (_, _, key) in OPS.items():
            try:
                r = {"addon_bytes": str(addon_bytes(SURCHARGE_ROOT[key], rate))}
            except ValueError:
                r = {"error": "addon_not_exact"}
            add("fee.surcharge", {"operation": name, "surcharge_root": SURCHARGE_ROOT[key], "min_fee": str(rate)}, r)
    # time-lock entry units
    for n in (1, 2, 3, 16, 255, 256):
        body = {"asset": A32, "entries": [{"amount": 10 ** 18, "recipient": B32, "unlock_slot": 100 + i} for i in range(n)]}
        d = {"kind": "time_lock_transfer", "sender": "alice", "nonce": 2, "fee": "auto", "body": _hex_form("time_lock_transfer", body)}
        tx = D.build_tx(d, P)
        u, f = fee_floor(tx, P)
        add("fee.units", {"entries": n, "length": len(tx.encode())}, {"fee_units": str(u), "surcharge_units": str(P.addon["timeLockTransfer"] * n)})
    # swap: both witnesses count
    for nm, nt in ((1, 1), (2, 1), (3, 2), (5, 4), (5, 5)):
        off = {"version": 1, "maker": A32, "give_asset": B32, "give_amount": 1, "want_asset": ROOT_ASSET, "want_amount": 1,
               "expiry_height": 9, "maker_nonce": 0,
               "witness": [codec.WitnessEntry(m, b"", bytes(SIGNATURE_LEN)) for m in range(nm)]}
        tx = codec.Transaction("swap", 2, A32, 0, b"", {"offer": off}, [codec.WitnessEntry(m, b"", bytes(SIGNATURE_LEN)) for m in range(nt)])
        raw = tx.encode(validate=False)
        try:
            u, f = fee_floor(tx, P)
            r = {"fee_units": str(u), "floor": str(f), "length": len(raw), "within_limit": len(raw) <= P.max_tx_bytes}
        except Refusal as e:
            r = {"error": e.code}
        add("fee.swap", {"maker_signatures": nm, "taker_signatures": nt}, r)
    # allowance zero or different
    for allowance in (0, 1000, 3000, 3315):
        p = Params(witness_allowance=allowance)
        u, f = fee_floor_parts("x", 0, 1, 3462, 1, p)
        add("fee.allowance", {"witness_allowance": allowance, "length": 3462, "signatures": 1}, {"fee_units": str(u)})
    # the worked examples of the specification
    return recs
