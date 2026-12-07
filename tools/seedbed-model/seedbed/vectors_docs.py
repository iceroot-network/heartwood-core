"""Vector class ac-docs: the hosted metadata document and the verified-asset list."""

import json

from . import docs
from .base import Refusal, sha256


def out_of(fn, *a):
    try:
        return fn(*a)
    except Refusal as r:
        return {"error": r.code}


def dumps(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


GOOD = {"schema": "iceroot-asset-metadata/1", "website": "https://example.org", "description": "A fixed-supply token.\nSecond line.",
        "logo": {"uri": "https://example.org/logo.png", "sha256": "ab" * 32},
        "contact": {"email": "team@example.org", "x": "@example"},
        "links": [{"label": "Documentation", "uri": "https://example.org/docs"}]}


def class_docs():
    recs = []
    add = lambda op, inp, out, note=None: recs.append({"op": op, "input": inp, "output": out, **({"note": note} if note else {})})

    def meta(note, data):
        inp = {"text": data.decode("utf-8")} if _is_text(data) else {"hex": data.hex()}
        r = out_of(lambda: {"ok": True, "members": sorted(docs.check_metadata(data))})
        add("metadata.check", inp, r, note)

    def j(obj):
        return dumps(obj).encode("utf-8")

    meta("the smallest document", j({"schema": "iceroot-asset-metadata/1"}))
    meta("every member", j(GOOD))
    for k in ("website", "description", "logo", "contact", "links"):
        d = {k2: v for k2, v in GOOD.items() if k2 != k}
        meta(f"every member but {k}", j(d))
    meta("a future object the reader does not know is ignored", j({**GOOD, "distribution": {"kit": 1}}))
    meta("a future object with a name of 32 letters", j({"schema": "iceroot-asset-metadata/1", "a" + "b" * 31: {}}))
    meta("a member that names a destination is an unknown member: an object is ignored", j({**GOOD, "destination": {"network": "x", "address": "ab"}}))
    meta("a member that names a destination, as text, is refused as an extension", j({**GOOD, "destination": "x"}))
    meta("a future member that is not an object", j({**GOOD, "distribution": 3}))
    meta("a future member name with a capital first letter", j({**GOOD, "Distribution": {}}))
    meta("a future member name with a dash", j({**GOOD, "x-kit": {}}))
    meta("a future member name with capitals after the first letter", j({**GOOD, "distKit": {}}))
    meta("a future member name with an underscore", j({**GOOD, "dist_kit": {}}))
    meta("a future member name of 33 characters", j({**GOOD, "a" + "b" * 32: {}}))
    meta("no schema", j({"website": "https://example.org"}))
    meta("another schema", j({"schema": "iceroot-asset-metadata/2"}))
    meta("the schema is not a string", j({"schema": 1}))
    for bad in ("http://example.org", "https://", "https://exa mple.org", "ftp://example.org", "https://" + "a" * 250, "HTTPS://example.org",
                "https://exampl\u00e9.org", 5):
        meta(f"website {bad!r:.40}", j({"schema": "iceroot-asset-metadata/1", "website": bad}))
    meta("website of 256 bytes", j({"schema": "iceroot-asset-metadata/1", "website": "https://" + "a" * 248}))
    meta("description of 1000 bytes", j({"schema": "iceroot-asset-metadata/1", "description": "d" * 1000}))
    meta("description of 1001 bytes", j({"schema": "iceroot-asset-metadata/1", "description": "d" * 1001}))
    meta("description with a control character", j({"schema": "iceroot-asset-metadata/1", "description": "a\u0007b"}))
    meta("description with a right-to-left override", j({"schema": "iceroot-asset-metadata/1", "description": "a\u202eb"}))
    meta("empty description", j({"schema": "iceroot-asset-metadata/1", "description": ""}))
    for bad in ({"uri": "https://e.org/l.png"}, {"uri": "https://e.org/l.png", "sha256": "ab" * 31}, {"uri": "https://e.org/l.png", "sha256": "AB" * 32},
                {"uri": "http://e.org/l.png", "sha256": "ab" * 32}, {"uri": "https://e.org/l.png", "sha256": "ab" * 32, "alt": "x"}, "logo"):
        meta(f"logo {bad!r:.60}", j({"schema": "iceroot-asset-metadata/1", "logo": bad}))
    for bad in ({}, {"phone": "1"}, {"email": ""}, {"email": 3}, {"email": "a", "web": "b", "x": "c", "chat": "d", "extra": "e"}, [], "x"):
        meta(f"contact {bad!r:.60}", j({"schema": "iceroot-asset-metadata/1", "contact": bad}))
    meta("16 links", j({"schema": "iceroot-asset-metadata/1", "links": [{"label": f"l{i}", "uri": "https://e.org"} for i in range(16)]}))
    meta("17 links", j({"schema": "iceroot-asset-metadata/1", "links": [{"label": f"l{i}", "uri": "https://e.org"} for i in range(17)]}))
    meta("a link without a label", j({"schema": "iceroot-asset-metadata/1", "links": [{"uri": "https://e.org"}]}))
    meta("a link that is not an object", j({"schema": "iceroot-asset-metadata/1", "links": ["https://e.org"]}))
    # bytes level
    meta("not JSON", b"{")
    meta("empty", b"")
    meta("a list at the top", b"[1]")
    meta("a string at the top", b'"x"')
    meta("a byte order mark", b"\xef\xbb\xbf" + j({"schema": "iceroot-asset-metadata/1"}))
    meta("not UTF-8", b'{"schema":"iceroot-asset-metadata/1","description":"\xff"}')
    meta("a duplicate key", b'{"schema":"iceroot-asset-metadata/1","website":"https://a.org","website":"https://b.org"}')
    meta("NaN", b'{"schema":"iceroot-asset-metadata/1","x":NaN}')
    meta("four levels of containers", j({"schema": "iceroot-asset-metadata/1", "ext": {"a": {"b": {"c": 1}}}}))
    meta("five levels of containers", j({"schema": "iceroot-asset-metadata/1", "ext": {"a": {"b": {"c": {}}}}}))
    meta("four levels with an empty innermost object", j({"schema": "iceroot-asset-metadata/1", "ext": {"a": {"b": {}}}}))
    meta("a list inside an extension counts as a level", j({"schema": "iceroot-asset-metadata/1", "ext": {"a": [[{}]]}}))
    meta("2,000 levels of lists: still too deep", ('{"schema":"iceroot-asset-metadata/1","ext":' + "[" * 2000 + "]" * 2000 + "}").encode())
    meta("a long number token inside a document that is too deep: the token is read first", ('{"a":' + "1" * 65 + ',"b":{"c":{"d":{"e":{"f":1}}}}}').encode())
    meta("a document that is too deep and then breaks the syntax: the syntax is read first", b'{"a":{"b":{"c":{"d":{"e":1}}}},}')
    meta("a repeated member name before a syntax error: the object ends first", b'{"a":{"b":1,"b":2},}')
    meta("a long number token before a repeated name", ('{"a":' + "1" * 65 + ',"b":{"c":1,"c":2}}').encode())
    meta("a repeated name written with an escape", b'{"schema":"iceroot-asset-metadata/1","schem\\u0061":1}')
    meta("a schema that is a number", b'{"schema":1}')
    meta("a schema that is a list", b'{"schema":["iceroot-asset-metadata/1"]}')
    meta("a website whose host starts with a colon", j({"schema": "iceroot-asset-metadata/1", "website": "https://:80"}))
    meta("a website whose host starts with an at sign", j({"schema": "iceroot-asset-metadata/1", "website": "https://@x"}))
    meta("a website with an upper-case scheme", j({"schema": "iceroot-asset-metadata/1", "website": "HTTPS://example.org"}))
    meta("two bad unknown members: the names are judged before the values", b'{"schema":"iceroot-asset-metadata/1","zb":1,"Za":{}}')
    meta("two bad unknown values: the first in document order", b'{"schema":"iceroot-asset-metadata/1","zb":{"a":"\\u0001"},"za":1}')
    meta("an unknown member with a line feed in a text", b'{"schema":"iceroot-asset-metadata/1","zb":{"a":"x\\ny"}}')
    meta("NaN is a syntax error", b'{"schema":"iceroot-asset-metadata/1","x":{"a":NaN}}')
    base_len = len(j({"schema": "iceroot-asset-metadata/1", "ext": {"p": ""}}))
    meta("exactly 65,536 bytes", j({"schema": "iceroot-asset-metadata/1", "ext": {"p": "p" * (65536 - base_len)}}))
    meta("65,537 bytes", j({"schema": "iceroot-asset-metadata/1", "ext": {"p": "p" * (65537 - base_len)}}))
    # strict text and number rules, and what an ignored member may hold
    meta("a trailing line feed in an extension name", b'{"schema":"iceroot-asset-metadata/1","extra\\n":{}}')
    meta("a lone surrogate in a description", b'{"schema":"iceroot-asset-metadata/1","description":"\\ud800"}')
    meta("a lone surrogate in an ignored member", b'{"schema":"iceroot-asset-metadata/1","ext":{"t":"\\udc00"}}')
    meta("a control character in an ignored member", b'{"schema":"iceroot-asset-metadata/1","ext":{"t":"\\u0000"}}')
    meta("an override in an ignored member", b'{"schema":"iceroot-asset-metadata/1","ext":{"t":"a\\u202eb"}}')
    meta("an override in the name of a key inside an ignored member", b'{"schema":"iceroot-asset-metadata/1","ext":{"a\\u202eb":1}}')
    meta("a clean ignored member with numbers", b'{"schema":"iceroot-asset-metadata/1","ext":{"n":12,"f":1.5,"e":1e3,"list":[1,2,{"k":"v"}],"t":true,"z":null}}')
    for tok in ("1e308", "1e309", "1e999", "-1e999", "1e-999", "1E+5", "-0", "0.0e0", "123456789012345678901234567890.5"):
        meta(f"the number {tok} is a valid token whatever its value", b'{"schema":"iceroot-asset-metadata/1","ext":{"n":' + tok.encode() + b'}}')
    for tok in ("01", "1.", ".5", "+1", "1e", "0x10", "1e+", "--1"):
        meta(f"the token {tok} is not JSON syntax", b'{"schema":"iceroot-asset-metadata/1","ext":{"n":' + tok.encode() + b'}}')
    meta("a float token of 64 characters", b'{"schema":"iceroot-asset-metadata/1","ext":{"n":1.' + b"1" * 62 + b'}}')
    meta("a float token of 65 characters", b'{"schema":"iceroot-asset-metadata/1","ext":{"n":1.' + b"1" * 63 + b'}}')
    meta("an exponent token of 64 characters", b'{"schema":"iceroot-asset-metadata/1","ext":{"n":1e' + b"9" * 62 + b'}}')
    meta("an exponent token of 65 characters", b'{"schema":"iceroot-asset-metadata/1","ext":{"n":1e' + b"9" * 63 + b'}}')
    meta("a number where a text is required", b'{"schema":"iceroot-asset-metadata/1","description":1e999}')
    meta("a number token of 65 characters", b'{"schema":"iceroot-asset-metadata/1","ext":{"n":' + b"1" * 65 + b'}}')
    meta("a number token of 64 characters", b'{"schema":"iceroot-asset-metadata/1","ext":{"n":' + b"1" * 64 + b'}}')
    meta("a line feed in the contact", j({"schema": "iceroot-asset-metadata/1", "contact": {"email": "a\nb"}}))
    meta("a tab in the description", j({"schema": "iceroot-asset-metadata/1", "description": "a\tb"}))
    meta("a website with no host", j({"schema": "iceroot-asset-metadata/1", "website": "https://?x"}))
    meta("a website with a query only after the host", j({"schema": "iceroot-asset-metadata/1", "website": "https://a.org?x"}))
    meta("a link of 256 bytes", j({"schema": "iceroot-asset-metadata/1", "links": [{"label": "l", "uri": "https://" + "a" * 248}]}))
    meta("a link of 257 bytes", j({"schema": "iceroot-asset-metadata/1", "links": [{"label": "l", "uri": "https://" + "a" * 249}]}))
    # the limit of every text, at the limit and one over
    for n in (128, 129):
        meta(f"contact email of {n} characters", j({"schema": "iceroot-asset-metadata/1", "contact": {"email": "e" * n}}))
    for n in (64, 65):
        meta(f"a link label of {n} bytes", j({"schema": "iceroot-asset-metadata/1", "links": [{"label": "l" * n, "uri": "https://e.org"}]}))
    # what a reader does with the fetched bytes
    doc = j(GOOD)
    h = sha256(doc).hex()
    for note, data, onchain in (("the hash matches", doc, h), ("the hash differs", doc, "00" * 32), ("one byte changed", doc + b" ", h),
                                ("the hash matches a document that breaks the schema", b'{"schema":"x"}', sha256(b'{"schema":"x"}').hex())):
        r = docs.fetch_metadata(data, bytes.fromhex(onchain))
        add("metadata.fetch", {"hex": data.hex(), "onchain_content_hash": onchain}, r, note)
    # verified lists
    e = lambda i, **kw: {"assetId": f"{i:064x}", "name": f"Asset {i}", "symbol": f"A{i}", **kw}
    good = {"schema": "iceroot-verified-assets/1", "name": "Team list", "publisher": "IceRoot", "updated": "2026-10-20T12:00:00Z",
            "entries": [e(1, reason="checked against the project's announcement", date="2026-10-01"), e(2), e(3)]}
    def lst(note, obj):
        data = obj if isinstance(obj, bytes) else dumps(obj).encode("utf-8")
        inp = {"text": data.decode("utf-8")} if _is_text(data) else {"hex": data.hex()}
        add("list.check", inp, out_of(lambda: {"ok": True, "entries": len(docs.check_verified_list(data)["entries"])}), note)
    lst("a list", good)
    lst("an empty list", {**good, "entries": []})
    lst("without publisher and date", {k: v for k, v in good.items() if k not in ("publisher", "updated")})
    lst("without a name", {k: v for k, v in good.items() if k != "name"})
    lst("without entries", {k: v for k, v in good.items() if k != "entries"})
    lst("without entries and with a bad update stamp (members are judged in the order of the table)", {**{k: v for k, v in good.items() if k != "entries"}, "updated": "2026-10-20"})
    lst("without a name and without entries", {k: v for k, v in good.items() if k not in ("name", "entries")})
    lst("entries that are null", {**good, "entries": None})
    lst("another schema", {**good, "schema": "iceroot-verified-assets/2"})
    lst("an extra member", {**good, "signature": "x"})
    lst("a bad update stamp", {**good, "updated": "2026-10-20"})
    lst("entries out of order", {**good, "entries": [e(2), e(1)]})
    lst("a repeated asset", {**good, "entries": [e(1), e(1)]})
    lst("an uppercase asset id", {**good, "entries": [{**e(1), "assetId": "A" * 64}]})
    lst("a short asset id", {**good, "entries": [{**e(1), "assetId": "ab" * 31}]})
    lst("a symbol with a lowercase letter", {**good, "entries": [{**e(1), "symbol": "abc"}]})
    lst("a name with a control character", {**good, "entries": [{**e(1), "name": "a\u0001"}]})
    lst("an impossible date", {**good, "entries": [{**e(1), "date": "2026-02-30"}]})
    lst("an extra entry member", {**good, "entries": [{**e(1), "logo": "x"}]})
    lst("an entry that is not an object", {**good, "entries": ["x"]})
    lst("entries that are not a list", {**good, "entries": {}})
    lst("10,000 entries", {**good, "entries": [e(i) for i in range(1, 10001)]})
    lst("10,001 entries", {**good, "entries": [e(i) for i in range(1, 10002)]})
    lst("a duplicate key", b'{"schema":"iceroot-verified-assets/1","name":"a","name":"b","entries":[]}')
    lst("not JSON", b"[")
    lst("a byte order mark", b"\xef\xbb\xbf" + dumps(good).encode("utf-8"))
    lst("an impossible update stamp", {**good, "updated": "2026-99-99T99:99:99Z"})
    lst("an update stamp with a leap second", {**good, "updated": "2026-06-30T23:59:60Z"})
    lst("an update stamp at the end of a day", {**good, "updated": "2026-12-31T23:59:59Z"})
    lst("an update stamp with full-width digits", {**good, "updated": "\uff12\uff10\uff12\uff16-10-20T12:00:00Z"})
    lst("a list name with a tab", {**good, "name": "a\tb"})
    lst("a list name with a lone surrogate", b'{"schema":"iceroot-verified-assets/1","name":"a\\ud800","entries":[]}')
    lst("an entry name with a lone surrogate", b'{"schema":"iceroot-verified-assets/1","name":"n","entries":[{"assetId":"' + b"00" * 31 + b'01","name":"\\ud800","symbol":"S"}]}')
    lst("a symbol with a lone surrogate", b'{"schema":"iceroot-verified-assets/1","name":"n","entries":[{"assetId":"' + b"00" * 31 + b'01","name":"N","symbol":"\\ud800"}]}')
    lst("a symbol with a control character", {**good, "entries": [{**e(1), "symbol": "A\u0001"}]})
    lst("a name with a lone surrogate in a later entry", b'{"schema":"iceroot-verified-assets/1","name":"n","entries":[{"assetId":"' + b"00" * 31 + b'01","name":"N","symbol":"S"},{"assetId":"' + b"00" * 31 + b'02","name":"\\udc00","symbol":"S"}]}')
    for n in (200, 201):
        lst(f"a reason of {n} bytes", {**good, "entries": [{**e(1), "reason": "r" * n}]})
    for n in (64, 65):
        lst(f"a list publisher of {n} bytes", {**good, "publisher": "p" * n})
        lst(f"a list name of {n} bytes", {**good, "name": "n" * n})
    for n in (32, 33):
        lst(f"an entry name of {n} bytes", {**good, "entries": [{**e(1), "name": "n" * n}]})
    for n in (12, 13):
        lst(f"an entry symbol of {n} bytes", {**good, "entries": [{**e(1), "symbol": "S" * n}]})
    # the size limit of a list: 4 MiB. Whitespace after the last token is the only way to reach it (the member limits keep a
    # real list far below), so these records carry the document and a count of trailing spaces instead of megabytes of spaces.
    body = dumps(good).encode()
    for extra in (0, 1):
        pad = (1 << 22) + extra - len(body)
        r = out_of(lambda: {"ok": True, "entries": len(docs.check_verified_list(body + b" " * pad)["entries"])})
        add("list.check", {"text": body.decode(), "trailing_spaces": pad}, r, f"a list of exactly {(1 << 22) + extra:,} bytes")
    lst("an asset id with a trailing line feed", b'{"schema":"iceroot-verified-assets/1","name":"n","entries":[{"assetId":"' + b"00" * 31 + b'01\\n","name":"N","symbol":"S"}]}')
    lst("a reason with a line feed", {**good, "entries": [{**e(1), "reason": "a\nb"}]})
    lst("a reason of 0 bytes", {**good, "entries": [{**e(1), "reason": ""}]})
    lst("an extra member and a bad entry: the extra member is judged first", {**good, "signature": "x", "entries": [{**e(1), "symbol": "abc"}]})
    lst("an extra member and an entry out of order: the extra member is judged first", {**good, "signature": "x", "entries": [e(2), e(1)]})
    lst("an entry out of order that also has a bad name: the place is judged first", {**good, "entries": [e(2), {**e(1), "name": "a\u0001"}]})
    lst("an entry out of order before an invalid entry", {**good, "entries": [e(2), e(1), {**e(3), "symbol": "abc"}]})
    lst("a repeated asset that also has a bad symbol: the place is judged first", {**good, "entries": [e(1), {**e(1), "symbol": "abc"}]})
    lst("a date in the year 0000", {**good, "entries": [{**e(1), "date": "0000-01-01"}]})
    lst("a date in the year 0001", {**good, "entries": [{**e(1), "date": "0001-01-01"}]})
    lst("an update stamp in the year 0000", {**good, "updated": "0000-01-01T00:00:00Z"})
    lst("an update stamp in the year 9999", {**good, "updated": "9999-12-31T23:59:59Z"})
    lst("a schema that is a number", {**good, "schema": 1})
    lst("a repeated member name written with an escape", b'{"schema":"iceroot-verified-assets/1","name":"a","nam\\u0065":"b","entries":[]}')
    lst("an entry whose name differs from the chain's is still a valid entry", {**good, "entries": [{**e(1), "name": "Another name"}]})
    for note, aid, name, symbol in (("the badge for an asset on the list", f"{1:064x}", "Asset 1", "A1"),
                                    ("the list names the asset but the chain's name differs", f"{1:064x}", "Other", "A1"),
                                    ("the list names the asset but the chain's symbol differs", f"{1:064x}", "Asset 1", "ZZ"),
                                    ("an asset that is not on the list", f"{9:064x}", "Asset 1", "A1"),
                                    ("a look-alike asset with the same name and symbol under another id", f"{9:064x}", "Asset 2", "A2")):
        add("list.badge", {"list": good, "asset_id": aid, "onchain_name": name, "onchain_symbol": symbol},
            docs.badge(docs.check_verified_list(dumps(good).encode()), aid, name, symbol), note)
    # 30,000 levels is about 60 KB, under the metadata size limit, and deeper than the JSON reader of the interpreters the readings
    # run on can parse: a reader that stops with its own error before it counts the levels must still answer too_deep
    meta("30,000 levels of lists (about 60 KB, under the size limit): past the depth that a recursive JSON reader can follow, still too deep",
         ('{"schema":"iceroot-asset-metadata/1","ext":' + "[" * 30000 + "]" * 30000 + "}").encode())
    return recs


def _is_text(data):
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return not data.startswith(b"\xef\xbb\xbf")
