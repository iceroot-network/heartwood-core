"""The hosted metadata document and the verified-asset list (docs/spec/asset-metadata.md, docs/spec/verified-assets.md).

Both are JSON documents read by wallets and the explorer, never by consensus. This module checks them strictly
and answers with refusal codes, so a reader and the vectors agree.
"""

import json
import re

from .base import Refusal, sha256
from . import fields

METADATA_SCHEMA = "iceroot-asset-metadata/1"
LIST_SCHEMA = "iceroot-verified-assets/1"
MAX_METADATA_BYTES = 65536
MAX_LIST_BYTES = 1 << 22
MAX_DEPTH = 4
HEX64 = re.compile(r"[0-9a-f]{64}")
EXT_NAME = re.compile(r"[a-z][A-Za-z0-9]{0,31}")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
MAX_NUMBER_TOKEN = 64
MAX_LINKS = 16
LIMITS = {"website": 256, "description": 1000, "label": 64, "uri": 256, "contact": 128, "name": 64,
          "publisher": 64, "reason": 200}


def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise Refusal("duplicate_key")
        out[k] = v
    return out


def _reject_constant(x):
    raise Refusal("not_json")


def _int(token):
    if len(token) > MAX_NUMBER_TOKEN:
        raise Refusal("bad_number")
    return int(token)


class _Number:
    """A number with a fraction or an exponent. Only its token is kept: the value is never computed, so no host
    language's floating-point range decides the answer."""
    __slots__ = ("token",)

    def __init__(self, token):
        self.token = token


def _float(token):
    if len(token) > MAX_NUMBER_TOKEN:
        raise Refusal("bad_number")
    return _Number(token)


def parse_json(data, limit):
    """Strict JSON: UTF-8, no BOM, an object at the top, no duplicate keys, no NaN or Infinity, number tokens of
    at most 64 characters (the only test of a number: its value is never computed), nesting of containers at most MAX_DEPTH."""
    if len(data) > limit:
        raise Refusal("document_too_large")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise Refusal("not_utf8") from None
    if text.startswith("\ufeff"):
        raise Refusal("bom")
    try:
        try:
            doc = json.loads(text, object_pairs_hook=_no_dupes, parse_constant=_reject_constant, parse_int=_int,
                             parse_float=_float)
        except RecursionError:
            # Only nesting exhausts the interpreter's recursion, and how deep it reaches depends on the interpreter:
            # the text is read again without recursion, so its first failure in reading order is still the answer.
            doc = _loads_iterative(text)
    except Refusal:
        raise
    except ValueError:
        raise Refusal("not_json") from None
    if not isinstance(doc, dict):
        raise Refusal("not_an_object")
    if _depth(doc) > MAX_DEPTH:
        raise Refusal("too_deep")
    return doc


_WHITESPACE = " \t\n\r"
_NUMBER = re.compile(r"(-?(?:0|[1-9][0-9]*))(\.[0-9]+)?([eE][-+]?[0-9]+)?")
_LITERALS = (("null", None), ("true", True), ("false", False))


def _loads_iterative(text):
    """`json.loads` with parse_json's hooks, read with a stack instead of recursion: the same value, or the same refusal
    at the same point in reading order (a member's hooks run as `json` runs them, an object's when it ends). A syntax
    error raises ValueError."""
    n = len(text)

    def skip(i):
        while i < n and text[i] in _WHITESPACE:
            i += 1
        return i

    def expect(i, char):
        if i >= n or text[i] != char:
            raise ValueError("expected " + char)
        return i + 1

    def member_name(i):
        """The name at `i` and the position of its value."""
        name, i = json.decoder.scanstring(text, expect(i, '"'), True)
        return name, skip(expect(skip(i), ":"))

    stack = []                                        # the open containers: [is_object, members, current name]
    i = skip(0)
    while True:
        if i >= n:
            raise ValueError("expected a value")
        char = text[i]
        if char in "{[":
            i = skip(i + 1)
            if i < n and text[i] == ("}" if char == "{" else "]"):
                value, i = (_no_dupes([]) if char == "{" else []), i + 1
            else:
                name = None
                if char == "{":
                    name, i = member_name(i)
                stack.append([char == "{", [], name])
                continue
        elif char == '"':
            value, i = json.decoder.scanstring(text, i + 1, True)
        elif any(text.startswith(word, i) for word, _ in _LITERALS):
            word, value = next(literal for literal in _LITERALS if text.startswith(literal[0], i))
            i += len(word)
        elif text.startswith(("NaN", "Infinity", "-Infinity"), i):
            _reject_constant(text[i:i + 3])
        else:
            number = _NUMBER.match(text, i)
            if number is None:
                raise ValueError("expected a value")
            integer, fraction, exponent = number.groups()
            value = _float(integer + (fraction or "") + (exponent or "")) if fraction or exponent else _int(integer)
            i = number.end()
        while True:                                   # the value ends: it joins its container, which may end too
            if not stack:
                if skip(i) != n:
                    raise ValueError("extra data")
                return value
            container = stack[-1]
            is_object, members, name = container
            members.append((name, value) if is_object else value)
            i = skip(i)
            if i < n and text[i] == ",":
                i = skip(i + 1)
                if is_object:
                    container[2], i = member_name(i)
                break
            i = expect(i, "}" if is_object else "]")
            stack.pop()
            value = _no_dupes(members) if is_object else members


def _depth(x):
    """The nesting of containers: the top-level object is level 1; a scalar adds no level. Iterative, so a document
    nested deeper than the interpreter's recursion limit still answers `too_deep`."""
    deepest, stack = 0, [(x, 1)]
    while stack:
        node, level = stack.pop()
        if isinstance(node, dict):
            deepest = max(deepest, level)
            stack.extend((v, level + 1) for v in node.values())
        elif isinstance(node, list):
            deepest = max(deepest, level)
            stack.extend((v, level + 1) for v in node)
    return deepest


def _plain(s, lf=False):
    """The text rule: encodable as UTF-8 (no lone surrogate), no control character, none of the refused code points
    of docs/spec/assets.md section 3. A line feed is allowed only where `lf` says so."""
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return not any(ord(c) < 0x20 or ord(c) == 0x7F or fields.is_refused(ord(c)) for c in s if not (lf and c == "\n"))


def _text(v, limit, code, lf=False):
    """Text of 1 to `limit` bytes of UTF-8 under the text rule."""
    if not isinstance(v, str) or not v or not _plain(v, lf) or len(v.encode("utf-8")) > limit:
        raise Refusal(code)
    return v


def _https(v, code):
    """An `https://` URL of printable ASCII, at most 256 bytes, with a non-empty authority."""
    s = _text(v, LIMITS["uri"], code)
    b = s.encode("utf-8")
    if not s.isascii() or any(not 0x21 <= c <= 0x7E for c in b) or not b.startswith(b"https://") or len(b) <= len(b"https://"):
        raise Refusal(code)
    if b[len(b"https://")] in b"/?#":
        raise Refusal(code)
    return s


def check_metadata(data):
    """Return the parsed document or raise a Refusal. The checks run in this order: bytes, JSON, `schema`, then the
    known members in the order of the table in the specification, then unknown members."""
    doc = parse_json(data, MAX_METADATA_BYTES)
    if doc.get("schema") != METADATA_SCHEMA:
        raise Refusal("unknown_schema" if "schema" in doc else "missing_schema")
    for key in doc:
        if key in ("schema", "website", "description", "logo", "contact", "links"):
            continue
        if not EXT_NAME.fullmatch(key):
            raise Refusal("bad_member_name")
    if "website" in doc:
        _https(doc["website"], "bad_website")
    if "description" in doc:
        _text(doc["description"], LIMITS["description"], "bad_description", lf=True)
    if "logo" in doc:
        logo = doc["logo"]
        if not isinstance(logo, dict) or set(logo) != {"uri", "sha256"}:
            raise Refusal("bad_logo")
        _https(logo["uri"], "bad_logo")
        if not isinstance(logo["sha256"], str) or not HEX64.fullmatch(logo["sha256"]):
            raise Refusal("bad_logo")
    if "contact" in doc:
        c = doc["contact"]
        if not isinstance(c, dict) or not c or len(c) > 4 or set(c) - {"email", "web", "x", "chat"}:
            raise Refusal("bad_contact")
        for v in c.values():
            _text(v, LIMITS["contact"], "bad_contact")
    if "links" in doc:
        links = doc["links"]
        if not isinstance(links, list) or len(links) > MAX_LINKS:
            raise Refusal("bad_links")
        for item in links:
            if not isinstance(item, dict) or set(item) != {"label", "uri"}:
                raise Refusal("bad_links")
            _text(item["label"], LIMITS["label"], "bad_links")
            _https(item["uri"], "bad_links")
    for key, value in doc.items():
        if key not in ("schema", "website", "description", "logo", "contact", "links"):
            if not isinstance(value, dict) or not _extension_ok(value):
                raise Refusal("bad_extension")                 # an unknown member must be an object; its meaning is ignored
    return doc


def _extension_ok(x):
    """An ignored member still obeys the syntax and text rules: every string and every name in it passes the text rule."""
    if isinstance(x, dict):
        return all(_plain(k) and _extension_ok(v) for k, v in x.items())
    if isinstance(x, list):
        return all(_extension_ok(v) for v in x)
    if isinstance(x, str):
        return _plain(x)
    return True


def fetch_metadata(data, onchain_hash):
    """What a reader does with fetched bytes. `hash_matches` says only that the SHA-256 of the exact bytes equals the
    content hash on chain: byte integrity, not truth and not a list's approval. Claims are returned (for display as
    issuer claims) only when the hash matches and the document is readable."""
    matches = sha256(data) == onchain_hash
    if not matches:
        return {"hash_matches": False, "claims": None, "reason": "hash_mismatch"}
    try:
        doc = check_metadata(data)
    except Refusal as r:
        return {"hash_matches": True, "claims": None, "reason": r.code}
    return {"hash_matches": True, "claims": {k: v for k, v in doc.items() if k in ("website", "description", "logo", "contact", "links")},
            "reason": None}


def check_verified_list(data):
    doc = parse_json(data, MAX_LIST_BYTES)
    if doc.get("schema") != LIST_SCHEMA:
        raise Refusal("unknown_schema" if "schema" in doc else "missing_schema")
    if set(doc) - {"schema", "name", "publisher", "updated", "entries"} or "name" not in doc:
        raise Refusal("bad_list")
    _text(doc["name"], LIMITS["name"], "bad_list")
    if "publisher" in doc:
        _text(doc["publisher"], LIMITS["publisher"], "bad_list")
    if "updated" in doc and (not isinstance(doc["updated"], str) or not STAMP.fullmatch(doc["updated"]) or not _valid_stamp(doc["updated"])):
        raise Refusal("bad_list")
    entries = doc.get("entries")                     # a missing `entries` is refused like an invalid one, after the members above
    if not isinstance(entries, list) or len(entries) > 10000:
        raise Refusal("bad_entries")
    last = None
    for e in entries:
        if not isinstance(e, dict) or not {"assetId", "name", "symbol"} <= set(e) or set(e) - {"assetId", "name", "symbol", "reason", "date"}:
            raise Refusal("bad_entry")
        if not isinstance(e["assetId"], str) or not HEX64.fullmatch(e["assetId"]):
            raise Refusal("bad_entry")
        if last is not None:
            if e["assetId"] == last:
                raise Refusal("duplicate_entry")
            if e["assetId"] < last:
                raise Refusal("entries_not_sorted")
        last = e["assetId"]
        if not isinstance(e["name"], str) or not isinstance(e["symbol"], str) or not _plain(e["name"]):
            raise Refusal("bad_entry")
        if not _plain(e["symbol"]):                 # a lone surrogate cannot be encoded: bad_entry, never an exception
            raise Refusal("bad_entry")
        try:
            fields.parse_name(e["name"].encode("utf-8"))
            fields.parse_symbol(e["symbol"].encode("utf-8"))
        except Refusal:
            raise Refusal("bad_entry") from None
        if "reason" in e:
            _text(e["reason"], LIMITS["reason"], "bad_entry")
        if "date" in e and (not isinstance(e["date"], str) or not DATE.fullmatch(e["date"]) or not _valid_date(e["date"])):
            raise Refusal("bad_entry")
    return doc


def _valid_stamp(s):
    """A UTC time: a real calendar date, hours 00 to 23, minutes and seconds 00 to 59 (no leap second)."""
    import datetime
    try:
        datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")
        return True
    except ValueError:
        return False


def _valid_date(s):
    import datetime
    try:
        datetime.date.fromisoformat(s)
        return True
    except ValueError:
        return False


def badge(doc, asset_id_hex, onchain_name, onchain_symbol):
    """The badge a wallet shows: verified only when the list names the AssetID; a name or symbol that differs
    from the chain's is shown with a warning, because the AssetID is the identity."""
    for e in doc["entries"]:
        if e["assetId"] == asset_id_hex:
            return {"verified": True, "name_matches": e["name"] == onchain_name, "symbol_matches": e["symbol"] == onchain_symbol,
                    "reason": e.get("reason")}
    return {"verified": False}
