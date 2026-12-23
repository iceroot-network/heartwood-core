"""Tests of the metadata document and the verified-asset list readers."""

import json
import os
import sys
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from seedbed import docs  # noqa: E402
from seedbed.base import Refusal, sha256  # noqa: E402


def code(fn, *a):
    try:
        fn(*a)
    except Refusal as r:
        return r.code
    return None


class Metadata(unittest.TestCase):
    def test_hash_decides_whether_claims_are_shown(self):
        data = json.dumps({"schema": "iceroot-asset-metadata/1", "website": "https://example.org"}).encode()
        ok = docs.fetch_metadata(data, sha256(data))
        self.assertTrue(ok["hash_matches"])
        self.assertEqual(ok["claims"], {"website": "https://example.org"})
        bad = docs.fetch_metadata(data + b" ", sha256(data))
        self.assertFalse(bad["hash_matches"])
        self.assertIsNone(bad["claims"])

    def test_unknown_object_members_are_ignored_but_hashed(self):
        a = b'{"schema":"iceroot-asset-metadata/1","distribution":{"k":1}}'
        self.assertEqual(sorted(docs.check_metadata(a)), ["distribution", "schema"])
        self.assertNotIn("distribution", docs.fetch_metadata(a, sha256(a))["claims"])

    def test_strictness(self):
        self.assertEqual(code(docs.check_metadata, b'{"schema":"iceroot-asset-metadata/1","schema":"x"}'), "duplicate_key")
        self.assertEqual(code(docs.check_metadata, b'{"schema":"iceroot-asset-metadata/1","a":NaN}'), "not_json")
        self.assertEqual(code(docs.check_metadata, b"\xef\xbb\xbf{}"), "bom")

    def test_a_number_is_judged_by_its_token_and_never_by_its_value(self):
        doc = lambda tok: b'{"schema":"iceroot-asset-metadata/1","ext":{"n":' + tok + b"}}"
        for tok in (b"1e999", b"-1e999", b"1e-999", b"1e308", b"1e309", b"1." + b"1" * 62):
            self.assertIsNone(code(docs.check_metadata, doc(tok)), tok)
        for tok in (b"1." + b"1" * 63, b"1e" + b"9" * 63):
            self.assertEqual(code(docs.check_metadata, doc(tok)), "bad_number", tok)
        for tok in (b"01", b"1.", b".5", b"+1", b"1e"):
            self.assertEqual(code(docs.check_metadata, doc(tok)), "not_json", tok)
        # a number is never taken for a text
        self.assertEqual(code(docs.check_metadata, b'{"schema":"iceroot-asset-metadata/1","description":1e999}'), "bad_description")

    def test_a_lone_surrogate_in_a_list_is_a_typed_refusal(self):
        for member in (b'"name":"\\ud800","symbol":"S"', b'"name":"N","symbol":"\\ud800"', b'"name":"N","symbol":"S","reason":"\\ud800"'):
            data = b'{"schema":"iceroot-verified-assets/1","name":"n","entries":[{"assetId":"' + b"00" * 31 + b'01",' + member + b"}]}"
            self.assertEqual(code(docs.check_verified_list, data), "bad_entry", member)

    def test_list_must_be_sorted_and_unique(self):
        def lst(entries):
            return json.dumps({"schema": "iceroot-verified-assets/1", "name": "n", "entries": entries}).encode()
        e = lambda i: {"assetId": f"{i:064x}", "name": "N", "symbol": "S"}
        self.assertIsNone(code(docs.check_verified_list, lst([e(1), e(2)])))
        self.assertEqual(code(docs.check_verified_list, lst([e(2), e(1)])), "entries_not_sorted")
        self.assertEqual(code(docs.check_verified_list, lst([e(1), e(1)])), "duplicate_entry")

    def test_badge_needs_the_asset_id(self):
        d = {"entries": [{"assetId": "ab" * 32, "name": "Gold", "symbol": "GLD"}]}
        self.assertTrue(docs.badge(d, "ab" * 32, "Gold", "GLD")["verified"])
        self.assertFalse(docs.badge(d, "cd" * 32, "Gold", "GLD")["verified"])
        self.assertFalse(docs.badge(d, "ab" * 32, "Other", "GLD")["name_matches"])


class DeepNesting(unittest.TestCase):
    """Past the interpreter's recursion, the text is read again without recursion: the first failure in reading order
    is still the answer (asset-metadata.md, the JSON stage), whatever the interpreter's limit."""

    CASES = (
        (b"[" * 2000 + b"]" * 2000, "not_an_object"),
        (b"[" * 2000, "not_json"),
        (b'{"schema":1,"a":' + b"[" * 2000 + b"]" * 2000 + b',"a":1}', "duplicate_key"),
        (b'{"a":' + b"[" * 2000 + b"]" * 2000 + b",}", "not_json"),
        (b'{"a":' + b"[" * 2000 + b"1" * 65 + b"]" * 2000 + b"}", "bad_number"),
        (b'{"a":' + b"[" * 2000 + b"NaN" + b"]" * 2000 + b"}", "not_json"),
        (b'{"a":' + b"[" * 2000 + b"]" * 2000 + b"}", "too_deep"),
        (b"[" * 50 + b"]" * 50, "not_an_object"),
    )

    def test_the_first_failure_in_reading_order_is_the_answer(self):
        for data, want in self.CASES:
            self.assertEqual(code(docs.parse_json, data, docs.MAX_METADATA_BYTES), want, data[:24])
            with unittest.mock.patch.object(docs.json, "loads", side_effect=RecursionError):
                self.assertEqual(code(docs.parse_json, data, docs.MAX_METADATA_BYTES), want, data[:24])

    def test_the_reading_without_recursion_answers_every_vector_as_json_does(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../vectors/ac/ac-docs.jsonl")
        texts = [b"", b" ", b"[]", b"{}", b" {} ", b"{}x", b"[1,]", b"[01]", b"[-0.5e+3, 1E2, -1]", rb'"\u00e9"',
                 rb'{"a":"\x"}', rb'{"a":"\n\u0000\ud800"}', b'{"a":"\t"}', b"[true,false,null,nullx]", b"[-Infinity]",
                 b"[Infinity]", b'{"a" : [ 1 , { } , [ ] ] }', b'{"a":1 "b":2}', b"\t\n\r[\n]\r", b"\x0c{}"]
        with open(path) as vectors:
            for line in vectors:
                record = json.loads(line)
                if "text" in record.get("input", {}):
                    texts.append(record["input"]["text"].encode())
        for data in texts:
            plain = code(docs.parse_json, data, docs.MAX_LIST_BYTES)
            with unittest.mock.patch.object(docs.json, "loads", side_effect=RecursionError):
                again = code(docs.parse_json, data, docs.MAX_LIST_BYTES)
            self.assertEqual(again, plain, data[:60])
            if plain is None:
                with unittest.mock.patch.object(docs.json, "loads", side_effect=RecursionError):
                    value = docs.parse_json(data, docs.MAX_LIST_BYTES)
                self.assertEqual(_plain(value), _plain(docs.parse_json(data, docs.MAX_LIST_BYTES)), data[:60])


def _plain(x):
    """A parsed value with each number as its token, to compare two readings."""
    if isinstance(x, dict):
        return {k: _plain(v) for k, v in x.items()}
    if isinstance(x, list):
        return [_plain(v) for v in x]
    return ("number", x.token) if isinstance(x, docs._Number) else x


if __name__ == "__main__":
    unittest.main()
