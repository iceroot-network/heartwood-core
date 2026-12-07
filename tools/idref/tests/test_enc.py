"""Tests of tools/idref/idref/{tags,enc,bech32m,merkle,address}.py.

Run from tools/idref:   python3 -B -m unittest discover -s tests -p 'test_enc.py'

The worked examples of docs/spec are read from the fenced `example` blocks of
the specification files and compared with values these modules compute.

Signature slots in decoder tests hold LAYOUT FILLER (a SHA-256 stream), not
signatures. The reference verifies nothing and has no verifier; no test here is
a signature test. Refusals that need a malformed or tampered signature, frame
or handshake are not written (they are listed separately in the build report).
"""

import hashlib
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
SPEC = os.path.normpath(os.path.join(HERE, "..", "..", "..", "docs", "spec"))

from idref import address as A          # noqa: E402
from idref import bech32m as B          # noqa: E402
from idref import enc as E              # noqa: E402
from idref import merkle as M           # noqa: E402
from idref import tags as T             # noqa: E402

CHAIN_DEV = 27668
GENESIS_STANDIN = hashlib.sha256(b"spec-example/genesis-hash").digest()
CEREMONY_NONCE = bytes(range(32))


# ------------------------------------------------------------------ helpers

def examples(filename):
    """name -> {key: value} for each fenced example block (last duplicate wins)."""
    with open(os.path.join(SPEC, filename), encoding="utf-8") as f:
        text = f.read()
    out = {}
    for m in re.finditer(r"```example (\w+)\n(.*?)\n```", text, re.S):
        d = {}
        for line in m.group(2).split("\n"):
            if " = " in line:
                k, v = line.split(" = ", 1)
                d[k.strip()] = v.strip()
        out[m.group(1)] = d
    return out


def filler(n, label="layout-filler"):
    """Layout filler bytes (not a signature)."""
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(label.encode() + i.to_bytes(4, "little")).digest()
        i += 1
    return out[:n]


def refusal(testcase, code, fn, *args, **kw):
    with testcase.assertRaises(E.Refusal) as cm:
        fn(*args, **kw)
    testcase.assertEqual(cm.exception.code, code)


KEY = {n: A.example_key(n) for n in ("alice", "bob", "dora", "validator-consensus")}
ADDR = {n: A.address(2, k) for n, k in KEY.items()}


def one_entry_witness(with_key=None, member=0, label="w"):
    return E.encode_witness([(member, with_key, filler(3309, label))])


def make_transfer(sender, nonce, fee, lines, memo="", key=None):
    body = E.encode_transfer_body(lines)
    u = E.encode_unsigned(1, 6, nonce, sender, fee, memo, body)
    return u, u + one_entry_witness(key)


# -------------------------------------------------------------- tags, hashes

class TestTags(unittest.TestCase):
    def test_registry_examples(self):
        ex = examples("README.md")["tagged_hash"]
        self.assertEqual(T.th(T.MERKLE_LEAF, b"").hex(), ex["result"])
        self.assertEqual(T.th(T.TX_ID, b"\x00").hex(), ex["result_2"])

    def test_independent_hash_of_two_shortest(self):
        # Hand check: SHA-256 of u8(len) || tag || data.
        pre = bytes([24]) + b"heartwood/merkle/leaf/v1"
        self.assertEqual(T.th(T.MERKLE_LEAF, b""), hashlib.sha256(pre).digest())
        self.assertEqual(len(pre), 25)

    def test_tag_lengths(self):
        with open(os.path.join(SPEC, "README.md"), encoding="utf-8") as f:
            text = f.read()
        block = re.search(r"```example tag_lengths\n(.*?)\n```", text, re.S).group(1)
        seen = set()
        for line in block.split("\n"):
            tag, n = line.split(" = ")
            self.assertEqual(len(tag), int(n), tag)
            self.assertIn(tag, T.REGISTRY)
            seen.add(tag)
        self.assertEqual(seen, set(T.REGISTRY))

    def test_the_finality_rules_tag_hashes_the_worked_example_at_the_lift(self):
        # state.md, "Example: the rules record at the lift": its record and payload under the registry's tag
        with open(os.path.join(SPEC, "state.md"), encoding="utf-8") as f:
            text = f.read()
        part = text.split("### Example: the rules record at the lift\n", 1)[1]
        block = re.search(r"```text\n(.*?)```", part, re.S).group(1)
        ex = dict(line.split(" = ", 1) for line in block.splitlines() if " = " in line)
        record = bytes.fromhex(ex["rules_record"])
        self.assertEqual(len(record), int(ex["rules_record_length"]))
        self.assertEqual(T.th(T.FINALITY_RULES, record).hex(), ex["finality_rules_payload"])
        self.assertIn(T.FINALITY_RULES, T.HASH_TAGS)
        self.assertEqual(len(T.FINALITY_RULES), 27)

    def test_recovery_tag_is_a_hash_tag(self):
        # docs/finality.md section 14.2: the hash of a recovery record
        self.assertEqual(T.RECOVERY, "heartwood/recovery/v1")
        self.assertIn(T.RECOVERY, T.HASH_TAGS)
        self.assertIn(T.RECOVERY, T.REGISTRY)
        self.assertNotIn(T.RECOVERY, T.SIGNING_TAGS)
        self.assertEqual(len(T.th(T.RECOVERY, b"")), 32)

    def test_signing_message_lengths(self):
        with open(os.path.join(SPEC, "README.md"), encoding="utf-8") as f:
            text = f.read()
        block = re.search(r"```example signing_message_lengths\n(.*?)\n```", text, re.S).group(1)
        for line in block.split("\n"):
            tag, rest = line.split(" = ")
            m = re.match(r"tag (\d+) message (\d+)", rest)
            msg = T.sm(tag, CHAIN_DEV, bytes(32), bytes(32))
            self.assertEqual(len(tag), int(m.group(1)))
            self.assertEqual(len(msg), int(m.group(2)))
            self.assertEqual(len(msg), 1 + len(tag) + 72)

    def test_first_two_bytes_cannot_be_tls(self):
        for tag in T.SIGNING_TAGS:
            msg = T.sm(tag, 1, bytes(32), bytes(32))
            self.assertLessEqual(msg[0], 64)
            self.assertEqual(msg[1], 0x68)

    def test_only_registry_tags(self):
        with self.assertRaises(T.TagError):
            T.th("heartwood/unlisted/v1", b"")
        for t in T.RESERVED_TAGS + T.RETIRED_TAGS:
            with self.assertRaises(T.TagError):
                T.th(t, b"")
        with self.assertRaises(T.TagError):
            T.th(T.SIGN_TX, b"")      # a signing tag is not a hash tag
        with self.assertRaises(T.TagError):
            T.sm(T.TX_ID, 1, bytes(32), bytes(32))

    def test_registry_disjoint_from_reserved(self):
        self.assertFalse(set(T.REGISTRY) & set(T.RESERVED_TAGS))
        self.assertFalse(set(T.REGISTRY) & set(T.RETIRED_TAGS))
        self.assertTrue(all(len(t) <= 64 for t in T.REGISTRY))

    def test_chain_ids(self):
        ex = examples("README.md")["chain_ids"]
        for name, (cid, _prefix) in A.NETWORKS.items():
            self.assertEqual(E.u64(cid).hex(), ex[name].split(" = ")[1])


# ------------------------------------------------------------------- bech32m

# BIP-350 test vectors (https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki)
BIP350_VALID = [
    "A1LQFN3A",
    "a1lqfn3a",
    "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
    "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
    "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
    "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
    "?1v759aa",
]
BIP350_INVALID = [
    "\x201xj0phk",            # HRP character out of range
    "\x7f1g6xzxy",            # HRP character out of range
    "\x801vctc34",            # HRP character out of range
    "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4",
    "qyrz8wqd2c9m",           # no separator
    "1qyrz8wqd2c9m",          # empty HRP
    "y1b0jsk6g",              # invalid data character
    "lt1igcx5c0",             # invalid data character
    "in1muywd",               # too short checksum
    "mm1crxm3i",              # invalid character in checksum
    "au1s5cgom",              # invalid character in checksum
    "M1VUXWEZ",               # checksum calculated with the uppercase form of the HRP
    "16plkw9",                # empty HRP
    "1p2gdwpf",               # empty HRP
]


class TestBech32m(unittest.TestCase):
    def test_valid_set(self):
        valid = [s for s in BIP350_VALID if s]
        self.assertGreaterEqual(len(valid), 6)
        for s in valid:
            hrp, data = B.decode(s)
            self.assertEqual(hrp, hrp.lower(), s)
            self.assertEqual(B.encode(hrp, data), s.lower(), s)

    def test_invalid_set(self):
        self.assertEqual(len(BIP350_INVALID), 14)
        for s in BIP350_INVALID:
            with self.assertRaises(B.Bech32Error, msg=repr(s)):
                B.decode(s)

    def test_refusal_codes_of_the_set(self):
        codes = {s: None for s in BIP350_INVALID}
        for s in BIP350_INVALID:
            try:
                B.decode(s)
            except B.Bech32Error as e:
                codes[s] = e.code
        self.assertEqual(codes["M1VUXWEZ"], "bad_checksum")
        self.assertEqual(codes["qyrz8wqd2c9m"], "bad_format")
        self.assertEqual(codes["1qyrz8wqd2c9m"], "bad_format")
        self.assertEqual(codes["y1b0jsk6g"], "bad_format")
        self.assertEqual(codes["in1muywd"], "bad_format")
        self.assertEqual(codes["\x201xj0phk"], "bad_format")
        self.assertTrue(codes["an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4"] == "bad_format")

    def test_bech32_constant_is_m(self):
        self.assertEqual(B.BECH32M_CONST, 0x2BC830A3)
        # A valid Bech32 (not Bech32m) checksum must not verify.
        with self.assertRaises(B.Bech32Error):
            B.decode("A12UEL5L")

    def test_roundtrip_all_lengths(self):
        for n in range(0, 40):
            data = [(i * 7 + n) % 32 for i in range(n)]
            text = B.encode("tice", data)
            self.assertEqual(B.decode(text), ("tice", data))
            self.assertEqual(B.decode(text.upper()), ("tice", data))

    def test_mixed_case_first(self):
        # mixed case is reported before any other failure
        with self.assertRaises(B.Bech32Error) as cm:
            B.decode("Ice1!")
        self.assertEqual(cm.exception.code, "mixed_case")

    def test_non_ascii_does_not_count_as_a_case(self):
        with self.assertRaises(B.Bech32Error) as cm:
            B.decode("ice1éqqqqqq")
        self.assertEqual(cm.exception.code, "bad_format")


class TestBech32mLimit(unittest.TestCase):
    def test_limit(self):
        ok = B.encode("a", [0] * 82)
        self.assertEqual(len(ok), 90)
        B.decode(ok)
        with self.assertRaises(B.Bech32Error):
            B.encode("a", [0] * 83)
        with self.assertRaises(B.Bech32Error) as cm:
            B.decode("a" * 3 + "1" + "q" * 90)
        self.assertEqual(cm.exception.code, "bad_format")


# ------------------------------------------------------------------- address

class TestAddress(unittest.TestCase):
    def test_identities(self):
        ex = examples("primitives.md")["identities"]
        k = KEY["alice"]
        self.assertEqual(A.address(2, k).hex(), ex["address"])
        self.assertEqual(A.key_id(2, k).hex(), ex["key_id"])
        self.assertEqual(A.node_id(2, k).hex(), ex["node_id"])
        self.assertNotEqual(A.key_id(2, k), A.node_id(2, k))
        self.assertEqual(A.address_text(ADDR["alice"], "ice"), ex["address_text_mainnet"])
        self.assertEqual(A.address_text(ADDR["alice"], "tice"), ex["address_text_other"])

    def test_example_key(self):
        ex = examples("primitives.md")["example_key"]
        k = A.example_key("alice")
        self.assertEqual(len(k), int(ex["public_key_length"]))
        self.assertEqual(hashlib.sha256(k).hexdigest(), ex["public_key_sha256"])
        self.assertEqual(k[:32].hex(), ex["public_key_first_32"])
        self.assertTrue(any(k[32:]))

    def test_address_text_examples(self):
        ex = examples("primitives.md")["address_text"]
        self.assertEqual(A.address_text(bytes(32), "ice"), ex["zero_address_mainnet"])
        self.assertEqual(A.address_text(bytes(32), "tice"), ex["zero_address_other"])
        asc = bytes(range(32))
        self.assertEqual(A.address_text(asc, "ice"), ex["ascending_address_mainnet"])
        self.assertEqual(A.address_text(asc, "tice"), ex["ascending_address_other"])
        self.assertEqual(len(ex["zero_address_mainnet"]), int(ex["mainnet_length"]))
        self.assertEqual(len(ex["zero_address_other"]), int(ex["other_length"]))

    def parse_code(self, text, prefix="tice"):
        try:
            A.parse_address_text(text, prefix)
        except A.AddressError as e:
            return e.code
        return "accepted"

    def test_address_text_refusals(self):
        ex = examples("primitives.md")["address_text_refusals"]
        good = ex["good_text"]
        asc = bytes(range(32))
        self.assertEqual(A.parse_address_text(good, "tice"), asc)
        self.assertEqual(self.parse_code(good), ex["valid_lowercase"])
        self.assertEqual(self.parse_code(good.upper()), ex["valid_uppercase"])
        self.assertEqual(A.parse_address_text(good.upper(), "tice"), asc)
        # flipped checksum character
        flipped = good[:-1] + ("q" if good[-1] != "q" else "p")
        self.assertEqual(self.parse_code(flipped), ex["checksum_flipped"])
        # mixed case
        self.assertEqual(self.parse_code("Tice" + good[4:]), ex["mixed_case"])
        # padding bits set: change the last data symbol, recompute the checksum
        hrp, data = B.decode(good)
        data2 = data[:-1] + [data[-1] | 1]
        self.assertEqual(self.parse_code(B.encode(hrp, data2)), ex["padding_set"])
        # 31 bytes
        d31 = B.convertbits(list(asc[:31]), 8, 5, True)
        self.assertEqual(self.parse_code(B.encode("tice", d31)), ex["31_bytes"])
        # the mainnet prefix on a non-mainnet network
        self.assertEqual(self.parse_code(A.address_text(asc, "ice"), "tice"),
                         ex["mainnet_prefix_on_other_network"])
        self.assertEqual(self.parse_code(A.address_text(asc, "tice"), "ice"), "wrong_network")
        # unknown prefix, with a valid checksum
        self.assertEqual(self.parse_code(B.encode("xyz", B.convertbits(list(asc), 8, 5))),
                         ex["unknown_prefix"])
        # no separator, empty
        self.assertEqual(self.parse_code("ticeqqqqqqqqqqqq"), ex["no_separator"])
        self.assertEqual(self.parse_code(""), ex["empty"])

    def test_other_forms_fail(self):
        # a 21-byte address, a Base58Check string, a hex string
        d21 = B.convertbits(list(bytes(range(21))), 8, 5, True)
        self.assertEqual(self.parse_code(B.encode("tice", d21)), "bad_length")
        # mixed case is the first check of the table, so a Base58Check string is mixed_case
        self.assertEqual(self.parse_code("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"), "mixed_case")
        self.assertEqual(self.parse_code("1bvbmseystwetqtfn5au4m4gfg7xjanvn2"), "bad_format")
        self.assertEqual(self.parse_code(bytes(range(32)).hex()), "bad_format")

    def test_bad_length_is_checked_after_the_network(self):
        # 31 bytes with the wrong prefix: wrong_network comes first (table order 4 then 5)
        d31 = B.convertbits(list(bytes(range(31))), 8, 5, True)
        self.assertEqual(self.parse_code(B.encode("ice", d31), "tice"), "wrong_network")

    def test_roundtrip_many(self):
        for i in range(200):
            raw = hashlib.sha256(i.to_bytes(4, "little")).digest()
            for prefix in ("ice", "tice"):
                text = A.address_text(raw, prefix)
                self.assertEqual(len(text), 62 if prefix == "ice" else 63)
                self.assertEqual(A.parse_address_text(text, prefix), raw)

    def test_public_key_checks_in_order(self):
        k = KEY["alice"]
        A.check_public_key(2, k)
        with self.assertRaises(A.AddressError) as cm:
            A.check_public_key(1, k[:10])           # scheme before length
        self.assertEqual(cm.exception.code, "bad_scheme")
        with self.assertRaises(A.AddressError) as cm:
            A.check_public_key(2, k[:10])
        self.assertEqual(cm.exception.code, "bad_key_length")
        with self.assertRaises(A.AddressError) as cm:
            A.check_public_key(2, k[:32] + bytes(1920))
        self.assertEqual(cm.exception.code, "key_t1_zero")
        A.check_public_key(2, bytes(32) + k[32:])   # all-zero rho with non-zero t1 is accepted

    def test_roles(self):
        for r in range(4):
            self.assertEqual(A.check_role(r), r)
        for r, code in ((4, "retired_role"), (5, "unknown_role"), (255, "unknown_role")):
            with self.assertRaises(A.AddressError) as cm:
                A.check_role(r)
            self.assertEqual(cm.exception.code, code)


# -------------------------------------------------------------------- merkle

class TestMerkle(unittest.TestCase):
    def test_examples(self):
        ex = examples("blocks.md")["merkle_roots"]
        items = [b"a", b"b", b"c", b"d", b"e"]
        for name, it in zip("abcde", items):
            self.assertEqual(M.leaf(it).hex(), ex["leaf_" + name])
        self.assertEqual(M.node(M.leaf(b"a"), M.leaf(b"b")).hex(), ex["node_ab"])
        self.assertEqual(M.node(M.leaf(b"c"), M.leaf(b"d")).hex(), ex["node_cd"])
        for n in range(6):
            self.assertEqual(M.root(items[:n]).hex(), ex["root_%d_item%s" % (n, "" if n == 1 else "s")])

    def test_empty_by_hand(self):
        pre = b"\x18heartwood/merkle/leaf/v1"
        self.assertEqual(len(pre), 25)
        self.assertEqual(M.root([]), hashlib.sha256(pre).digest())

    def test_split_point(self):
        self.assertEqual([M.split_point(n) for n in (2, 3, 4, 5, 8, 9, 16, 17)],
                         [1, 2, 2, 4, 4, 8, 8, 16])

    def test_split_shapes(self):
        ex = examples("blocks.md")["merkle_roots"]
        l = [M.leaf(x) for x in (b"a", b"b", b"c", b"d", b"e")]
        r3 = M.node(M.node(l[0], l[1]), l[2])
        self.assertEqual(r3.hex(), ex["root_3_items"])
        r5 = M.node(bytes.fromhex(ex["root_4_items"]), l[4])
        self.assertEqual(r5.hex(), ex["root_5_items"])

    def test_inclusion_proofs(self):
        for n in range(1, 20):
            items = [bytes([i]) * (i % 5 + 1) for i in range(n)]
            rt = M.root(items)
            for i in range(n):
                proof = M.inclusion_proof(items, i)
                self.assertTrue(M.verify_inclusion(items[i], proof, rt), (n, i))
                self.assertFalse(M.verify_inclusion(items[i] + b"x", proof, rt))
                self.assertFalse(M.verify_inclusion(items[i], proof, M.root(items + [b"z"])))

    def test_witness_root_applies_leaf_twice(self):
        ws = [b"\x00", b"\x01abc"]
        inner = [T.th(T.WITNESS_LEAF, w) for w in ws]
        self.assertEqual(M.witness_root(ws), M.root(inner))
        self.assertNotEqual(M.witness_root(ws), M.root(ws))

    def test_payload_root_header_example(self):
        ex = examples("blocks.md")
        # the two ids in the table of "Example: a header"
        a = bytes.fromhex("152e02270bec539ad040057e0f26104e6aa6fb58e92edfe7c37ae2b0bdf1fb0a")
        b = bytes.fromhex("e3ab407ebeaec1170ae3c0889a459ec9cbba316aebceefc42161320148d7005f")
        self.assertEqual(M.payload_root([a, b]).hex(),
                         "2be5f146e3da9ea6d55678dce3310aea280ff81bc54ac0fbdd245947968c2e38")
        with self.assertRaises(ValueError):
            M.payload_root([a[:31]])


# ------------------------------------------------------------ scalars, texts

class TestScalars(unittest.TestCase):
    def test_amounts(self):
        for line in examples("primitives.md")["amounts"].items():
            text, verdict = line
            # the keys are written like '01'; the two repeated rows are expanded below
            if "repeated" in text:
                continue
            s = text.strip("'")
            if verdict == "accepted":
                self.assertEqual(E.amount_text(E.parse_amount_text(s)), s)
            else:
                refusal(self, verdict, E.parse_amount_text, s)
        refusal(self, "amount_overflow", E.parse_amount_text, "9" * 5000)
        refusal(self, "bad_amount_text", E.parse_amount_text, "0" + "9" * 4999)

    def test_amount_non_ascii_digits(self):
        refusal(self, "bad_amount_text", E.parse_amount_text, "١")   # Arabic-indic one
        refusal(self, "bad_amount_text", E.parse_amount_text, "1\n")
        self.assertEqual(E.parse_amount_text("0"), 0)
        self.assertEqual(E.parse_amount_text(str(2 ** 128 - 1)), 2 ** 128 - 1)

    def test_names(self):
        for text, verdict in examples("primitives.md")["names"].items():
            name = text.strip("'")
            if verdict == "accepted":
                self.assertEqual(E.check_name(name), name.encode())
            else:
                refusal(self, verdict, E.check_name, name)
        refusal(self, "bad_name", E.check_name, "álice")
        self.assertEqual(E.encode_name("alice"), bytes.fromhex("05616c696365"))

    def test_memo(self):
        self.assertEqual(E.encode_memo("hi"), bytes.fromhex("026869"))
        self.assertEqual(E.encode_memo(""), b"\x00")
        E.encode_memo("a" * 255)
        refusal(self, "memo_too_long", E.encode_memo, "a" * 256)
        refusal(self, "bad_utf8", E.encode_memo, b"\xff\xfe")
        refusal(self, "bad_utf8", E.encode_memo, b"\xed\xa0\x80")        # surrogate
        refusal(self, "bad_utf8", E.encode_memo, b"\xc0\xaf")            # overlong

    def test_public_key_in_body(self):
        k = KEY["alice"]
        enc = E.encode_public_key(k)
        self.assertEqual(len(enc), 1955)
        r = E.Reader(enc)
        self.assertEqual(E.read_public_key(r), (2, k))
        refusal(self, "bad_scheme", E.read_public_key, E.Reader(b"\x01" + enc[1:]))
        refusal(self, "bad_key_length", E.read_public_key, E.Reader(b"\x02" + E.u16(100) + k))
        refusal(self, "key_t1_zero", E.read_public_key,
                E.Reader(b"\x02" + E.u16(1952) + k[:32] + bytes(1920)))
        refusal(self, "truncated", E.read_public_key, E.Reader(enc[:100]))


# -------------------------------------------------------------- witness sizes

class TestWitnessFraming(unittest.TestCase):
    def test_framing_example(self):
        ex = examples("primitives.md")["witness_framing"]
        self.assertEqual(E.u16(0).hex(), ex["entry_key_len_without_key"])
        self.assertEqual(E.u16(1952).hex(), ex["entry_key_len_with_key"])
        self.assertEqual(E.u16(3309).hex(), ex["entry_sig_len"])
        sig = filler(3309)
        one = E.encode_witness([(0, None, sig)])
        self.assertEqual(len(one), int(ex["witness_one_entry"]))
        self.assertEqual(len(one) - 1, int(ex["entry_without_key"]))
        self.assertEqual(len(E.encode_witness([(0, KEY["alice"], sig)])),
                         int(ex["witness_one_entry_with_key"]))
        for n, name in ((2, "witness_two_entries"), (3, "witness_three_entries"),
                        (5, "witness_five_entries")):
            self.assertEqual(len(E.encode_witness([(i, None, sig) for i in range(n)])),
                             int(ex[name]))
        self.assertEqual(E.encode_block_witness(sig)[:3].hex(), ex["block_witness_prefix"])
        self.assertEqual(len(E.encode_block_witness(sig)), int(ex["block_witness_length"]))
        self.assertEqual(E.encode_block_witness().hex(), ex["block_witness_genesis"])


# --------------------------------------------------------- transaction vectors

class TestTransactions(unittest.TestCase):
    def setUp(self):
        self.alice = ADDR["alice"]
        self.bob = ADDR["bob"]
        self.fee_first = 1292 * 31_250_000_000_000
        self.fee_later = 316 * 31_250_000_000_000

    def test_signing_contexts(self):
        ex = examples("transactions.md")["signing_contexts"]
        u = E.encode_unsigned(1, 6, 1, self.alice, 0, "",
                              E.encode_transfer_body([(10 ** 18, self.bob)]))
        txid = E.txid(u)
        self.assertEqual(txid.hex(), ex["txid"])
        m1 = E.tx_signing_message(txid, CHAIN_DEV, GENESIS_STANDIN)
        ceremony = E.ceremony_id(CHAIN_DEV, "iceroot-devnet", 1767225600, CEREMONY_NONCE)
        m0 = E.tx_signing_message(txid, CHAIN_DEV, ceremony)
        self.assertEqual(m1.hex(), ex["message_above_height_1"])
        self.assertEqual(m0.hex(), ex["message_in_genesis_block"])
        self.assertNotEqual(m0, m1)

    def check_transfer(self, name, nonce, amount, fee, sender=None, key=None, w_len=None):
        ex = examples("transactions.md")[name]
        sender = sender or self.alice
        u, t = make_transfer(sender, nonce, fee, [(amount, self.bob)], key=key)
        self.assertEqual(u.hex(), ex["unsigned_hex"])
        self.assertEqual(len(u), int(ex["unsigned_length"]))
        self.assertEqual(E.txid(u).hex(), ex["txid"])
        self.assertEqual(E.tx_signing_message(E.txid(u), CHAIN_DEV, GENESIS_STANDIN).hex(),
                         ex["signing_message_hex"])
        self.assertEqual(len(t), int(ex["transaction_length"]))
        self.assertEqual(len(t) - len(u), int(ex["witness_length"]))
        self.assertEqual(E.fee_units(len(t), int(ex["signatures_counted"]), 85),
                         int(ex["fee_units"]))
        return t

    def test_transfer_first(self):
        t = self.check_transfer("transfer_first", 1, 10 ** 18, self.fee_first, key=KEY["alice"])
        ex = examples("transactions.md")["transfer_first"]
        self.assertEqual(E.fee_floor(len(t), 1, 85, 31_250_000_000_000), int(ex["fee_base_units"]))
        tx = E.decode_tx(t)
        self.assertEqual(tx.signatures, 1)
        self.assertEqual(tx.txid.hex(), ex["txid"])
        self.assertTrue(E.reencode_check(tx))
        self.assertEqual(tx.witness["key"], KEY["alice"])

    def test_transfer_later(self):
        t = self.check_transfer("transfer_later", 2, 2_500_000_000_000_000_000, self.fee_later)
        tx = E.decode_tx(t)
        self.assertIsNone(tx.witness["key"])
        self.assertEqual(tx.body["lines"], [(2_500_000_000_000_000_000, self.bob)])

    def test_transfer_second_key(self):
        fee = 474 * 31_250_000_000_000
        ex = examples("transactions.md")["transfer_second_key"]
        u = E.encode_unsigned(1, 6, 2, self.alice, fee, "",
                              E.encode_transfer_body([(10 ** 18, self.bob)]))
        w = E.encode_witness([(0, None, filler(3309, "a")), (1, None, filler(3309, "b"))])
        self.assertEqual(u.hex(), ex["unsigned_hex"])
        self.assertEqual(len(w), int(ex["witness_length"]))
        tx = E.decode_tx(u + w)
        self.assertEqual(tx.signatures, 2)
        self.assertEqual(E.fee_units(len(u + w), 2, 85), int(ex["fee_units"]))
        self.assertEqual(tx.txid.hex(), ex["txid"])

    def test_transfer_multisig(self):
        ex = examples("transactions.md")["transfer_multisig"]
        dora = ADDR["dora"]
        fee = 631 * 31_250_000_000_000
        u = E.encode_unsigned(1, 6, 7, dora, fee, "",
                              E.encode_transfer_body([(10 ** 18, self.bob)]))
        w = E.encode_witness([(m, None, filler(3309, str(m))) for m in (0, 2, 4)])
        self.assertEqual(u.hex(), ex["unsigned_hex"])
        self.assertEqual(len(w), int(ex["witness_length"]))
        tx = E.decode_tx(u + w)
        self.assertEqual(tx.signatures, 3)
        self.assertEqual(E.fee_units(len(u + w), 3, 85), int(ex["fee_units"]))
        self.assertEqual(tx.txid.hex(), ex["txid"])

    def test_transfer_largest(self):
        ex = examples("transactions.md")["transfer_largest"]
        lines = [(1, bytes([i % 256]) * 32) for i in range(256)]
        u = E.encode_unsigned(1, 6, 7, ADDR["dora"], 7194 * 31_250_000_000_000, "m" * 255,
                              E.encode_transfer_body(lines))
        w = E.encode_witness([(m, None, filler(3309, str(m))) for m in range(5)])
        self.assertEqual(len(u), int(ex["unsigned_length"]))
        self.assertEqual(len(u + w), int(ex["transaction_length"]))
        self.assertEqual(E.fee_units(len(u + w), 5, 85), int(ex["fee_units"]))
        tx = E.decode_tx(u + w)
        self.assertEqual(len(tx.body["lines"]), 256)
        lim = examples("transactions.md")["transaction_limit"]
        self.assertEqual(E.MAX_TX_BYTES - len(u + w), int(lim["largest_transfer_leaves"]))

    def test_operations_text_vectors(self):
        sender = bytes(range(1, 33))
        # BURN of 0.02 ROOT, fee 0, nonce 7
        body = E.encode_burn_body(2 * 10 ** 16)
        self.assertEqual(body[32:].hex(), "000082dfe40d47000000000000000000")
        u = E.encode_unsigned(2, 0, 7, sender, 0, "", body)
        self.assertEqual(len(u), 112)
        self.assertEqual(E.txid(u).hex(),
                         "834127b4918ade4d228856d8689bb894096f7da0ccbf3ada1504af606fcf31ae")
        # TRANSFER of 3 and 2.5 ROOT, memo "hi"
        lines = [(3 * 10 ** 18, b"\xa1" * 32), (25 * 10 ** 17, b"\xb2" * 32)]
        body = E.encode_transfer_body(lines)
        self.assertEqual(len(body), 130)
        u = E.encode_unsigned(1, 6, 7, sender, 10_656_250_000_000_000, "hi", body)
        self.assertEqual(len(u), 196)
        self.assertEqual(E.txid(u).hex(),
                         "b6bad5583d914abffc1c2e972938549b6be1c87f55c521c79f939fc2542e353c")
        self.assertEqual(E.fee_floor(3512, 1, 85, 31_250_000_000_000), 10_656_250_000_000_000)
        # VOTE sizes etc. belong to the operations reference

    def test_fee_floor_edges(self):
        ex = examples("transactions.md")["fee_floor_edges"]
        got = [E.fee_units(2999, 1, 85), E.fee_units(3000, 1, 85), E.fee_units(3001, 1, 85),
               E.fee_units(3002, 1, 85), E.fee_units(6000, 2, 85)]
        want = [int(re.search(r"units = (\d+)", v).group(1)) for v in ex.values()]
        self.assertEqual(got, want)

    def test_fee_floor_checked_arithmetic(self):
        refusal(self, "amount_overflow", E.fee_floor, 100, 0, 1, 2 ** 128)
        self.assertEqual(E.fee_floor(0, 0, 0, 5), 0)
        self.assertEqual(E.fee_floor(1, 0, 0, 5), 5)          # ceil(1/2) = 1

    def test_registration_and_claim_fees(self):
        ex = examples("transactions.md")
        vr = ex["validator_registration"]
        self.assertEqual(E.fee_units(int(vr["transaction_length"]),
                                     int(vr["signatures_counted"]),
                                     int(vr["surcharge_addon_bytes"])), int(vr["fee_units"]))
        nc = ex["name_claim_sizes"]
        self.assertEqual(E.fee_units(int(nc["transaction_length"]),
                                     int(nc["signatures_counted"]), 4_000_000),
                         int(nc["fee_units"]))
        # name claim: authorization witness (3316) + 2 body-framing overheads
        self.assertEqual(int(nc["body_length"]), 45 + 5 + 3316)

    def test_sizes_table(self):
        sig = filler(3309)
        self.assertEqual(146 + len(E.encode_witness([(0, None, sig)])), 3462)
        self.assertEqual(146 + len(E.encode_witness([(0, KEY["alice"], sig)])), 5414)

    # ----- decoder negatives, in the order of the decoding list -------------

    def valid_first(self):
        return make_transfer(self.alice, 1, 0, [(1, self.bob)], key=KEY["alice"])[1]

    def typed(self, group, typ, nonce=1):
        """A transaction of the given type pair with an empty body, built by the ordinary builders."""
        u = E.encode_unsigned(group, typ, nonce, self.alice, 0, "", b"")
        return u + one_entry_witness(KEY["alice"] if nonce == 1 else None)

    def test_decode_order(self):
        t = self.valid_first()
        E.decode_tx(t)
        refusal(self, "tx_too_large", E.decode_tx, t + bytes(40000))
        refusal(self, "format_unlisted", E.decode_tx, b"\x02" + t[1:])
        # the type pair is an argument of the unsigned-part builder; the witness is the builder's own
        for group, typ, want in ((3, 0, "reserved_type"), (5, 0, "reserved_type"), (0, 1, "reserved_type"),
                                 (1, 3, "unknown_type"),
                                 # the asset group: 3 / 0 to 3 / 12 are reserved, the rest of the group is unknown
                                 (3, 12, "reserved_type"), (3, 13, "unknown_type"), (4, 3, "unknown_type")):
            refusal(self, want, E.decode_tx, self.typed(group, typ))
        self.assertEqual([E.type_class(3, x) for x in (0, 12, 13, 65535)],
                         ["reserved_type", "reserved_type", "unknown_type", "unknown_type"])
        # nonce 0 on a transfer
        refusal(self, "nonce_zero", E.decode_tx, make_transfer(self.alice, 0, 0, [(1, self.bob)], key=KEY["alice"])[1])
        # an empty buffer and one cut inside the header
        refusal(self, "truncated", E.decode_tx, b"")
        refusal(self, "truncated", E.decode_tx, t[:20])
        # the type check precedes the nonce check
        refusal(self, "unknown_type", E.decode_tx, self.typed(1, 3, nonce=0))

    def test_memo_utf8(self):
        sender = self.alice
        body = E.encode_transfer_body([(1, self.bob)])
        u = (E.encode_unsigned(1, 6, 2, sender, 0, "", body))
        bad = u[:63] + b"\x02\xff\xfe" + u[64:]
        refusal(self, "bad_utf8", E.decode_tx, bad + one_entry_witness())
        # a memo cut short is truncated
        cut = u[:63] + b"\x09ab"
        refusal(self, "truncated", E.decode_tx, cut)

    def test_body_refusals(self):
        s = self.alice
        def tx(body, group=1, typ=6, nonce=2):
            return E.encode_unsigned(group, typ, nonce, s, 0, "", body) + one_entry_witness()
        refusal(self, "asset_not_accepted", E.decode_tx,
                tx(b"\x01" + bytes(31) + E.u16(1) + E.u128(1) + self.bob))
        refusal(self, "count_out_of_range", E.decode_tx, tx(bytes(32) + E.u16(0)))
        refusal(self, "count_out_of_range", E.decode_tx, tx(bytes(32) + E.u16(257)))
        refusal(self, "amount_zero", E.decode_tx, tx(bytes(32) + E.u16(1) + E.u128(0) + self.bob))
        # a count in range with the lines missing is truncated
        refusal(self, "truncated", E.decode_tx,
                E.encode_unsigned(1, 6, 2, s, 0, "", bytes(32) + E.u16(2) + E.u128(1) + self.bob))
        # the sum of amounts plus the fee overflows u128
        big = E.u128(2 ** 128 - 1)
        refusal(self, "amount_overflow", E.decode_tx,
                tx(bytes(32) + E.u16(2) + big + self.bob + E.u128(1) + self.bob))
        refusal(self, "amount_zero", E.decode_tx, tx(bytes(32) + E.u128(0), 2, 0))
        refusal(self, "bad_name", E.decode_tx, tx(b"\x00", 4, 0))
        refusal(self, "bad_name", E.decode_tx, tx(b"\x02aB", 4, 0))
        refusal(self, "bad_name", E.decode_tx, tx(b"\x15" + b"a" * 21, 4, 0))
        self.assertEqual(E.decode_tx(tx(b"\x05alice", 4, 0)).body["name"], "alice")

    def test_witness_refusals(self):
        s = self.alice
        u2 = E.encode_unsigned(1, 6, 2, s, 0, "", E.encode_transfer_body([(1, self.bob)]))
        sig = filler(3309)
        refusal(self, "witness_count_zero", E.decode_tx, u2 + b"\x00")
        refusal(self, "witness_count_high", E.decode_tx, u2 + b"\x06")
        refusal(self, "truncated", E.decode_tx, u2)
        refusal(self, "truncated", E.decode_tx, u2 + b"\x01")
        refusal(self, "member_out_of_range", E.decode_tx,
                u2 + b"\x01\x02\x05" + E.u16(0))
        refusal(self, "member_order", E.decode_tx,
                u2 + E.encode_witness([(1, None, sig), (1, None, sig)]))
        refusal(self, "member_order", E.decode_tx,
                u2 + E.encode_witness([(2, None, sig), (1, None, sig)]))
        refusal(self, "bad_key_length", E.decode_tx, u2 + b"\x01\x02\x00" + E.u16(10))
        # a key carried at a nonce that is not 1
        refusal(self, "key_not_allowed", E.decode_tx,
                u2 + E.encode_witness([(0, KEY["alice"], sig)]))
        # nonce 1 without the key
        u1 = E.encode_unsigned(1, 6, 1, s, 0, "", E.encode_transfer_body([(1, self.bob)]))
        refusal(self, "key_missing", E.decode_tx, u1 + E.encode_witness([(0, None, sig)]))
        refusal(self, "key_missing", E.decode_tx, u1 + E.encode_witness([(1, KEY["alice"], sig)]))
        # nonce 1, key not hashing to the sender (a valid, different key)
        refusal(self, "key_address_mismatch", E.decode_tx,
                u1 + E.encode_witness([(0, KEY["bob"], sig)]))
        refusal(self, "key_t1_zero", E.decode_tx,
                u1 + E.encode_witness([(0, KEY["alice"][:32] + bytes(1920), sig)]))
        # trailing bytes
        refusal(self, "trailing_bytes", E.decode_tx, u2 + E.encode_witness([(0, None, sig)]) + b"\x00")
        # a second entry that carries a key
        refusal(self, "key_not_allowed", E.decode_tx,
                u1 + E.encode_witness([(0, KEY["alice"], sig), (1, KEY["bob"], sig)]))

    def test_member_and_count_bounds_follow_the_milestone_key_count(self):
        # primitives.md, Witness: count and member are bounded by multisig.maxKeys, in a transaction's own
        # witness and in the authorization embedded in a name claim alike
        s = self.alice
        sig = filler(3309)
        u2 = E.encode_unsigned(1, 6, 2, s, 0, "", E.encode_transfer_body([(1, self.bob)]))
        for member, keys, want in ((2, 3, None), (3, 3, "member_out_of_range"), (4, 5, None),
                                   (4, 4, "member_out_of_range"), (5, 5, "member_out_of_range")):
            t = u2 + E.encode_witness([(member, None, sig)])
            if want is None:
                self.assertEqual(E.decode_tx(t, max_keys=keys).witness["entries"][0]["member"], member)
            else:
                refusal(self, want, E.decode_tx, t, max_keys=keys)
        refusal(self, "witness_count_high", E.decode_tx, u2 + b"\x04", max_keys=3)
        body_head = b"\x05alice" + bytes(32) + E.u64(0) + E.u32(100)

        def claim(authorization):
            return E.encode_unsigned(4, 1, 2, s, 0, "", body_head + authorization) + one_entry_witness()

        for member, keys, want in ((2, 3, None), (3, 3, "member_out_of_range"), (4, 5, None),
                                   (4, 4, "member_out_of_range")):
            t = claim(E.encode_witness([(member, None, sig)]))
            if want is None:
                E.decode_tx(t, max_keys=keys)
            else:
                refusal(self, want, E.decode_tx, t, max_keys=keys)
        refusal(self, "witness_count_high", E.decode_tx, claim(b"\x04"), max_keys=3)
        refusal(self, "witness_count_high", E.decode_tx, claim(b"\x06"))
        # the multisig registration count follows the same number
        reg = E.encode_unsigned(2, 5, 2, s, 0, "", b"\x01\x04") + one_entry_witness()
        refusal(self, "count_out_of_range", E.decode_tx, reg, max_keys=3)

    def test_genesis_issue(self):
        ex = examples("genesis.md")["genesis_issue_record"]
        lines = [(b"\x10" * 32, 34_000_000 * 10 ** 18), (b"\x20" * 32, 33_000_000 * 10 ** 18),
                 (b"\x30" * 32, 33_000_000 * 10 ** 18)]
        u = E.encode_unsigned(0, 0, 0, bytes(32), 0, "", E.encode_genesis_issue_body(lines))
        self.assertEqual(u.hex(), ex["u_hex"])
        self.assertEqual(len(u), int(ex["u_length"]))
        t = u + b"\x00"
        self.assertEqual(len(t), int(ex["t_length"]))
        tx = E.decode_tx(t)
        self.assertEqual(tx.txid.hex(), ex["txid"])
        self.assertEqual(T.th(T.WITNESS_LEAF, tx.w).hex(), ex["witness_leaf"])
        self.assertEqual(tx.signatures, 0)
        # issuance-specific refusals, in header order
        body = E.encode_genesis_issue_body(lines)
        refusal(self, "nonce_zero_only", E.decode_tx, E.encode_unsigned(0, 0, 1, bytes(32), 0, "", body) + b"\x00")
        refusal(self, "sender_not_zero", E.decode_tx, E.encode_unsigned(0, 0, 0, b"\x01" + bytes(31), 0, "", body) + b"\x00")
        refusal(self, "fee_not_zero", E.decode_tx, E.encode_unsigned(0, 0, 0, bytes(32), 1, "", body) + b"\x00")
        refusal(self, "witness_count_unexpected", E.decode_tx, u + b"\x01")
        refusal(self, "not_increasing", E.decode_tx,
                E.encode_unsigned(0, 0, 0, bytes(32), 0, "",
                                  E.encode_genesis_issue_body([lines[1], lines[0]])) + b"\x00")
        refusal(self, "not_increasing", E.decode_tx,
                E.encode_unsigned(0, 0, 0, bytes(32), 0, "",
                                  E.encode_genesis_issue_body([lines[0], lines[0]])) + b"\x00")
        body0 = bytes(32) + E.u32(0)
        refusal(self, "count_out_of_range", E.decode_tx,
                E.encode_unsigned(0, 0, 0, bytes(32), 0, "", body0) + b"\x00")
        # 680 lines is the largest record, 681 is refused before any line is read
        big = bytes(32) + E.u32(681)
        refusal(self, "count_out_of_range", E.decode_tx,
                E.encode_unsigned(0, 0, 0, bytes(32), 0, "", big) + b"\x00")
        recs = [((i + 1).to_bytes(32, "big"), 1) for i in range(680)]
        t680 = E.encode_unsigned(0, 0, 0, bytes(32), 0, "",
                                 E.encode_genesis_issue_body(recs)) + b"\x00"
        self.assertEqual(len(t680), 32741)
        E.decode_tx(t680)


# --------------------------------------------------- signing messages, proofs

class TestSigningMessages(unittest.TestCase):
    def test_proof_of_possession(self):
        ex = examples("transactions.md")["proof_of_possession"]
        k = A.example_key("validator-consensus")
        acct = ADDR["alice"]
        body = E.pop_body(2, acct, 1, 2, k)
        self.assertEqual(len(body), int(ex["body_length"]))
        self.assertEqual(body.hex()[:len(ex["body_prefix_hex"])], ex["body_prefix_hex"])
        self.assertEqual(hashlib.sha256(body).hexdigest(), ex["body_sha256"])
        d = E.pop_digest(2, acct, 1, 2, k)
        self.assertEqual(d.hex(), ex["digest"])
        m = E.pop_signing_message(2, acct, 1, 2, k, CHAIN_DEV, GENESIS_STANDIN)
        self.assertEqual(m.hex(), ex["message_hex"])
        self.assertEqual(len(m), int(ex["message_length"]))

    def test_roles_differ(self):
        ex = examples("transactions.md")["proof_roles_differ"]
        k = A.example_key("validator-consensus")
        acct = ADDR["alice"]
        kn = A.example_key("validator-node")
        self.assertEqual(E.pop_digest(2, acct, 1, 2, k).hex(), ex["consensus_key_role_2_digest"])
        self.assertEqual(E.pop_digest(3, acct, 1, 2, kn).hex(), ex["node_key_role_3_digest"])
        self.assertEqual(E.pop_digest(2, acct, 1, 2, kn).hex(), ex["node_key_role_2_digest"])
        self.assertEqual(E.pop_digest(3, acct, 1, 2, k).hex(), ex["consensus_key_role_3_digest"])
        self.assertNotEqual(E.pop_digest(2, acct, 1, 2, k), E.pop_digest(3, acct, 1, 2, k))
        self.assertNotEqual(E.pop_digest(2, acct, 1, 2, k),
                            E.pop_digest(2, ADDR["bob"], 1, 2, k))
        self.assertNotEqual(E.pop_digest(2, acct, 1, 2, k), E.pop_digest(2, acct, 2, 2, k))

    def test_roles_in_proof_refused(self):
        k = A.example_key("alice")
        refusal(self, "retired_role", E.pop_body, 4, ADDR["alice"], 1, 2, k)
        refusal(self, "unknown_role", E.pop_body, 5, ADDR["alice"], 1, 2, k)

    def test_proof_in_genesis(self):
        ex = examples("transactions.md")["proof_in_genesis"]
        ceremony = E.ceremony_id(CHAIN_DEV, "iceroot-devnet", 1767225600, CEREMONY_NONCE)
        k = A.example_key("validator-consensus")
        m = E.pop_signing_message(2, ADDR["alice"], 1, 2, k, CHAIN_DEV, ceremony)
        self.assertEqual(m.hex(), ex["role_2_message_in_genesis_block"])

    def test_name_transfer(self):
        ex = examples("transactions.md")["name_transfer"]
        d = E.name_transfer_digest("alice", ADDR["alice"], ADDR["bob"], 12, 5000)
        pre = (E.encode_name("alice") + ADDR["alice"] + ADDR["bob"] + E.u64(12) + E.u32(5000))
        self.assertEqual(len(pre), int(ex["digest_preimage_length"]))
        self.assertEqual(d.hex(), ex["digest"])
        m = E.name_transfer_signing_message("alice", ADDR["alice"], ADDR["bob"], 12, 5000,
                                            CHAIN_DEV, GENESIS_STANDIN)
        self.assertEqual(m.hex(), ex["message_hex"])
        self.assertEqual(len(m), int(ex["message_length"]))

    def test_name_transfer_in_operations_text(self):
        genesis = hashlib.sha256(b"example genesis").digest()
        self.assertEqual(genesis.hex(),
                         "8a2ab426baa2071ed2a8efd26b201ab9ac21e4df70aad66ddb656d37f40db712")
        d = E.name_transfer_digest("alice", b"\x11" * 32, b"\x22" * 32, 12, 5000)
        self.assertEqual(d.hex(),
                         "3cffa8f118ffe8b3ed2530b961d56c26504e314daebb4eda69b3e49578c342c2")
        m = E.name_transfer_signing_message("alice", b"\x11" * 32, b"\x22" * 32, 12, 5000,
                                            7668, genesis)
        self.assertEqual(len(m), 104)
        self.assertTrue(m.startswith(bytes([31]) + b"heartwood/sign/name-transfer/v1"
                                     + E.u64(7668) + genesis))

    def test_off_chain_message_is_separate(self):
        text = "sign in to example"
        d = E.message_digest(text)
        self.assertEqual(d, hashlib.sha256(text.encode()).digest())
        m = E.message_signing_message(text, CHAIN_DEV, GENESIS_STANDIN)
        self.assertTrue(m.startswith(bytes([25]) + b"heartwood/sign/message/v1"))
        self.assertEqual(len(m), 98)
        tx = E.tx_signing_message(d, CHAIN_DEV, GENESIS_STANDIN)
        self.assertNotEqual(m[1:], tx[1:])

    def test_ceremony_id(self):
        ex = examples("README.md")["ceremony_id"]
        pre = E.ceremony_preimage(27668, "iceroot-devnet", 1767225600, CEREMONY_NONCE)
        # the preimage is 59 bytes (genesis.md); the whole hashed input 1d || tag || preimage is 89
        self.assertEqual(len(pre), int(ex["preimage_length"]))
        self.assertEqual(len(pre), 59)
        self.assertEqual(1 + len(T.GENESIS_CEREMONY) + len(pre), int(ex["hash_input_length"]))
        self.assertEqual(E.ceremony_id(27668, "iceroot-devnet", 1767225600, CEREMONY_NONCE).hex(),
                         ex["ceremony_id"])
        g = examples("genesis.md")["ceremony_id_devnet"]
        self.assertEqual(pre.hex(), g["preimage_hex"])
        self.assertEqual(ex["ceremony_id"], g["ceremony_id"])
        # SHA-256 of 1d || tag || preimage, by hand
        self.assertEqual(hashlib.sha256(b"\x1d" + b"heartwood/genesis-ceremony/v1" + pre).hexdigest(),
                         ex["ceremony_id"])
        # a different nonce, name, epoch or chain id gives a different id
        base = E.ceremony_id(27668, "iceroot-devnet", 1767225600, CEREMONY_NONCE)
        self.assertNotEqual(base, E.ceremony_id(27668, "iceroot-devnet", 1767225600, bytes(32)))
        self.assertNotEqual(base, E.ceremony_id(17668, "iceroot-devnet", 1767225600, CEREMONY_NONCE))
        self.assertNotEqual(base, E.ceremony_id(27668, "iceroot-devnet2", 1767225600, CEREMONY_NONCE))
        self.assertNotEqual(base, E.ceremony_id(27668, "iceroot-devnet", 1767225601, CEREMONY_NONCE))
        self.assertEqual(GENESIS_STANDIN.hex(), examples("README.md")["genesis_context"]["genesis_hash_standin"])


# -------------------------------------------------------------------- blocks

def header_fields(**over):
    h = dict(header_version=1, timestamp=480, height=54,
             previous_block=bytes.fromhex("2797389a01f0fad1737bc45fd06752ef5d06034f732edc93ab9e23d11057d099"),
             number_of_transactions=2, total_fee=2000002, reward=1_900_000_000_000_000_000,
             payload_length=8876,
             payload_root=bytes.fromhex("2be5f146e3da9ea6d55678dce3310aea280ff81bc54ac0fbdd245947968c2e38"),
             witness_root=bytes.fromhex("927b2ea471f2d737cf1df942a425cb7bbc6ed76b45baba86c79631d8c730eae4"),
             economics_hash=bytes.fromhex("66de11453c535f796e3278a895c7d9b04de6f1a98760e98fdd713f2232761902"),
             producer=b"\x42" * 32, max_height_previously_forged=0, max_height_prevoted=0,
             validator_set_hash=bytes(32))
    h.update(over)
    return h


class TestBlocks(unittest.TestCase):
    def test_header_249(self):
        ex = examples("blocks.md")["header_v1"]
        hb = E.encode_header(header_fields())
        self.assertEqual(hb.hex(), ex["header_249_hex"])
        self.assertEqual(len(hb), 249)
        self.assertEqual(E.block_id(hb).hex(), ex["block_id_249"])
        self.assertEqual(len(hb) + 3312, int(ex["signed_header_length_249"]))
        # block length: header + witness + (4 + 3462) + (4 + 5414)
        self.assertEqual(len(hb) + 3312 + 4 + 3462 + 4 + 5414, int(ex["block_length_249"]))
        h = E.read_header(E.Reader(hb))
        self.assertEqual(h, header_fields())
        self.assertEqual(E.encode_header(h), hb)

    def test_header_empty_block(self):
        ex = examples("blocks.md")["header_v1_empty"]
        empty = M.root([])
        raw = bytes.fromhex(ex["header_249_hex"])
        parsed = E.read_header(E.Reader(raw))
        self.assertEqual(parsed["height"], 55)
        self.assertEqual(parsed["timestamp"], 488)
        self.assertEqual(parsed["payload_root"], empty)
        self.assertEqual(parsed["witness_root"], empty)
        self.assertEqual(parsed["producer"], b"\x43" * 32)
        self.assertEqual(E.encode_header(parsed), raw)
        self.assertEqual(E.block_id(raw).hex(), ex["block_id_249"])

    def test_block_signing_message(self):
        ex = examples("blocks.md")["block_signing_message"]
        bid = E.block_id(E.encode_header(header_fields()))
        m = E.block_signing_message(bid, CHAIN_DEV, GENESIS_STANDIN)
        self.assertEqual(m.hex(), ex["message_hex"])
        self.assertEqual(len(m), int(ex["message_length"]))

    def test_header_refusals(self):
        hb = E.encode_header(header_fields())
        refusal(self, "header_version_unlisted", E.read_header, E.Reader(b"\x02" + hb[1:]))
        refusal(self, "header_version_unlisted", E.read_header, E.Reader(hb), listed_versions=())
        refusal(self, "truncated", E.read_header, E.Reader(b""))
        refusal(self, "truncated", E.read_header, E.Reader(hb[:100]))
        refusal(self, "reserved_field_nonzero", E.read_header,
                E.Reader(E.encode_header(header_fields(max_height_prevoted=1))))
        refusal(self, "reserved_field_nonzero", E.read_header,
                E.Reader(E.encode_header(header_fields(max_height_previously_forged=1))))
        refusal(self, "reserved_field_nonzero", E.read_header,
                E.Reader(E.encode_header(header_fields(validator_set_hash=b"\x01" * 32))))
        E.read_header(E.Reader(E.encode_header(header_fields(max_height_prevoted=1))),
                      finality_on=True)

    def test_block_witness(self):
        sig = filler(3309)
        w = E.encode_block_witness(sig)
        self.assertEqual(len(w), 3312)
        self.assertEqual(E.read_block_witness(E.Reader(w), 2), sig)
        self.assertIsNone(E.read_block_witness(E.Reader(b"\x00\x00\x00"), 1))
        refusal(self, "bad_block_witness", E.read_block_witness, E.Reader(w), 1)

    def test_genesis_issuance_block(self):
        ex = examples("genesis.md")
        g = ex["genesis_block_issuance_only"]
        ceremony = E.ceremony_id(CHAIN_DEV, "iceroot-devnet", 1767225600, CEREMONY_NONCE)
        lines = [(b"\x10" * 32, 34_000_000 * 10 ** 18), (b"\x20" * 32, 33_000_000 * 10 ** 18),
                 (b"\x30" * 32, 33_000_000 * 10 ** 18)]
        t = E.encode_unsigned(0, 0, 0, bytes(32), 0, "",
                              E.encode_genesis_issue_body(lines)) + b"\x00"
        tx = E.decode_tx(t)
        pr = M.payload_root([tx.txid])
        wr = M.witness_root([tx.w])
        self.assertEqual(pr.hex(), g["payload_root"])
        self.assertEqual(wr.hex(), g["witness_root"])
        h = dict(header_version=1, timestamp=0, height=1, previous_block=ceremony,
                 number_of_transactions=1, total_fee=0, reward=0, payload_length=len(t),
                 payload_root=pr, witness_root=wr,
                 economics_hash=bytes.fromhex(g["economics_hash"]), producer=bytes(32),
                 max_height_previously_forged=0, max_height_prevoted=0,
                 validator_set_hash=bytes(32))
        block = E.encode_block(h, [t])
        self.assertEqual(block.hex(), g["block_hex"])
        self.assertEqual(len(block), int(g["block_length"]))
        d = E.decode_block(block)
        self.assertEqual(d["block_id"].hex(), g["block_id_249"])
        self.assertEqual(len(d["frames"]), 1)
        E.check_body(d["header"], [E.decode_tx(f) for f in d["frames"]])

    def test_body_framing(self):
        sig = filler(3309)
        t = make_transfer(ADDR["alice"], 2, 0, [(1, ADDR["bob"])])[1]
        tx = E.decode_tx(t)
        h = header_fields(height=2, number_of_transactions=1, total_fee=0,
                          payload_length=len(t), payload_root=M.payload_root([tx.txid]),
                          witness_root=M.witness_root([tx.w]), reward=0)
        blk = E.encode_block(h, [t], signature=sig)
        d = E.decode_block(blk)
        self.assertEqual(d["signature"], sig)
        E.check_body(d["header"], [tx])
        refusal(self, "trailing_bytes", E.decode_block, blk + b"\x00")
        refusal(self, "truncated", E.decode_block, blk[:-1])
        two = header_fields(height=2, number_of_transactions=2)
        refusal(self, "truncated", E.decode_block,
                E.encode_header(two) + E.encode_block_witness(sig) + E.u32(len(t)) + t)

    def test_body_check_order(self):
        t = make_transfer(ADDR["alice"], 2, 5, [(1, ADDR["bob"])])[1]
        tx = E.decode_tx(t)
        good = header_fields(height=2, number_of_transactions=1, total_fee=5,
                             payload_length=len(t), payload_root=M.payload_root([tx.txid]),
                             witness_root=M.witness_root([tx.w]))
        E.check_body(good, [tx])
        refusal(self, "payload_length_mismatch", E.check_body, dict(good, payload_length=1), [tx])
        refusal(self, "too_many_transactions", E.check_body, good, [tx], max_transactions=0)
        refusal(self, "payload_too_large", E.check_body, good, [tx], max_payload=len(t) - 1)
        E.check_body(good, [tx], max_transactions=1, max_payload=len(t))     # limits inclusive
        refusal(self, "total_fee_mismatch", E.check_body, dict(good, total_fee=4), [tx])
        refusal(self, "payload_root_mismatch", E.check_body,
                dict(good, payload_root=bytes(32)), [tx])
        refusal(self, "witness_root_mismatch", E.check_body,
                dict(good, witness_root=bytes(32)), [tx])
        # earlier code first when two checks fail
        refusal(self, "total_fee_mismatch", E.check_body,
                dict(good, total_fee=4, payload_root=bytes(32)), [tx])
        # height 1 is not bound by the limits
        E.check_body(dict(good, height=1), [tx], max_transactions=0, max_payload=1)


if __name__ == "__main__":
    unittest.main()
