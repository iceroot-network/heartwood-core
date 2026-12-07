"""The chain of the JSON examples of api.md and indexer.md, recomputed from the rules.

The examples describe a one-seat development network: a genesis block with one issuance of two
lines, and an empty block 2 produced by the one validator.  Every hash a JSON example shows for
those two blocks is rebuilt here with the rules model and compared with the text.
"""

import json
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from idref import address as A  # noqa: E402
from idref import model as M  # noqa: E402
from idref.model import (  # noqa: E402
    Header, ROOT, SigContext, Tx, ZERO32, assemble_genesis, economics_hash, encode_t, encode_u, merkle_root, txid_of,
)

SPEC = os.path.join(HERE, "..", "..", "..", "docs", "spec")
CEREMONY = bytes.fromhex("73d16725844d5b7a7233fa854731dacfffe49b0dfee39812dd0cf33f2c8258a1")
RECIPIENTS = ("tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry",
              "tice1clkfm76tejny4mk93mwzu7pstkxtc90j6tcnsv0cwkz9tu9kn7nqz9jaye")
PRODUCER = "tice17x0z0jclrp5znws7xhsf032pxxqg00r8dgqamx6jnex38kgd4p3q4tq3v5"
DONATION = "tice1vpskycmyv4nxw6rfdf4kcmtwdac8zunnw36hvamc09a8klra0elsnp9sg8"
# values the examples carried before the genesis witness was counted: none may come back
STALE = ("c2a6f1d0fd6f46cc0ab8c876506f125de0e2805f0ae7e0eafd1ab9226a87eab6",
         "5fe873eafe78aa2ef07416277580d369a6dafbf0d8f070a407b1c8f9232b6603",
         "d2206a02d3446ef4db42babc521363a88657f7c52f1939e88ed717bd8c1f85ed")


def addr(text):
    return A.parse_address_text(text, "tice")


def example_chain():
    lines = sorted([(addr(RECIPIENTS[0]), 60_000_000 * 10 ** 18), (addr(RECIPIENTS[1]), 40_000_000 * 10 ** 18)])
    tx = Tx(0, 0, 0, ZERO32, 0, {"asset": ROOT, "lines": lines})
    sc = SigContext(27668, CEREMONY)
    genesis = assemble_genesis([tx], CEREMONY, 27668)
    gid = genesis.header.block_id()
    prod, don = addr(PRODUCER), addr(DONATION)
    eco = economics_hash(0, [(don, 9 * 10 ** 16)], prod, 171 * 10 ** 16)
    second = Header(timestamp=8, height=2, previous=gid, number_of_transactions=0, total_fee=0, reward=18 * 10 ** 17,
                    payload_length=0, payload_root=merkle_root([]), witness_root=merkle_root([]),
                    economics_hash=eco, producer=prod)
    return {
        "genesis_id": gid.hex(), "second_id": second.block_id().hex(), "txid": txid_of(encode_u(tx, sc)).hex(),
        "tx_size": len(encode_t(tx, sc)), "genesis_size": len(genesis.encode(sc)),
        "genesis_witness_root": genesis.header.witness_root.hex(), "genesis_payload_root": genesis.header.payload_root.hex(),
        "genesis_payload_length": genesis.header.payload_length, "economics": eco.hex(),
        "empty_root": merkle_root([]).hex(),
    }


def json_blocks(text):
    out = []
    for m in re.finditer(r"```json\n(.*?)\n```", text, re.S):
        try:
            out.append(json.loads(m.group(1)))
        except ValueError:
            pass
    return out


def walk(node):
    yield node
    if isinstance(node, dict):
        for v in node.values():
            yield from walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from walk(v)


class ExampleChain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = example_chain()
        cls.texts = {}
        for name in ("api.md", "indexer.md"):
            with open(os.path.join(SPEC, name), encoding="utf-8") as fh:
                cls.texts[name] = fh.read()

    def test_the_values(self):
        c = self.c
        self.assertEqual(c["tx_size"], 197)
        self.assertEqual(c["genesis_size"], 453)
        self.assertEqual(c["genesis_id"], "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb")
        self.assertEqual(c["txid"], "11d2fd5720628553308b0008d5b4b746246847f1e2426da7161a0a7887ef266c")

    def test_no_stale_value_remains(self):
        for name, text in self.texts.items():
            for s in STALE:
                self.assertNotIn(s, text, name)

    def test_block_identifiers_and_genesis_hashes(self):
        c = self.c
        seen = {1: 0, 2: 0, "genesis_hash": 0}
        for name, text in self.texts.items():
            for doc in json_blocks(text):
                for node in walk(doc):
                    if not isinstance(node, dict):
                        continue
                    if set(node) >= {"index", "hash"} and node["index"] in (1, 2) and "operation_identifier" not in node:
                        want = c["genesis_id"] if node["index"] == 1 else c["second_id"]
                        # the block-level identifiers of the examples; transaction identifiers carry no index here
                        if len(node["hash"]) == 64 and "transaction_identifier" not in node:
                            self.assertEqual(node["hash"], want, "%s: block %s" % (name, node["index"]))
                            seen[node["index"]] += 1
                    if "genesis_hash" in node and isinstance(node["genesis_hash"], str):
                        self.assertEqual(node["genesis_hash"], c["genesis_id"], name)
                        seen["genesis_hash"] += 1
        self.assertGreater(seen[1], 3)
        self.assertGreater(seen[2], 3)
        self.assertGreater(seen["genesis_hash"], 1)

    def test_the_genesis_block_example(self):
        c = self.c
        found = 0
        for doc in json_blocks(self.texts["api.md"]):
            for node in walk(doc):
                if isinstance(node, dict) and node.get("kind") == "transaction" and node.get("type_name") == "GENESIS_ISSUE":
                    self.assertEqual(node["size"], c["tx_size"])
                    found += 1
                if isinstance(node, dict) and node.get("header_version") == 1 and node.get("number_of_transactions") == 1 \
                        and node.get("round") == 1:
                    self.assertEqual(node["payload_length"], c["genesis_payload_length"])
                    self.assertEqual(node["payload_root"], c["genesis_payload_root"])
                    self.assertEqual(node["witness_root"], c["genesis_witness_root"])
                    self.assertEqual(node["economics_hash"], M.economics_hash(0, [], ZERO32, 0).hex())
                    self.assertEqual(node["previous_block"], CEREMONY.hex())
                    self.assertEqual(node["size"], c["genesis_size"])
                    found += 1
        self.assertEqual(found, 2)

    def test_the_second_block_example(self):
        c = self.c
        found = 0
        for doc in json_blocks(self.texts["api.md"]):
            for node in walk(doc):
                if isinstance(node, dict) and node.get("header_version") == 1 and node.get("number_of_transactions") == 0 \
                        and node.get("timestamp_seconds") == 8:
                    self.assertEqual(node["previous_block"], c["genesis_id"])
                    self.assertEqual(node["payload_root"], c["empty_root"])
                    self.assertEqual(node["witness_root"], c["empty_root"])
                    self.assertEqual(node["economics_hash"], c["economics"])
                    found += 1
        self.assertEqual(found, 1)


if __name__ == "__main__":
    unittest.main()


# ---- wire.md: the node identity, the two hellos and the attestation ---------------------------------------


def spec_examples(fname):
    with open(os.path.join(SPEC, fname), encoding="utf-8") as fh:
        text = fh.read()
    out = {}
    for m in re.finditer(r"```example (\S+)\n(.*?)```", text, re.S):
        out[m.group(1)] = dict(line.split(" = ", 1) for line in m.group(2).splitlines() if " = " in line)
    return out


class WireExamples(unittest.TestCase):
    CHAIN = 27668
    GENESIS = bytes.fromhex("bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e")

    @classmethod
    def setUpClass(cls):
        cls.ex = spec_examples("wire.md")

    def test_node_identity(self):
        from idref import tags
        e = self.ex["node_identity"]
        key = A.example_key("alice")
        spki = bytes.fromhex(e["spki_prefix_hex"]) + key
        self.assertEqual(len(bytes.fromhex(e["spki_prefix_hex"])), int(e["spki_prefix_length"]))
        self.assertEqual(len(spki), int(e["spki_length"]))
        # the prefix is the DER header of the specification: sequence 1970, algorithm identifier, bit string 1953
        self.assertEqual(bytes.fromhex(e["spki_prefix_hex"]),
                         bytes.fromhex("3082" "07b2" "300b0609608648016503040312" "0382" "07a1" "00"))
        self.assertEqual(A.node_id(2, key).hex(), e["node_id"])
        self.assertEqual(tags.th("heartwood/node-id/v1", b"\x02" + key).hex(), e["node_id"])

    def hello(self, protocol, next_height, next_protocol, validator, ports, version):
        import struct
        nid = A.node_id(2, A.example_key("alice"))
        out = struct.pack("<BQ", 1, self.CHAIN) + self.GENESIS + struct.pack("<HIH", protocol, next_height, next_protocol)
        out += nid + bytes([1 if validator else 0]) + (validator or b"")
        out += struct.pack("<HHH", *ports) + bytes([len(version)]) + version
        return out

    def test_the_two_hellos(self):
        e = self.ex["hello"]
        plain = self.hello(1, 0, 0, None, (27668, 27669, 27670), b"0.4.2")
        self.assertEqual(plain.hex(), e["hello_plain_hex"])
        self.assertEqual(len(plain), int(e["hello_plain_length"]))
        forger = self.hello(1, 1000, 2, bytes([0x61]) * 32, (0, 0, 0), b"0.4.2")
        self.assertEqual(forger.hex(), e["hello_forger_hex"])
        self.assertEqual(len(forger), int(e["hello_forger_length"]))
        # the size limits of the text: 90 with a one-character version and no validator, 153 at most
        self.assertEqual(len(self.hello(1, 0, 0, None, (0, 0, 0), b"x")), 90)
        self.assertEqual(len(self.hello(1, 0, 0, bytes(32), (0, 0, 0), b"x" * 32)), 153)

    def test_the_attestation(self):
        import struct
        from idref import tags
        e = self.ex["attestation"]
        body = bytes([0x61]) * 32 + struct.pack("<I", 7) + bytes([5]) + b"0.4.2"
        self.assertEqual(body.hex(), e["body_hex"])
        self.assertEqual(len(body), int(e["body_length"]))
        digest = tags.th("heartwood/attestation/v1", body)
        self.assertEqual(digest.hex(), e["digest"])
        msg = tags.th_message("heartwood/sign/attestation/v1", self.CHAIN, self.GENESIS, digest) if hasattr(tags, "th_message") \
            else bytes([29]) + b"heartwood/sign/attestation/v1" + struct.pack("<Q", self.CHAIN) + self.GENESIS + digest
        self.assertEqual(msg.hex(), e["message_hex"])
        self.assertEqual(len(msg), int(e["message_length"]))
        # the first seven bytes of the witness of the object: count 1, scheme 2, member 0, key length 0, signature length 3309
        self.assertEqual(bytes([1, 2, 0]) + struct.pack("<HH", 0, 3309), bytes.fromhex("010200" "0000" "ed0c"))


class SeedFixture(unittest.TestCase):
    """genesis.md, the development seed fixture: the phrase, the derivation and the paths."""

    def test_the_phrase_and_the_paths(self):
        from idref import derive as D
        with open(os.path.join(SPEC, "genesis.md"), encoding="utf-8") as fh:
            text = fh.read()
        m = re.search(r"this public phrase[^\n]*\n\n```text\n(.*?)\n```", text, re.S)
        phrase = m.group(1)
        with open(os.path.join(HERE, "..", "..", "devnet-fixtures", "devnet-phrase.txt"), encoding="ascii") as fh:
            self.assertEqual(phrase, fh.read().strip())
        with open(os.path.join(HERE, "..", "..", "devnet-fixtures", "devnet-seeds.json"), encoding="ascii") as fh:
            fixture = json.load(fh)
        seed = D.bip39_seed(phrase)
        self.assertEqual(D.xi_at(seed, "m/44'/1'/0'/0'/0'").hex(), fixture["accounts"][0]["seed"])
        v = fixture["validators"][5]
        self.assertEqual(D.xi_at(seed, "m/44'/1'/0'/0'/8'").hex(), v["account"])
        self.assertEqual(D.xi_at(seed, "m/44'/1'/1002'/5'").hex(), v["consensus"])
        self.assertEqual(D.xi_at(seed, "m/44'/1'/1003'/5'").hex(), v["node"])
        self.assertEqual((fixture["validators"][0]["name"], fixture["validators"][52]["name"]), ("validatoraa", "validatorca"))


class EveryExampleIsChecked(unittest.TestCase):
    """Every fenced `example NAME` block of the specification is read by the calculator of the
    examples (README, primitives, transactions and config) or by name in a unit test (the others)."""

    CHECKED_BY_TOOL = ("README.md", "primitives.md", "transactions.md", "config.md")

    def test_no_example_block_is_left_unread(self):
        tests_text = ""
        for fname in sorted(os.listdir(HERE)):
            if fname.startswith("test_") and fname.endswith(".py"):
                with open(os.path.join(HERE, fname), encoding="utf-8") as fh:
                    tests_text += fh.read()
        unread = []
        for fname in sorted(os.listdir(SPEC)):
            if not fname.endswith(".md") or fname in self.CHECKED_BY_TOOL:
                continue
            with open(os.path.join(SPEC, fname), encoding="utf-8") as fh:
                text = fh.read()
            for name in re.findall(r"^```example (\S+)$", text, re.M):
                if '"%s"' % name not in tests_text:
                    unread.append("%s: %s" % (fname, name))
        self.assertEqual(unread, [])
