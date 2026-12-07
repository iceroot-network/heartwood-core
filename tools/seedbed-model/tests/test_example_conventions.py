"""The worked examples of the asset files use the frozen example conventions of docs/spec/README.md and primitives.md:
the genesis stand-in SHA-256("spec-example/genesis-hash") and the keys seeded "spec-example/key/<label>". The tests recompute
values that the frozen files print for those conventions and compare them with what the model produces."""

import hashlib
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from seedbed import base, examples  # noqa: E402
from seedbed.codec import Transaction, WitnessEntry  # noqa: E402

SPEC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "docs", "spec")


def block(fname, name):
    with open(os.path.join(SPEC, fname), encoding="utf-8") as fh:
        text = fh.read()
    m = re.search(r"```example %s\n(.*?)```" % re.escape(name), text, re.S)
    assert m, (fname, name)
    return dict(line.split(" = ", 1) for line in m.group(1).strip().splitlines() if " = " in line)


class Conventions(unittest.TestCase):
    def test_the_genesis_stand_in(self):
        self.assertEqual(examples.GENESIS, hashlib.sha256(b"spec-example/genesis-hash").digest())
        self.assertEqual(examples.GENESIS.hex(), block("README.md", "genesis_context")["genesis_hash_standin"])

    def test_the_example_key_of_a_label(self):
        k = examples.key("alice")
        want = block("primitives.md", "example_key")
        self.assertEqual(len(k), 1952)
        self.assertEqual(hashlib.sha256(k).hexdigest(), want["public_key_sha256"])
        self.assertEqual(k[:32].hex(), want["public_key_first_32"])

    def test_the_transaction_id_and_signing_message_of_the_frozen_example(self):
        want = block("transactions.md", "signing_contexts")
        tx = Transaction("transfer", 1, examples.addr("alice"), 0, b"", {"asset": base.ROOT_ASSET, "items": [{"amount": 10 ** 18, "recipient": examples.addr("bob")}]},
                         [WitnessEntry(0, b"", bytes(base.SIGNATURE_LEN))])
        self.assertEqual(tx.txid().hex(), want["txid"])
        self.assertEqual(base.sm(base.SIGNING_TAGS["tx"], examples.P.chain_id, examples.GENESIS, tx.txid()).hex(), want["message_above_height_1"])

    def test_the_signatures_that_an_example_covers_are_zero_bytes(self):
        # the swap's transaction id covers the offer's witness and the offer file hashes it: neither depends on a stand-in signature
        o = examples.offer()
        self.assertTrue(all(e.sig == bytes(base.SIGNATURE_LEN) for e in o["witness"]))
        swap = examples.swap_tx(o)
        self.assertEqual(swap.txid().hex(), block("assets.md", "swap_sizes")["txid"])
        witness = bytes.fromhex(examples.offerfile.to_file(o, examples.P.chain_id)["witness"])
        self.assertEqual(hashlib.sha256(witness).hexdigest(), block("assets.md", "offer_file")["witness_sha256"])
        self.assertNotIn(base.synth_sig(examples.key("bob"), b"x"), witness)


if __name__ == "__main__":
    unittest.main()
