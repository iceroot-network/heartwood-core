"""The offer file's hexadecimal fields answer with the codes of `primitives.md` (Asset id, Hexadecimal text)."""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from seedbed import base, codec  # noqa: E402
from seedbed.base import Refusal  # noqa: E402
from seedbed.offerfile import from_file, to_file  # noqa: E402

OFFER = {"version": 1, "maker": base.account_address("bob"), "give_asset": bytes.fromhex("aa" * 32), "give_amount": 500,
         "want_asset": bytes(32), "want_amount": 7 * 10 ** 18, "expiry_height": 100, "maker_nonce": 5,
         "witness": [codec.WitnessEntry(0, b"", base.synth_sig(base.account_key("bob"), b"x"))]}
FILE = to_file(OFFER, 27668)


def answer(mutate):
    g = copy.deepcopy(FILE)
    mutate(g)
    try:
        from_file(g, 27668)
    except Refusal as e:
        return e.code
    return None


class HexadecimalText(unittest.TestCase):
    def test_a_good_file_reads(self):
        self.assertIsNone(answer(lambda g: None))

    def test_an_asset_id_with_a_character_outside_the_digits_is_bad_hex(self):
        for text in ("zz" * 32, "AA" * 32, "0x" + "aa" * 31, " " + "aa" * 31 + "a", "aa" * 31 + "a\n"):
            self.assertEqual(answer(lambda g: g["give"].update(assetId=text)), "bad_hex", text)
            self.assertEqual(answer(lambda g: g["want"].update(assetId=text)), "bad_hex", text)

    def test_the_characters_are_judged_before_the_length(self):
        self.assertEqual(answer(lambda g: g["give"].update(assetId="zz")), "bad_hex")
        self.assertEqual(answer(lambda g: g["give"].update(assetId="g" * 63)), "bad_hex")

    def test_an_asset_id_of_another_length_is_bad_length(self):
        for text in ("", "aa", "aa" * 31, "aa" * 33, "a" * 63, "a" * 65):
            self.assertEqual(answer(lambda g: g["give"].update(assetId=text)), "bad_length", text)
            self.assertEqual(answer(lambda g: g["want"].update(assetId=text)), "bad_length", text)

    def test_a_witness_with_a_character_outside_the_digits_or_an_odd_length_is_bad_hex(self):
        good = FILE["witness"]
        for text in ("zz", good.upper(), "0x" + good, good + "a", good[:-1]):
            self.assertEqual(answer(lambda g: g.update(witness=text)), "bad_hex", text)

    def test_a_witness_of_good_hexadecimal_is_judged_by_the_framing(self):
        self.assertEqual(answer(lambda g: g.update(witness="")), "truncated")
        self.assertEqual(answer(lambda g: g.update(witness=FILE["witness"][:-2])), "truncated")

    def test_a_value_of_the_wrong_type_is_still_malformed(self):
        self.assertEqual(answer(lambda g: g["give"].update(assetId=7)), "offer_file_malformed")
        self.assertEqual(answer(lambda g: g.update(witness=None)), "offer_file_malformed")

    def test_the_expiry_is_read_before_the_witness(self):
        def both(g):
            g.update(expiryHeight=2 ** 32)
            g.update(witness="zz")
        self.assertEqual(answer(both), "offer_file_malformed")


if __name__ == "__main__":
    unittest.main()
