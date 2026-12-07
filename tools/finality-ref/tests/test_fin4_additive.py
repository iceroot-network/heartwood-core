"""The V-F6 records that were committed before the reference lane (the first 383 records, 2,642,780 bytes) stay byte for byte
as they were: every later record is appended after them."""
import hashlib
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
VF6 = os.path.join(HERE, "..", "vectors", "vf6.jsonl")

BASE_BYTES = 2642780
BASE_RECORDS = 383
BASE_SHA256 = "3407f972385faf249aee071f78541f3503178984d8ae6fcf2cc6cbd7c463fb3b"


class Additive(unittest.TestCase):
    def test_the_first_383_records_are_the_committed_ones(self):
        with open(VF6, "rb") as f:
            data = f.read()
        head = data[:BASE_BYTES]
        self.assertEqual(hashlib.sha256(head).hexdigest(), BASE_SHA256)
        self.assertEqual(head.count(b"\n"), BASE_RECORDS)
        self.assertTrue(head.endswith(b"\n"))

    def test_the_proof_size_records_are_still_the_last_of_the_old_ones(self):
        with open(VF6, "rb") as f:
            lines = f.read()[:BASE_BYTES].split(b"\n")
        self.assertEqual([b'"op":"proof_size"' in x for x in lines[BASE_RECORDS - 3:BASE_RECORDS]], [True] * 3)


if __name__ == "__main__":
    unittest.main()
