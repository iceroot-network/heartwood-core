"""The committed vectors must catch every listed one-token mutation of the reference.

A mutation that regenerates identical vectors is a rule the vectors do not pin: a port with the same
slip would pass. The full run regenerates every vector class once per mutation, about four minutes
with three workers. Set FINALITY_FAST=1 to skip it; the check that every mutation applies stays.
"""
import os
import unittest

from finality_ref import mutation

HERE = os.path.dirname(os.path.abspath(__file__))


class MutationScore(unittest.TestCase):
    def test_every_mutation_applies_exactly_once(self):
        for mod, old, new, what in mutation.MUTATIONS:
            with open(os.path.join(HERE, "..", "finality_ref", mod)) as f:
                self.assertEqual(f.read().count(old), 1, "%s: %s" % (mod, what))
            self.assertNotEqual(old, new)

    @unittest.skipIf(os.environ.get("FINALITY_FAST") == "1", "FINALITY_FAST=1")
    def test_the_vectors_catch_every_mutation(self):
        res = mutation.score(workers=min(4, os.cpu_count() or 1))
        escaped = [(m, w) for m, _, w, v in res if not v.startswith("caught")]
        self.assertEqual(escaped, [])


if __name__ == "__main__":
    unittest.main()
