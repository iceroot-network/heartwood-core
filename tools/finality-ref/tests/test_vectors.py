import os
import unittest

from finality_ref import chains, vectors
from finality_ref.params import ICEROOT

HERE = os.path.dirname(os.path.abspath(__file__))
VECDIR = os.path.join(HERE, "..", "vectors")


class VectorTests(unittest.TestCase):
    def test_committed_vectors_are_byte_exact(self):
        self.assertEqual(vectors.check(VECDIR), [])

    def test_generation_is_deterministic(self):
        a = vectors.gen_f4()
        b = vectors.gen_f4()
        self.assertEqual(vectors.dumps(a), vectors.dumps(b))


if __name__ == "__main__":
    unittest.main()
