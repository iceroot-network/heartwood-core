import unittest

from finality_ref import chains
from finality_ref.params import ICEROOT, scaled
from finality_ref.rng import Rng
from finality_ref.tally import Tally


class Equivalences(unittest.TestCase):
    def test_precommit_range_end_does_not_matter_on_valid_chains(self):
        """Ending step 2 at h-1 (filtered on T prevotes) or at the header's own MHP gives the
        same tallies when every header carries the expected MHP."""
        blocks = 0
        for seed in range(150):
            p = ICEROOT if seed % 3 else scaled(7)
            prof = {"rounds": 2 + seed % 7, "miss": seed % 150, "switch": seed % 400,
                    "byz": seed % 9 if p.seats == 53 else seed % 3,
                    "offline": seed % 20 if p.seats == 53 else seed % 3,
                    "stalls": [[1, 4, 18]] if seed % 5 == 0 and p.seats == 53 else []}
            hs = chains.gen_headers(Rng(seed), p, prof)
            a = Tally.anchored(p, 0, range(p.seats))
            b = Tally.anchored(p, 0, range(p.seats), mutations=frozenset({"precommit_end_at_mhp"}))
            for v, m, mhp in hs:
                self.assertEqual(mhp, b.expected)
                a.apply(a.tip + 1, v, m)
                b.apply(b.tip + 1, v, m, mhp)
                blocks += 1
                self.assertEqual(a.digest(), b.digest())
        self.assertEqual(blocks, 20950)


if __name__ == "__main__":
    unittest.main()
