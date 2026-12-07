"""The pin of the frozen vector files: the generators of a frozen class write the penalty values the file was
frozen with (J = 24, R = 512, through `vectors.frozen_pdict`), and the frozen files keep their bytes.

The bytes of V-F1 and V-F2 (frozen at A1 and A2) are pinned here; the head of vf3.jsonl by
tests/test_reselect_vectors.py. V-F6 and V-F7 freeze at FIN-4 and are not pinned by bytes here; the `reanchor`
generator of V-F7 is pinned to 24 and 512 by the generator test below."""
import hashlib
import os
import unittest

from finality_ref import vectors
from finality_ref.params import ICEROOT

HERE = os.path.dirname(os.path.abspath(__file__))
VECDIR = os.path.join(HERE, "..", "vectors")

FROZEN_FILES = {
    "vf1.jsonl": (1372862, "423ab9d9802aad94765e818e228b1c701d73a7e92c55b4da3aa2f11f818ab0af"),
    "vf2.jsonl": (554997, "a5d88b4ce010c234a9fb851cbd85dc466cff962938af4e60107009bc2cb8bd17"),
}


class FrozenPin(unittest.TestCase):
    def test_the_defaults_are_the_new_values_and_the_pin_keeps_the_old_ones(self):
        self.assertEqual((ICEROOT.jail_election_checks, ICEROOT.withheld_rounds), (8, 128))
        plain, frozen = vectors.pdict(ICEROOT), vectors.frozen_pdict(ICEROOT)
        self.assertEqual((plain["jail_election_checks"], plain["withheld_rounds"]), (8, 128))
        self.assertEqual((frozen["jail_election_checks"], frozen["withheld_rounds"]), (24, 512))
        rest = lambda d: {k: v for k, v in d.items() if k not in ("jail_election_checks", "withheld_rounds")}
        self.assertEqual(rest(plain), rest(frozen))

    def test_the_generators_of_the_frozen_classes_write_24_and_512(self):
        # V-F3 tally (gen_f3, gen_f3_small), V-F3 apply_bounds (gen_f3_bounds), V-F7 reanchor (gen_f7_bounds).
        counts = {}
        for gen in (vectors.gen_f3, vectors.gen_f3_small, vectors.gen_f3_bounds, vectors.gen_f7_bounds):
            for r in gen():
                p = r["input"].get("params") if isinstance(r["input"], dict) else None
                if p is None or "jail_election_checks" not in p:
                    continue
                self.assertEqual((p["jail_election_checks"], p["withheld_rounds"]), (24, 512), (r["class"], r["op"]))
                counts[(r["class"], r["op"])] = counts.get((r["class"], r["op"]), 0) + 1
        self.assertEqual(counts, {("V-F3", "tally"): 560, ("V-F3", "apply_bounds"): 13, ("V-F7", "reanchor"): 6})

    def test_only_the_files_frozen_so_far_are_pinned_by_bytes(self):
        self.assertEqual(sorted(FROZEN_FILES), ["vf1.jsonl", "vf2.jsonl"])

    def test_the_frozen_files_keep_their_bytes(self):
        for name, (size, digest) in FROZEN_FILES.items():
            with open(os.path.join(VECDIR, name), "rb") as f:
                data = f.read()
            self.assertEqual(len(data), size, name)
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
