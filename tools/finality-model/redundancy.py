"""Condition 1 of the contradiction predicate (same prevoted height, not a later height) is covered
by condition 2 for every pair of headers that satisfy the validity rule `previous forged height <
height`. This script checks that exhaustively on a small domain; it is the reason the random
searches cannot catch the mutation `predicate_no_cond1`, and it says the condition is kept as a
safeguard for objects whose headers are not yet validated, not because a valid pair needs it.

    python3 redundancy.py
"""
import itertools
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "finality-ref"))

from finality_ref.evidence import HV, contradicting  # noqa: E402


def main():
    top = 9
    heads = [(h, f, m) for h in range(1, top + 1) for f in range(0, h) for m in range(0, h)]
    checked = differ = invalid_only = 0
    for (h1, f1, m1), (h2, f2, m2) in itertools.product(heads, repeat=2):
        for ids in ((1, 2), (2, 1)):
            x = HV(h1, b"v", f1, m1, bytes([ids[0]]))
            y = HV(h2, b"v", f2, m2, bytes([ids[1]]))
            full, without = contradicting(x, y, (1, 2, 3)), contradicting(x, y, (2, 3))
            checked += 1
            if (full is None) != (without is None):
                differ += 1
    # outside the validity rule the condition does matter
    a = HV(5, b"v", 7, 3, b"\x01")
    b = HV(5, b"v", 7, 3, b"\x02")
    invalid_only = int(contradicting(a, b, (1, 2, 3)) is not None and contradicting(a, b, (2, 3)) is None)
    out = {"model": "redundancy", "headers": len(heads), "pairs_checked": checked, "pairs_where_cond1_matters": differ,
           "an_invalid_pair_where_it_matters": bool(invalid_only)}
    print(json.dumps(out, sort_keys=True))
    return 0 if differ == 0 and invalid_only else 1


if __name__ == "__main__":
    sys.exit(main())
