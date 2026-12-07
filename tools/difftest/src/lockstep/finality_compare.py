"""The finality reference's tally of chains handed over by `difftest finality compare` (standard library and
tools/finality-ref).

The Rust harness runs each chain through the crate heartwood-finality and hands the same steps to this script,
which runs them through the reference's tally (`finality_ref.tally`, written from docs/finality.md alone) and
answers, after every step, what the reference holds: the finalized height, the expected prevoted height, the
full state digest of docs/finality.md section 6.1 and whether the header carried the expected prevoted height
(validity rule 2, computed and not enforced). The comparison is made on the Rust side.

Input (JSON on stdin):
    {"chains": [{"name": str, "params": {"seats": n, "reach": w, "round_slots": s}, "anchor": a,
                 "members": [id, ...],
                 "steps": [["apply", producer, mhpf, mhp] | ["seat", leaving, entering, first_height], ...]}]}
Output (JSON on stdout):
    {"ok": true, "chains": [{"name": str, "steps": [[finalized, expected, digest_hex, mhp_ok], ...]}]}
    or {"ok": false, "errors": [...]}; a step the reference refuses ends its chain with ["refused", reason].

Usage:  python3 -I -B finality_compare.py
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "..", "finality-ref")))

from finality_ref.params import Params  # noqa: E402
from finality_ref.tally import Tally, TallyError  # noqa: E402


def run_chain(chain):
    p = chain["params"]
    params = Params(seats=p["seats"], reach=p["reach"], round_slots=p["round_slots"])
    t = Tally.anchored(params, chain["anchor"], chain["members"])
    out = []
    for step in chain["steps"]:
        try:
            if step[0] == "apply":
                _, producer, mhpf, mhp = step
                mhp_ok = mhp == t.expected
                t.apply(t.tip + 1, producer, mhpf)
            elif step[0] == "seat":
                _, leaving, entering, first_height = step
                mhp_ok = True
                t.seat_change(leaving, entering, first_height)
            else:
                raise ValueError("unknown step %r" % (step[0],))
        except TallyError as e:
            out.append(["refused", str(e)])
            break
        out.append([t.finalized, t.expected, t.digest().hex(), mhp_ok])
    return {"name": chain["name"], "steps": out}


def main():
    try:
        request = json.load(sys.stdin)
        answer = {"ok": True, "chains": [run_chain(c) for c in request["chains"]]}
    except Exception as e:  # the harness reports it; nothing is retried
        answer = {"ok": False, "errors": ["%s: %s" % (type(e).__name__, e)]}
    json.dump(answer, sys.stdout)


if __name__ == "__main__":
    main()
