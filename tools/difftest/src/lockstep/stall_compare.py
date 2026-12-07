"""The finality reference's stall rule over chains handed over by `difftest finality compare stall` (standard library
and tools/finality-ref).

The Rust harness runs each chain through the crates heartwood-finality's tally and stall rule and hands the same
headers and rounds to this script, which runs them through the reference's tally (`finality_ref.tally`) and stall
rule (`finality_ref.stall`), both written from docs/finality.md alone, and answers after every header the level the
block was judged under (its own round against the round of the last advance after its parent) and the round and the
height of the last advance after it. The anchor is in round 1. The comparison is made on the Rust side.

Input (JSON on stdin):
    {"name": str, "params": {"seats": n, "reach": w, "round_slots": s, "alert": a, "pause": p}, "anchor": h,
     "members": [id, ...], "headers": [[producer, mhpf, mhp], ...], "rounds": [round, ...]}
Output (JSON on stdout):
    {"ok": true, "steps": [[level, last_advance_round, last_advance_height], ...]} or {"ok": false, "errors": [...]}

Usage:  python3 -I -B stall_compare.py
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "..", "finality-ref")))

from finality_ref import stall  # noqa: E402
from finality_ref.params import Params  # noqa: E402
from finality_ref.tally import Tally  # noqa: E402


def run_chain(chain):
    p = chain["params"]
    params = Params(seats=p["seats"], reach=p["reach"], round_slots=p["round_slots"],
                    stall_alert_rounds=p["alert"], stall_pause_rounds=p["pause"])
    t = Tally.anchored(params, chain["anchor"], chain["members"])
    last_round, last_height = 1, chain["anchor"]
    out = []
    for (producer, mhpf, _mhp), block_round in zip(chain["headers"], chain["rounds"]):
        judged = stall.level(stall.stall_rounds(block_round, last_round), params)
        before = t.finalized
        height = t.tip + 1
        t.apply(height, producer, mhpf)
        if t.finalized > before:
            last_round, last_height = block_round, height
        out.append([judged, last_round, last_height])
    return out


def main():
    try:
        answer = {"ok": True, "steps": run_chain(json.load(sys.stdin))}
    except Exception as e:  # the harness reports it; nothing is retried
        answer = {"ok": False, "errors": ["%s: %s" % (type(e).__name__, e)]}
    json.dump(answer, sys.stdout)


if __name__ == "__main__":
    main()
