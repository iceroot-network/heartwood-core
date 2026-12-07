"""The expiry scenario: a stall longer than the reach, then everyone returns.

Four validators (threshold 3, reach 11). Eight blocks in rotation establish an expected prevoted
height. Two validators go offline and the other two forge on for more than the reach. Then all
four are back and every honest forger follows the specification's decision rule against its own
signing record and the relay's finality view.

With the expected prevoted height sticky, every forger can sign again and finality resumes.
Without it (recomputed from the window alone, which has aged out) the view falls below the
records of the two validators that were offline, their pre-signing check refuses, only two
validators forge, and the chain never finalizes again. That is the liveness failure the sticky
rule prevents.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "finality-ref"))

from finality_ref.params import scaled  # noqa: E402
from finality_ref.recovery import SigningRecord, forge_decision  # noqa: E402
from finality_ref.tally import Tally  # noqa: E402


def run(sticky, stall_blocks=30, resume_blocks=40):
    p = scaled(4)
    mut = frozenset() if sticky else frozenset({"expected_mhp_not_sticky"})
    t = Tally.anchored(p, 0, range(4), mutations=mut)
    rec = {}
    last = {}

    def forge(v, offline_view=False):
        h = t.tip + 1
        d = forge_decision(rec.get(v), last.get(v, 0), h, t.expected)
        if d[0] != "sign":
            return d
        mhpf, mhp = d[1]
        t.apply(h, v, mhpf)
        last[v] = h
        rec[v] = SigningRecord(h, mhpf, mhp, bytes([h % 250 + 1]) * 32)
        return d

    log = {"phase1_expected": None}
    for h in range(1, 9):
        forge((h - 1) % 4)
    log["after_8_blocks"] = {"finalized": t.finalized, "expected": t.expected}
    for i in range(stall_blocks):
        forge(i % 2)
    log["after_stall"] = {"tip": t.tip, "finalized": t.finalized, "expected": t.expected, "reach": p.reach}
    fin_before = t.finalized
    refused = {}
    produced = 0
    for i in range(resume_blocks):
        order = [(i + k) % 4 for k in range(4)]
        for v in order:
            d = forge(v)
            if d[0] == "sign":
                produced += 1
                break
            refused[v] = d[1]
    log["after_resume"] = {"tip": t.tip, "finalized": t.finalized, "expected": t.expected,
                           "finality_advanced": t.finalized > fin_before, "blocks": produced,
                           "refusals": {str(k): v for k, v in refused.items()}}
    return log


def main():
    out = {"sticky": run(True), "not_sticky": run(False)}
    s, n = out["sticky"]["after_resume"], out["not_sticky"]["after_resume"]
    out["result"] = ("sticky: finality resumes" if s["finality_advanced"] else "sticky: FAILED") + "; " + \
                    ("not sticky: finality does not resume" if not n["finality_advanced"] else "not sticky: resumed")
    print(json.dumps(out, indent=1, sort_keys=True))
    ok = s["finality_advanced"] and not n["finality_advanced"]
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
