"""Calibration: run the abstract chains through finality-ref's tally and through the vendored
lisk-bft FinalityManager (run.js) and compare the finalized height after every block.

    python3 compare.py [CHAINS] [MODE]     MODE is as_given (default) or lisk_mhp; needs node
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "finality-ref"))
sys.dont_write_bytecode = True

from finality_ref import chains  # noqa: E402
from finality_ref.params import LISK  # noqa: E402
from finality_ref.rng import Rng  # noqa: E402
from finality_ref.tally import Tally  # noqa: E402

PROFILES = [
    ("plain", {}),
    ("offline", {"offline": 20}),
    ("miss", {"miss": 100}),
    ("switch", {"switch": 200}),
    ("byzantine", {"byz": 20}),
    ("long stall", {"stalls": [[2, 7, 40]]}),
]


def make_chains(count, rounds=7):
    out = []
    for i in range(count):
        name, prof = PROFILES[i % len(PROFILES)]
        hs = chains.gen_headers(Rng(90000 + i), LISK, dict(prof, rounds=rounds))
        out.append({"profile": name, "seats": LISK.seats, "threshold": LISK.threshold,
                    "headers": [list(h) for h in hs]})
    return out


def ours(chain):
    t = Tally.anchored(LISK, 0, range(LISK.seats))
    fin, exp = [], []
    for i, (v, mhpf, _) in enumerate(chain["headers"]):
        t.apply(i + 1, v, mhpf)
        fin.append(t.finalized)
        exp.append(t.expected)
    return fin, exp


def main(argv):
    count = int(argv[0]) if argv else 1000
    mode = argv[1] if len(argv) > 1 else "as_given"
    cs = make_chains(count)
    data = "".join(json.dumps({k: c[k] for k in ("seats", "threshold", "headers")}) + "\n" for c in cs)
    r = subprocess.run(["node", os.path.join(HERE, "run.js"), mode], input=data, capture_output=True, text=True, check=True)
    theirs = [json.loads(x) for x in r.stdout.splitlines()]
    summary = {}
    first_examples = []
    for c, th in zip(cs, theirs):
        fin, exp = ours(c)
        s = summary.setdefault(c["profile"], {"chains": 0, "same_finalized": 0, "same_prevoted": 0, "rejected": 0,
                                              "blocks": 0, "finalized_diffs": 0})
        s["chains"] += 1
        k = len(th["finalized"])
        s["blocks"] += k
        if th["rejected"]:
            s["rejected"] += 1
        d = [i for i in range(k) if fin[i] != th["finalized"][i]]
        s["finalized_diffs"] += len(d)
        if not d:
            s["same_finalized"] += 1
        elif len(first_examples) < 5:
            i = d[0]
            first_examples.append((c["profile"], i + 1, fin[i], th["finalized"][i]))
        if all(exp[i] == th["prevoted"][i] for i in range(k)):
            s["same_prevoted"] += 1
    print("mode %s, %d chains of %d seats, threshold %d" % (mode, count, LISK.seats, LISK.threshold))
    for name, s in summary.items():
        print("%-11s chains %4d | identical finalized heights %4d | identical prevoted heights %4d | rejected by lisk-bft %3d | differing blocks %d of %d" % (
            name, s["chains"], s["same_finalized"], s["same_prevoted"], s["rejected"], s["finalized_diffs"], s["blocks"]))
    for ex in first_examples:
        print("first difference: profile %s height %d ours %d lisk-bft %d" % ex)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
