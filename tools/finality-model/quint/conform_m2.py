"""Conformance of the Quint M2 (with the tally, ABSTRACT = false) against the Python reference.

Random simulations of an instance of m2.qnt (TypeScript evaluator), then every block of the final
state of every trace is replayed through `finality_ref.tally.Tally` along its chain:

  * a swap that the model made at a block (the seat sets differ from the parent's) is applied with
    `Tally.seat_change(leaving, entering, first_height = height of the block)` before the block;
  * the effect rule is checked against `setchange.takes_effect`: at a block that opens a round,
    the pending change of the parent takes effect exactly when `takes_effect(pending, finalized of the
    parent, True)` says so;
  * the finalized height, the expected MHP, the counts inside the reference's window and each
    validator's maxima must equal the reference's.

    python3 -I conform_m2.py --n 4 --r 6 --h 14 --b 22 --samples 8 --steps 44
"""
import argparse
import glob
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "finality-ref"))
sys.path.insert(0, HERE)
from finality_ref.params import Params, scaled  # noqa: E402
from finality_ref.setchange import Pending, takes_effect  # noqa: E402
from finality_ref.tally import Tally  # noqa: E402
from conform import val  # noqa: E402


def compare(st, n, r, hmax, mut):
    S = hmax + 1
    p = scaled(n)
    cnt = st["cnt"]
    mutset = frozenset([] if mut in ("none", "no_gate", "effect_before_final", "two_seats") else [mut])
    tallies = {0: Tally.anchored(p, 0, range(n), mutations=mutset)}
    seats = lambda b: [st["seatsF"][b * n + i] for i in range(n)]
    effects = 0
    for b in range(1, cnt):
        if not st["alive"][b]:
            continue
        par = st["par"][b]
        t = tallies[par].clone()
        h = st["hgt"][b]
        a, c = set(seats(par)), set(seats(b))
        opens = st["rndOf"][b] > st["rndOf"][par]
        pend_p = st["pEF"][par]
        if opens and pend_p >= 0 and mut != "no_gate":
            due = takes_effect(Pending(pend_p, st["pL1F"][par], st["pN1F"][par]), st["finF"][par], True)
            if mut == "effect_before_final":
                due = True
            applied = (st["seqF"][b] == st["seqF"][par] + 1)
            if due != applied:
                return b, [("effect rule", "reference", due, "model", applied)]
        leaving, entering = sorted(a - c), sorted(c - a)
        if len(leaving) != len(entering):
            return b, [("seat sets of different size", leaving, entering)]
        for lv, en in zip(leaving, entering):
            t.seat_change(lv, en, h)
            effects += 1
        t.apply(h, st["prod"][b], st["mhpfOf"][b])
        tallies[b] = t
        errs = []
        if t.finalized != st["finF"][b]:
            errs.append(("fin", t.finalized, st["finF"][b]))
        if t.expected != st["expF"][b]:
            errs.append(("exp", t.expected, st["expF"][b]))
        lo = max(0, h - 3 * n + 1)
        for j in range(S):
            if j <= t.finalized or j < lo:
                continue
            if t.prevotes.get(j, 0) != st["pvF"][b * S + j]:
                errs.append(("pv", j, t.prevotes.get(j, 0), st["pvF"][b * S + j]))
            if t.precommits.get(j, 0) != st["pcF"][b * S + j]:
                errs.append(("pc", j, t.precommits.get(j, 0), st["pcF"][b * S + j]))
        for v in c:
            s = t.val[v]
            for name, mine, key in (("maxPv", s.max_prevoted, "mpvF"), ("maxPc", s.max_precommitted, "mpcF"),
                                    ("lastOwn", s.last_own, "loF")):
                if mine != st[key][b * r + v]:
                    errs.append((name, v, mine, st[key][b * r + v]))
            if s.seat_start != st["ssF"][b * r + v]:
                errs.append(("seatStart", v, s.seat_start, st["ssF"][b * r + v]))
        if errs:
            return b, errs
    return None, effects


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=4)
    ap.add_argument("--r", type=int, default=6)
    ap.add_argument("--nb", type=int, default=0)
    ap.add_argument("--h", type=int, default=14)
    ap.add_argument("--b", type=int, default=22)
    ap.add_argument("--mut", default="none")
    ap.add_argument("--samples", type=int, default=8)
    ap.add_argument("--steps", type=int, default=44)
    a = ap.parse_args(argv)
    with tempfile.TemporaryDirectory() as d:
        for f in ("tally.qnt", "m2.qnt"):
            open(os.path.join(d, f), "w").write(open(os.path.join(HERE, f)).read())
        open(os.path.join(d, "inst.qnt"), "w").write(
            'module inst {\n  import m2(N = %d, R = %d, NB = %d, H = %d, B = %d, BRANCH = 2, BBS = 1, K = 1, M = 1, '
            'JAIL = true, ABSTRACT = false, POLICY_ALL = false, RULE3 = true, MUT = "%s", W = %d).* from "./m2"\n}\n'
            % (a.n, a.r, a.nb, a.h, a.b, a.mut, 3 * a.n - 1))
        cmd = ["quint", "run", "inst.qnt", "--main", "inst", "--backend", "typescript", "--max-steps", str(a.steps),
               "--max-samples", str(a.samples), "--n-traces", str(a.samples), "--out-itf", os.path.join(d, "t{seq}.itf.json")]
        p = subprocess.run(cmd, cwd=d, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        files = sorted(glob.glob(os.path.join(d, "t*.itf.json")))
        if not files:
            print(p.stdout[-2000:])
            return 2
        effects = blocks = fin = 0
        for f in files:
            tr = json.load(open(f))
            st = {k.split("::")[-1]: val(v) for k, v in tr["states"][-1].items() if k != "#meta"}
            bad, info = compare(st, a.n, a.r, a.h, a.mut)
            if bad is not None:
                print("MISMATCH", f, "block", bad, info[:6])
                return 1
            effects += info
            blocks += sum(1 for i in range(1, st["cnt"]) if st["alive"][i])
            fin += sum(1 for i in range(st["cnt"]) if st["alive"][i] and st["finF"][i] > 0)
        print(json.dumps({"traces": len(files), "blocks": blocks, "blocks_with_finality": fin,
                          "seat_changes_replayed": effects, "mutation": a.mut}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
