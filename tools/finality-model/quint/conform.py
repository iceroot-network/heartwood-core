"""Conformance of the Quint tally against the Python reference.

Runs random simulations of a Quint instance of m1.qnt with the TypeScript evaluator
(`quint run --backend typescript`, no download), reads the traces in the ITF format and replays
every block of the final state of every trace through `finality_ref.tally.Tally` (same mutation),
block by block along its chain. The two must agree on finalized height, expected MHP, the
per-height counts in the window the reference keeps (pruned entries are not compared: the reference
drops them), and each validator's maxima and own blocks.

    python3 conform.py --n 4 --h 8 --b 10 --mut none --samples 200 --steps 24

Exit status 0 when every compared field of every block of every trace agrees.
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
from finality_ref.params import scaled  # noqa: E402
from finality_ref.tally import Tally  # noqa: E402


def val(x):
    if isinstance(x, dict):
        if "#bigint" in x:
            return int(x["#bigint"])
        if "#map" in x:
            return {val(k): val(v) for k, v in x["#map"]}
        if "#set" in x:
            return {val(v) for v in x["#set"]}
        return {k: val(v) for k, v in x.items()}
    if isinstance(x, list):
        return [val(v) for v in x]
    return x


def wrapper(a, path):
    open(path, "w").write(
        'module inst {\n  import m1(N = %d, NB = %d, H = %d, B = %d, BRANCH = %d, BBS = %d, POLICY_ALL = %s, '
        'RULE3 = true, MUT = "%s", W = %d).* from "./m1"\n}\n'
        % (a.n, a.nb, a.h, a.b, a.branch, a.bbs, "true" if a.policy_all else "false", a.mut,
           3 * a.n - 1))


def compare(state, n, h_max, mut):
    S = h_max + 1
    p = scaled(n)
    cnt = state["cnt"]
    par, hgt, prod, mhpf = state["par"], state["hgt"], state["prod"], state["mhpfOf"]
    tallies = {0: Tally.anchored(p, 0, range(n), mutations=frozenset([] if mut == "none" else [mut]))}
    checked = 0
    alive = state["alive"]
    for b in range(1, cnt):
        if not alive[b]:
            continue
        t = tallies[par[b]].clone()
        t.apply(t.tip + 1, prod[b], mhpf[b])
        tallies[b] = t
        h = hgt[b]
        assert t.tip == h, ("height", b)
        errs = []
        if t.finalized != state["finF"][b]:
            errs.append(("fin", t.finalized, state["finF"][b]))
        if t.expected != state["expF"][b]:
            errs.append(("exp", t.expected, state["expF"][b]))
        lo = max(0, h - (2 * n - 1 if mut == "reach_two_rounds" else 3 * n - 1))
        for j in range(S):
            if j <= t.finalized or j < lo:
                continue
            if t.prevotes.get(j, 0) != state["pvF"][b * S + j]:
                errs.append(("pv", j, t.prevotes.get(j, 0), state["pvF"][b * S + j]))
            if t.precommits.get(j, 0) != state["pcF"][b * S + j]:
                errs.append(("pc", j, t.precommits.get(j, 0), state["pcF"][b * S + j]))
        for v in range(n):
            s = t.val[v]
            for name, mine, key in (("maxPv", s.max_prevoted, "lownF"), ("maxPc", s.max_precommitted, "mpcF"),
                                    ("lastOwn", s.last_own, "lownF")):
                if mine != state[key][b * n + v]:
                    errs.append((name, v, mine, state[key][b * n + v]))
        if errs:
            return b, errs
        checked += 1
    return None, checked


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=4)
    ap.add_argument("--nb", type=int, default=1)
    ap.add_argument("--h", type=int, default=8)
    ap.add_argument("--b", type=int, default=10)
    ap.add_argument("--branch", type=int, default=2)
    ap.add_argument("--bbs", type=int, default=2)
    ap.add_argument("--policy-all", action="store_true")
    ap.add_argument("--mut", default="none")
    ap.add_argument("--samples", type=int, default=100)
    ap.add_argument("--steps", type=int, default=24)
    a = ap.parse_args(argv)
    with tempfile.TemporaryDirectory() as d:
        for f in ("tally.qnt", "m1.qnt"):
            open(os.path.join(d, f), "w").write(open(os.path.join(HERE, f)).read())
        wrapper(a, os.path.join(d, "inst.qnt"))
        out = os.path.join(d, "t{seq}.itf.json")
        cmd = ["quint", "run", "inst.qnt", "--main", "inst", "--backend", "typescript", "--max-steps", str(a.steps),
               "--max-samples", str(a.samples), "--n-traces", str(a.samples), "--out-itf", out]
        p = subprocess.run(cmd, cwd=d, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        files = sorted(glob.glob(os.path.join(d, "t*.itf.json")))
        if not files:
            print(p.stdout[-2000:])
            return 2
        blocks = 0
        finals = 0
        for f in files:
            tr = json.load(open(f))
            state = {k.split("::")[-1]: val(v) for k, v in tr["states"][-1].items() if k != "#meta"}
            bad, info = compare(state, a.n, a.h, a.mut)
            if bad is not None:
                print("MISMATCH", f, "block", bad, info[:5])
                return 1
            blocks += info
            finals += sum(1 for i in range(state["cnt"]) if state["alive"][i] and state["finF"][i] > 0)
        print(json.dumps({"traces": len(files), "blocks_compared": blocks, "blocks_with_finality": finals,
                          "mutation": a.mut, "n": a.n}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
