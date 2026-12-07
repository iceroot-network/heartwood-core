"""WALK: random walks of the general two-branch model, where honest validators may
sign on both branches.

Same prefix, tally, gate and per-branch invariants as m2t.py (`build_prefix`, `step`: I-Q, I-E1, guard X).
Above P both branches advance slot by slot. Each branch draws a fresh permutation of its seated set at each
round (n slots); the producer of a slot on a branch is that permutation's entry. In a slot:

* a Byzantine producer may sign on each branch where it holds the slot, with any previous forged height that
  rule 3 allows;
* an honest validator holding the slot on one or both branches signs at most one block, on one of them (it
  keeps a home branch and switches with a set probability), with the previous forged height max(its signing
  record, its latest block on that chain) and the prevoted height of that chain, and refuses when the
  pre-signing check finds the new header contradicts its record (as m1.py does).

The first block of a round on a branch opens it (the effect of a due change, then a check that records a
random one-seat change with a set probability). Checked after every block: I-1f (no final height above P on
both branches), I-3 (no honest validator holds two contradicting headers), and the per-branch invariants.
A walk that finds nothing proves nothing.
"""
import argparse
import itertools
import json
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "finality-ref"))

import m2t  # noqa: E402
from finality_ref.evidence import HV, contradicting  # noqa: E402
from finality_ref.setchange import takes_effect  # noqa: E402


def walk_once(rng, root, n, byz, slots, p_switch, p_skip, p_record, mutation):
    reg = list(range(n + 2))
    br = {"A": root, "B": root}
    rnd_of = {"A": None, "B": None}
    perm = {"A": None, "B": None}
    perm_round = {"A": None, "B": None}
    home = {v: rng.choice("AB") for v in reg}
    record = {}                       # honest v -> HV of its latest signed header
    signed = {v: [] for v in reg}     # every header v signed above P: (branch, HV)
    allv = frozenset(reg)
    gate = {"A": (lambda pd, f, rs: rs) if mutation == "second_unfinal" else takes_effect, "B": takes_effect}
    for s in range(slots):
        r = s // n
        for side in "AB":
            if perm_round[side] != r:
                pr = list(br[side].seated)
                rng.shuffle(pr)
                perm[side] = pr
                perm_round[side] = r
        holders = {}
        for side in "AB":
            # the seated set may change at the opening block; the slot belongs to index s mod n of the
            # permutation drawn from the set in force before it, with the entrant in the leaver's place
            v = perm[side][s % n]
            holders.setdefault(v, []).append(side)
        for v, sides in sorted(holders.items()):
            if v in byz:
                choices = [sd for sd in sides if rng.random() > p_skip]
            else:
                if rng.random() < p_skip:
                    continue
                pref = [sd for sd in sides if sd == home[v]]
                other = [sd for sd in sides if sd != home[v]]
                if pref and (not other or rng.random() > p_switch):
                    choices = pref[:1]
                elif other and (not pref or rng.random() <= p_switch):
                    choices = other[:1]
                    home[v] = other[0]
                else:
                    choices = pref[:1]
            for side in choices:
                b = br[side]
                h = b.tally.tip + 1
                opens = rnd_of[side] != r
                rec = None
                if opens:
                    seated_after = set(b.seated)
                    pend = b.pending
                    if pend is not None:
                        above = pend[0] > b.P
                        g = gate[side] if above else takes_effect
                        if g(m2t.Pending(*pend), b.tally.finalized, True):
                            seated_after = (seated_after - {pend[1]}) | {pend[2]}
                            pend = None
                    if pend is None and b.recorded < 2 and rng.random() < p_record:
                        lv = rng.choice(sorted(seated_after))
                        en = rng.choice([x for x in reg if x not in seated_after])
                        rec = (lv, en)
                    # the producer of the slot after the effect: the entrant takes the leaver's index
                    if b.pending is not None and seated_after != set(b.seated) and v == b.pending[1]:
                        v_eff = b.pending[2]
                    else:
                        v_eff = v
                else:
                    v_eff = v
                lo3 = b.lastown.get(v_eff, 0)
                if lo3 and lo3 < max(0, h - b.tally.p.reach):
                    lo3 = 0
                if v_eff in byz:
                    mhpf = rng.randint(lo3, h - 1)
                else:
                    rh = record[v_eff].height if v_eff in record else 0
                    mhpf = max(rh, b.lastown.get(v_eff, 0))
                    if mhpf >= h:
                        continue
                    new = HV(h, b"v", mhpf, b.tally.expected, b"n")
                    if v_eff in record and contradicting(record[v_eff], new):
                        continue
                nb = m2t.step(b, v_eff, opens, rec, mhpf, gate[side], allv, 2)
                if nb is None:
                    continue
                hv = HV(h, b"v", mhpf, b.tally.expected, ("%s%d" % (side, h)).encode())
                if v_eff not in byz:
                    for (sd2, other_hv) in signed[v_eff]:
                        if contradicting(other_hv, hv):
                            raise m2t.Violation({"invariant": "I-3", "validator": v_eff, "a": [sd2, other_hv.height],
                                                 "b": [side, h]})
                    record[v_eff] = hv
                signed[v_eff].append((side, hv))
                if nb.seated != b.seated:
                    gone = set(b.seated) - set(nb.seated)
                    came = set(nb.seated) - set(b.seated)
                    lv, en = gone.pop(), came.pop()
                    perm[side] = [en if x == lv else x for x in perm[side]]
                br[side] = nb
                rnd_of[side] = r
                if br["A"].first_fin is not None and br["B"].first_fin is not None:
                    return {"invariant": "I-1f", "A_first_final": br["A"].first_fin,
                            "B_first_final": br["B"].first_fin, "A_effects": br["A"].effects,
                            "B_effects": br["B"].effects,
                            "switchers": sorted(v for v in reg if v not in byz and
                                                len({sd for sd, _ in signed[v]}) == 2),
                            "A_trace": m2t.fmt_trace(br["A"]), "B_trace": m2t.fmt_trace(br["B"])}
    return {"finals": [br["A"].first_fin is not None, br["B"].first_fin is not None],
            "switchers": sum(1 for v in reg if v not in byz and len({sd for sd, _ in signed[v]}) == 2)}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=5)
    ap.add_argument("--variant", choices=["due", "notdue"], default="due")
    ap.add_argument("--L1", type=int, default=None)
    ap.add_argument("--byz", type=int, nargs="*", default=None)
    ap.add_argument("--slots", type=int, default=25)
    ap.add_argument("--p-switch", type=float, default=0.25)
    ap.add_argument("--p-skip", type=float, default=0.1)
    ap.add_argument("--p-record", type=float, default=0.5)
    ap.add_argument("--mut", default="none", choices=["none", "second_unfinal"])
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    n = a.n
    f = (n - 1) // 3
    rng = random.Random(a.seed)
    t0 = time.time()
    walks = 0
    one_final = both_final = with_switch = 0
    result = None
    roots = {}
    while time.time() - t0 < a.seconds:
        L1 = a.L1 if a.L1 is not None else rng.randrange(n)
        if L1 not in roots:
            P = None
            for cand in range(n + 1, 6 * n):
                b0, _ = m2t.build_prefix(n, L1, cand)
                if a.variant == "due" and b0.pending is not None and b0.tally.finalized >= b0.pending[0] \
                        and b0.setlog[-1][0] == 0:
                    P = cand
                if a.variant == "notdue" and b0.pending is not None and b0.tally.finalized < b0.pending[0]:
                    P = cand
            roots[L1] = m2t.build_prefix(n, L1, P)[0]
        byz = frozenset(a.byz) if a.byz is not None else frozenset(rng.sample(range(n + 2), f))
        try:
            r = walk_once(rng, roots[L1], n, byz, a.slots, a.p_switch, a.p_skip, a.p_record, a.mut)
        except m2t.Violation as e:
            r = {"invariant": e.info.get("invariant"), "info": e.info}
        walks += 1
        if "invariant" in r:
            result = dict(r, L1=L1, P=roots[L1].P, byz=sorted(byz), walk=walks)
            break
        if any(r["finals"]):
            one_final += 1
        if r["switchers"]:
            with_switch += 1
    res = {"model": "WALK", "n": n, "f": f, "variant": a.variant, "slots": a.slots, "p_switch": a.p_switch,
           "p_skip": a.p_skip, "p_record": a.p_record, "mutation": a.mut, "seed": a.seed, "walks": walks,
           "walks_with_a_final_height_above_P": one_final, "walks_with_an_honest_switcher": with_switch,
           "seconds": round(time.time() - t0, 2), "violation": result}
    if a.out:
        with open(a.out, "w") as fh:
            fh.write(json.dumps(res, indent=1, sort_keys=True, default=list) + "\n")
    short = dict(res)
    if result:
        short["violation"] = {k: v for k, v in result.items() if not k.endswith("_trace")}
    print(json.dumps(short, sort_keys=True, default=list))
    return 1 if result else 0


if __name__ == "__main__":
    sys.exit(main())
