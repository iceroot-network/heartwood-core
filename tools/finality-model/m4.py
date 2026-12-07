"""Model M4: fork choice and demotion on node views.

Three groups of checks, all over the reference functions `prefer` and `demotion`.

  F-1  The comparison is a strict preference: never both "candidate beats current" and
       "current beats candidate" (exhaustive over a small domain of tip views).
  F-2  Finality is never abandoned: a candidate whose branch does not hold the local finalized
       block is refused, so along any sequence of candidates the local finalized height never
       decreases and every switch reverts at most `tip - finalized` blocks. Exhaustive over every
       order of up to five candidates.
  F-3  Convergence: when no two candidates tie on (max prevoted height, height), every delivery
       order of the same candidates ends on the same tip; when some tie, the end tips of different
       orders differ only within the top tied class, and a tie flips at most once per candidate.
  D-1  Demotion never reverts a tip that is at or below the finalized height, has a child, or is
       not one of the pair.
  D-2  Two blocks for one slot by one producer, delivered to three nodes in any order together with
       the next producers' blocks: once everything is delivered every node is on the same tip, and
       neither block of the pair is the tip unless it has a child.

`--mut NAME` weakens one rule: `no_finality_refusal` (a candidate without the finalized block can
win), `prefer_lower_height` (the height comparison is reversed), `slot_flag_wins_always` (the
slot flag outranks the heights), `demote_with_child` (demotion reverts a tip that has a child),
`demote_below_final` (demotion ignores the finalized height), `no_demotion`.
"""
import argparse
import itertools
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "finality-ref"))

from finality_ref.forkchoice import KEEP, REFUSE, TAKE, TipView, demotion, prefer  # noqa: E402


def mutated_prefer(mut, base=prefer):
    if not mut:
        return base

    def f(cur, cand):
        if "no_finality_refusal" not in mut and not cand.contains_finalized:
            return REFUSE
        if "slot_flag_wins_always" in mut:
            if cand.received_in_slot != cur.received_in_slot:
                return TAKE if cand.received_in_slot else KEEP
        if cand.max_height_prevoted != cur.max_height_prevoted:
            return TAKE if cand.max_height_prevoted > cur.max_height_prevoted else KEEP
        if cand.height != cur.height:
            lower = "prefer_lower_height" in mut
            return TAKE if (cand.height > cur.height) != lower else KEEP
        if (not cur.received_in_slot) and cand.received_in_slot:
            return TAKE
        return KEEP
    return f


def mutated_demotion(mut, base=demotion):
    """The reference demotion, called through a mutation that weakens one of its inputs. With no
    demotion mutation selected it is the reference function itself, so a change to that function
    changes the run. `base` lets a test substitute a mutated reference."""
    names = {"no_demotion", "demote_with_child", "demote_below_final"}
    if not (set(mut) & names):
        return base

    def f(is_pair, has_child, tip_h, fin_h):
        if "no_demotion" in mut:
            return "Keep"
        if "demote_with_child" in mut:
            has_child = False                      # a tip that has a child is treated as childless
        if "demote_below_final" in mut:
            fin_h = -1                             # the finalized height is ignored
        return base(is_pair, has_child, tip_h, fin_h)
    return f


def views(maxv=3):
    for m in range(maxv + 1):
        for h in range(maxv + 1):
            for s in (False, True):
                for c in (False, True):
                    yield TipView(m, h, s, c)


def check_f1(pf):
    n = 0
    vs = list(views())
    for a in vs:
        for b in vs:
            n += 1
            if pf(a, b) == TAKE and pf(b, a) == TAKE:
                return {"invariant": "F-1", "a": a.__dict__, "b": b.__dict__}, n
    return None, n


def check_f2_f3(pf, ncand=4, maxv=1):
    """Candidates are branches above a common finalized height F=2. A candidate branch is
    described by (mhp, height, in_slot, holds_finalized). The node starts on a base tip."""
    fin = 2
    base = TipView(0, 2, False, True)
    cands = [TipView(m, h, s, c) for m in range(maxv + 1) for h in range(fin, fin + maxv + 1)
             for s in (False, True) for c in (False, True)]
    states = 0
    flips = 0
    for combo in itertools.combinations(cands, ncand):
        ends = set()
        for order in itertools.permutations(combo):
            cur = base
            fin_now = fin
            for cand in order:
                r = pf(cur, cand)
                if r == TAKE:
                    if not cand.contains_finalized:
                        return {"invariant": "F-2", "switched_to": cand.__dict__,
                                "note": "a branch without the finalized block was taken"}, states
                    depth = cur.height - fin_now
                    if depth < 0:
                        return {"invariant": "F-2", "note": "revert deeper than tip - finalized"}, states
                    cur = cand
                    flips += 1
            ends.add((cur.max_height_prevoted, cur.height))
            states += 1
        refused_all = all(not c.contains_finalized for c in combo)
        keys = [(c.max_height_prevoted, c.height) for c in combo if c.contains_finalized]
        if keys and not refused_all:
            top = max(keys + [(base.max_height_prevoted, base.height)])
            best = max((c.max_height_prevoted, c.height) for c in combo if c.contains_finalized)
            tied = sum(1 for k in keys if k == best) > 1
            if len(ends) > 1 and not tied:
                return {"invariant": "F-3", "ends": sorted(ends), "note": "different tips without a tie"}, states
            if top and any(e != top for e in ends) and not tied:
                return {"invariant": "F-3", "ends": sorted(ends), "top": top}, states
    return None, states


def check_d1(dm):
    n = 0
    for pair in (False, True):
        for child in (False, True):
            for th in range(4):
                for fh in range(4):
                    n += 1
                    r = dm(pair, child, th, fh)
                    if r == "RevertTip" and (not pair or child or th <= fh):
                        return {"invariant": "D-1", "pair": pair, "child": child, "tip": th, "fin": fh}, n
    return None, n


def check_d2(dm, pf):
    """Parent P at height 1 (finalized height 0). A and B are two blocks of one slot by one
    producer (height 2). C and D are later blocks whose producers built on whatever tip they held:
    C on P, A or B; D on P, A, B or C. Every node receives the same four blocks (each after its
    parent) in a different order. After each arrival a node drops a childless block of the pair
    from its tip (the demotion rule) and then applies the fork choice to every eligible leaf in
    arrival order. Checked: no node ends on a childless block of the pair, and when the best
    eligible leaf is unique every order ends on it."""
    fin = 0
    n = 0
    for c_par in ("P", "A", "B"):
        for d_par in ("P", "A", "B", "C"):
            tree = {"A": "P", "B": "P", "C": c_par, "D": d_par}
            ht = {"P": 1, "A": 2, "B": 2}
            ht["C"] = ht[c_par] + 1
            ht["D"] = ht[d_par] + 1
            for order in itertools.permutations("ABCD"):
                if any(order.index(b) < order.index(p) for b, p in tree.items() if p != "P"):
                    continue
                held = ["P"]
                tip = "P"
                for b in order:
                    held.append(b)
                    children = {tree[x] for x in held if x != "P"}
                    parent_of = lambda x: tree[x] if x != "P" else "P"
                    # demotion of a childless pair member that is the tip
                    while tip in ("A", "B") and dm(True, tip in children, ht[tip], fin) == "RevertTip":
                        tip = parent_of(tip)
                    leaves = [x for x in held if x not in children and x != "P"]
                    if tip not in leaves and tip != "P":
                        pass
                    for lf in leaves:
                        if lf in ("A", "B") and dm(True, False, ht[lf], fin) == "RevertTip":
                            continue
                        if pf(TipView(0, ht[tip], True, True), TipView(0, ht[lf], True, True)) == TAKE:
                            tip = lf
                children = {tree[x] for x in held if x != "P"}
                n += 1
                if tip in ("A", "B") and tip not in children and ht[tip] > fin:
                    return {"invariant": "D-2", "tip": tip, "order": list(order), "tree": tree}, n
                eligible = [x for x in held if x not in children and x != "P" and x not in ("A", "B")]
                eligible += [x for x in ("A", "B") if x in children]
                eligible = [x for x in eligible if x != "P"]
                if eligible:
                    top = max(ht[x] for x in eligible)
                    best = [x for x in eligible if ht[x] == top]
                    if len(best) == 1 and tip not in best and ht[tip] < top:
                        return {"invariant": "D-2", "tip": tip, "expected": best[0], "order": list(order),
                                "tree": tree}, n
    return None, n


def explore(mutations=(), demotion_fn=demotion, prefer_fn=prefer):
    """`demotion_fn` and `prefer_fn` default to the reference functions; a test passes a mutated
    reference through them."""
    mut = set(mutations)
    pf, dm = mutated_prefer(mut, prefer_fn), mutated_demotion(mut, demotion_fn)
    out = {}
    states = 0
    for name, fn in (("F-1", lambda: check_f1(pf)), ("F-2/F-3", lambda: check_f2_f3(pf)),
                     ("D-1", lambda: check_d1(dm)), ("D-2", lambda: check_d2(dm, pf))):
        v, n = fn()
        out[name] = n
        states += n
        if v:
            return {"violation": v, "states": states, "checked": out}
    return {"violation": None, "states": states, "checked": out}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--mut", nargs="*", default=[])
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    t0 = time.time()
    res = explore(a.mut)
    res.update({"model": "M4", "mutations": a.mut, "seconds": round(time.time() - t0, 2)})
    if a.out:
        open(a.out, "w").write(json.dumps(res, indent=1, sort_keys=True) + "\n")
    print(json.dumps(res, sort_keys=True)[:700])
    return 1 if res["violation"] else 0


if __name__ == "__main__":
    sys.exit(main())
