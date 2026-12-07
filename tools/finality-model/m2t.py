"""Model M2T (two-branch model): the tally and the gated set change on two branches from a shared prefix.

Question: with f Byzantine validators, f the largest count strictly under one third of n (the scaled
equivalent of 17 of 53), can two conflicting heights each become final next to one set change? And does a
second effect on one branch only (two effects on one branch, none on the other) break it?

Instance: n seats, n + 2 registered (ids 0 .. n+1), T = floor(2n/3) + 1, W = 3n - 1 (`params.scaled`).
At n = 5: T = 4, f = 1 = 2T - n - m - 1 with m = 1; the stable-set bound 2T - n - 1 = 2; Hackfeld's
(2T - n - 1) - 2m = 0. At n = 8: T = 6, f = 2 = 2T - n - 2; stable 3; Hackfeld 1. Both are 2 modulo 3,
like 53 (T = 36, f = 17 = 2T - N - 2, stable 18, Hackfeld 16).

Prefix. Honest round-robin blocks from the anchor (height 0), rounds by height (n heights), the reference
tally, the reference effect rule (`setchange.takes_effect`) and `Tally.seat_change`. The check at the opening
block of round 2 (height E1 = n + 1) records change 1 (L1 leaves, X1 = n enters). The prefix ends at P.
Variants: `due` (P is the last height before the round start at which change 1 would take effect: the
parent's finalized height is >= E1 at P, the effect is not applied yet) and `notdue` (finalized < E1 at P).

Branches. Above P every block is produced by any validator seated on that branch (no slot rule: a superset
of the slot schedule); the environment decides at every block whether it opens a round (a superset of both
round rules). At an opening block, in the order of section 11: an effect due under the gate, then the
election check, which may record any one-seat change (any seated validator leaves, any registered validator
not seated enters) or nothing, at most `max_changes` changes recorded above P. An honest producer sets the
previous forged height to its latest block (on the prefix or on this branch) and the prevoted height to the
chain's expected value. A Byzantine producer picks the previous forged height anywhere rule 3 allows
(from its latest block on this chain within the reach up to h - 1; `--byz-mhpf extremes` keeps the two ends).

Partition reading (search mode `partition`). Each honest validator signs on one branch only (or on none);
Byzantine validators sign on both. The branches are then independent, so for every participant set Q
(honest validators of the branch plus the Byzantine ones) the search decides whether the branch can make a
height above P final within D blocks above P. A conflict is a pair of disjoint honest sets H_A, H_B with
fin_A(H_A + byz) and fin_B(H_B + byz). Honest validators that sign on both branches are outside this mode
(see `walk` below and the README).

Invariants checked in every explored state of a branch:
  I-Q   the validators whose precommit is counted for a height j above P on a branch are all in the set
        in force at height j on that branch (so every quorum lies inside one seated set)
  I-E1  before the first finality above P on a branch, at most one change takes effect above P on it
  X     the precommit range computed here (to attribute votes) equals the change of the reference counts
        wherever the reference keeps the count (a guard against this file diverging from the reference)
and, across the two branches: I-1f no two conflicting heights above P are final with at most f Byzantine.

Mutation `second_unfinal` (branch A only): a change recorded above P takes effect at the next round start
whether or not its election block is final (the reference gate is kept for the change pending at P).

Search mode `walk`: random walks of the general model (both branches, a rotating slot schedule per branch,
honest validators may sign on either branch under their signing record and the pre-signing check of
`m1.py`), for the case the partition reading leaves out. A walk that finds nothing proves nothing.
"""
import argparse
import itertools
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "finality-ref"))

from finality_ref.evidence import HV, contradicting  # noqa: E402
from finality_ref.params import scaled  # noqa: E402
from finality_ref.setchange import Pending, takes_effect  # noqa: E402
from finality_ref.tally import Tally, precommit_floor  # noqa: E402


class Violation(Exception):
    def __init__(self, info):
        super().__init__(json.dumps(info))
        self.info = info


def precommit_range(t, v, h, mhpf):
    """The heights at which the header (h, v, mhpf) adds a precommit, read off the reference state before
    the apply, with the reference's own floor function (tally.py `apply`, step 1 and do_precommits)."""
    vs = t.val[v]
    W, T = t.p.reach, t.p.threshold
    lo_reach = max(0, h - W)
    floor = precommit_floor(vs.own_blocks, mhpf, t.finalized, lo_reach)
    lo = max(vs.max_precommitted + 1, floor, lo_reach, vs.seat_start, t.finalized + 1)
    return [j for j in range(lo, h) if t.prevotes.get(j, 0) >= T]


class Branch:
    """One chain above the shared prefix. Immutable by convention: `step` returns a new Branch."""
    __slots__ = ("tally", "seated", "pending", "effects", "recorded", "lastown", "setlog", "contrib",
                 "first_fin", "trace", "P")

    def key(self):
        return (self.tally.digest(), self.seated, self.pending, self.effects, self.recorded,
                tuple(sorted(self.lastown.items())), self.setlog, self.first_fin is not None)

    def set_at(self, j):
        s = self.setlog[0][1]
        for hh, st in self.setlog:
            if hh <= j:
                s = st
        return s


def build_prefix(n, L1, P, X1=None, mutations=()):
    """Honest round-robin from the anchor, rounds by height, change 1 recorded at height n + 1."""
    p = scaled(n, election_check_rounds=1)
    X1 = n if X1 is None else X1
    t = Tally.anchored(p, 0, range(n), mutations=frozenset(mutations))
    seated = tuple(range(n))
    pending = None
    lastown = {}
    setlog = ((0, frozenset(seated)),)
    order = list(seated)
    for h in range(1, P + 1):
        if (h - 1) % n == 0 and h > 1:                         # opening block of a round above genesis
            if pending is not None and takes_effect(Pending(*pending), t.finalized, True):
                t.seat_change(pending[1], pending[2], h)
                order = [pending[2] if x == pending[1] else x for x in order]
                seated = tuple(sorted(order))
                setlog = setlog + ((h, frozenset(seated)),)
                pending = None
            if pending is None and h == n + 1:
                pending = (h, L1, X1)
        v = order[(h - 1) % n]
        mhpf = lastown.get(v, 0)
        t.apply(h, v, mhpf)
        lastown[v] = h
    b = Branch()
    b.tally, b.seated, b.pending, b.effects, b.recorded = t, seated, pending, (), 0
    b.lastown, b.setlog, b.contrib, b.first_fin, b.trace, b.P = dict(lastown), setlog, {}, None, (), P
    return b, p


def step(b, v, opens, record, mhpf, gate_above, byz, max_changes):
    """Apply one block at height tip + 1 by v. `record` is None or (leaving, entering) for the check of an
    opening block. Returns the new branch, or None when the move is not allowed."""
    t = b.tally.clone()
    h = t.tip + 1
    seated, pending, effects, setlog, recorded = b.seated, b.pending, b.effects, b.setlog, b.recorded
    note = []
    if opens:
        if pending is not None:
            above = pending[0] > b.P
            due = gate_above(Pending(*pending), t.finalized, True) if above else \
                takes_effect(Pending(*pending), t.finalized, True)
            if due:
                t.seat_change(pending[1], pending[2], h)
                seated = tuple(sorted((set(seated) - {pending[1]}) | {pending[2]}))
                effects = effects + ((h, pending[1], pending[2], pending[0]),)
                setlog = setlog + ((h, frozenset(seated)),)
                note.append("effect %d->%d (E=%d)" % (pending[1], pending[2], pending[0]))
                pending = None
                if b.first_fin is None and len(effects) > 1 and gate_above is takes_effect:
                    raise Violation({"invariant": "I-E1", "effects": effects, "height": h,
                                     "finalized_at_parent": t.finalized, "P": b.P, "trace": b.trace})
        if record is not None:
            if pending is not None or recorded >= max_changes:
                return None
            lv, en = record
            if lv not in seated or en in seated:
                return None
            pending = (h, lv, en)
            recorded += 1
            note.append("record %d->%d" % (lv, en))
    elif record is not None:
        return None
    if v not in seated:
        return None
    lo3 = b.lastown.get(v, 0)
    if lo3 and lo3 < max(0, h - t.p.reach):
        lo3 = 0
    if v in byz:
        if not lo3 <= mhpf < h:
            return None
    else:
        mhpf = b.lastown.get(v, 0)
    mhp = t.expected
    pcs = precommit_range(t, v, h, mhpf)
    before_pc = dict(t.precommits)
    t.apply(h, v, mhpf)
    for j in pcs:                                                     # guard X
        if j in t.precommits and t.precommits[j] != before_pc.get(j, 0) + 1:
            raise Violation({"invariant": "X", "height": j, "producer": v})
    for j in set(t.precommits) - set(pcs):
        if t.precommits[j] != before_pc.get(j, 0):
            raise Violation({"invariant": "X", "height": j, "producer": v, "extra": True})
    nb = Branch()
    nb.tally, nb.seated, nb.pending, nb.effects, nb.recorded = t, seated, pending, effects, recorded
    nb.lastown = dict(b.lastown)
    nb.lastown[v] = h
    nb.setlog, nb.P = setlog, b.P
    nb.contrib = dict(b.contrib)
    for j in pcs:
        if j > b.P:
            c = nb.contrib.get(j, frozenset()) | {v}
            nb.contrib[j] = c
            if v not in nb.set_at(j):
                raise Violation({"invariant": "I-Q", "height": j, "producer": v,
                                 "set_at_j": sorted(nb.set_at(j)), "trace": b.trace})
    nb.first_fin = b.first_fin
    nb.trace = b.trace + ((h, v, mhpf, mhp, opens, record, t.finalized, ";".join(note)),)
    if nb.first_fin is None and t.finalized > b.P:
        j = t.finalized
        nb.first_fin = (j, tuple(sorted(nb.contrib.get(j, ()))), tuple(sorted(nb.set_at(j))), len(effects))
    return nb


def moves(b, Q, byz, registered, max_changes, byz_mhpf, gate_above=takes_effect):
    """The moves at the next block. An opening flag is offered only where it changes something: a change
    that is due under the gate takes effect, or the check may record a change. Moves are ordered so that a
    depth-first search pops the producer whose latest block is oldest first (round-robin first)."""
    h = b.tally.tip + 1
    opts = [(False, None)]
    pend = b.pending
    seated = set(b.seated)
    if pend is not None:
        above = pend[0] > b.P
        due = (gate_above if above else takes_effect)(Pending(*pend), b.tally.finalized, True)
        if due:
            opts.append((True, None))
            seated = (seated - {pend[1]}) | {pend[2]}
            pend = None
    if pend is None and b.recorded < max_changes:
        for lv in sorted(seated):
            for en in registered:
                if en not in seated:
                    opts.append((True, (lv, en)))
    out = []
    order = sorted(Q, key=lambda v: (-b.lastown.get(v, 0), v))
    for v in order:
        if v in byz:
            lo = b.lastown.get(v, 0)
            if lo and lo < max(0, h - b.tally.p.reach):
                lo = 0
            ms = list(range(lo, h)) if byz_mhpf == "all" else sorted({lo, h - 1})
            ms = ms[::-1]
        else:
            ms = [None]
        for (opens, rec) in opts:
            for m in ms:
                out.append((v, opens, rec, m))
    return out


def can_finalize(root, Q, byz, registered, D, gate_above, max_changes, byz_mhpf, limit_states=None,
                 stats=None):
    """Depth-first search with a memo of visited states: a witness branch on which a height above P is
    final within D blocks above P, or None after the whole bounded space is explored."""
    seen = set()
    stack = [root]
    top = root.P + D
    n_states = 0
    while stack:
        b = stack.pop()
        k = b.key()
        if k in seen:
            continue
        seen.add(k)
        n_states += 1
        if limit_states and n_states > limit_states:
            if stats is not None:
                stats["states"] = stats.get("states", 0) + n_states
                stats["incomplete"] = stats.get("incomplete", 0) + 1
            return "incomplete"
        if b.tally.tip >= top:
            continue
        for (v, opens, rec, m) in moves(b, Q, byz, registered, max_changes, byz_mhpf, gate_above):
            nb = step(b, v, opens, rec, m, gate_above, byz, max_changes)
            if nb is None:
                continue
            if nb.first_fin is not None:
                if stats is not None:
                    stats["states"] = stats.get("states", 0) + n_states
                return nb
            stack.append(nb)
    if stats is not None:
        stats["states"] = stats.get("states", 0) + n_states
    return None


def reach_goal(root, Q, byz, registered, D, gate_above, max_changes, byz_mhpf, goal):
    """Breadth-first search for a coverage witness: the first state that satisfies `goal`."""
    from collections import deque
    seen = set()
    dq = deque([root])
    top = root.P + D
    while dq:
        b = dq.popleft()
        k = b.key()
        if k in seen:
            continue
        seen.add(k)
        if goal(b):
            return b, len(seen)
        if b.tally.tip >= top:
            continue
        for (v, opens, rec, m) in moves(b, Q, byz, registered, max_changes, byz_mhpf, gate_above):
            nb = step(b, v, opens, rec, m, gate_above, byz, max_changes)
            if nb is not None:
                dq.append(nb)
    return None, len(seen)


def fmt_trace(b):
    return [{"h": h, "producer": v, "mhpf": m, "mhp": mhp, "opens": o, "record": r, "finalized_after": f,
             "note": nt} for (h, v, m, mhp, o, r, f, nt) in b.trace]


def partition(n, f, variant, D, mutation, byz_mhpf, max_changes, byz_sets=None, L1s=None, log=print,
              limit_states=None, records_real=False, only_HA=None):
    T = (2 * n) // 3 + 1
    reg = list(range(n + 2))
    W = 3 * n - 1
    results = []
    # the prefix: P is chosen from the honest round-robin run
    L1s = list(range(n)) if L1s is None else L1s
    gate_real = takes_effect
    gate_mut = lambda pending, fin, at_rs: at_rs
    total_states = 0
    conflicts = []
    for L1 in L1s:
        # find P for the variant
        P = None
        for cand in range(n + 1, 6 * n):
            b0, p = build_prefix(n, L1, cand)
            nxt_rs = cand + 1 if cand % n == 0 else None
            if variant == "due":
                if b0.pending is not None and b0.tally.finalized >= b0.pending[0] and b0.setlog[-1][0] == 0:
                    P = cand
            elif variant == "notdue":
                if b0.pending is not None and b0.tally.finalized < b0.pending[0]:
                    P = cand
        if P is None:
            log("no P for variant %s L1 %d" % (variant, L1))
            continue
        root, p = build_prefix(n, L1, P)
        cands = byz_sets if byz_sets is not None else [tuple(c) for c in itertools.combinations(reg, f)]
        for byz in cands:
            byz = frozenset(byz)
            honest = [v for v in reg if v not in byz]
            relevant = frozenset(root.seated) | ({root.pending[2]} if root.pending else frozenset())
            cache = {"A": {}, "B": {}}
            wit = {"A": {}, "B": {}}

            def fin(side, H):
                Q = frozenset(H) | byz
                mutated_side = side == "A" and mutation == "second_unfinal"
                if not (mutated_side or records_real):
                    # without a change recorded above P only the seats of the prefix and the entrant of the
                    # change pending at P can ever produce above P
                    Q = Q & relevant
                c = cache[side]
                if Q in c:
                    return c[Q]
                for S, ok in c.items():
                    if ok and S <= Q:
                        c[Q] = True
                        return True
                    if (not ok) and Q <= S:
                        c[Q] = False
                        return False
                mutated = side == "A" and mutation == "second_unfinal"
                gate = gate_mut if mutated else gate_real
                st = {}
                mc = max_changes if (mutated or records_real) else 0
                t1 = time.time()
                r = can_finalize(root, Q, byz, reg, D, gate, mc, byz_mhpf, limit_states, st)
                log("  search side=%s Q=%s -> %s states=%d %.1fs" % (side, sorted(Q), "final" if (r not in (None, "incomplete")) else r, st.get("states", 0), time.time() - t1))
                nonlocal_states[0] += st.get("states", 0)
                if r == "incomplete":
                    raise RuntimeError("state limit reached for Q=%s" % sorted(Q))
                ok = r is not None
                c[Q] = ok
                if ok:
                    wit[side][Q] = r
                return ok

            nonlocal_states = [0]
            found = None
            # every split of the honest validators into A, B and neither; supersets dominate, so only
            # maximal splits (every honest validator on A or on B) need checking
            splits = itertools.product((0, 1), repeat=len(honest))
            if only_HA is not None:
                splits = [tuple(0 if v in only_HA else 1 for v in honest)]
            for bits in splits:
                HA = [v for v, x in zip(honest, bits) if x == 0]
                HB = [v for v, x in zip(honest, bits) if x == 1]
                if fin("B", HB) and fin("A", HA):
                    found = (HA, HB)
                    break
            total_states += nonlocal_states[0]
            rec = {"L1": L1, "P": P, "byz": sorted(byz), "conflict": found is not None,
                   "states": nonlocal_states[0],
                   "minimal_A": sorted(sorted(Q) for Q, ok in cache["A"].items() if ok and
                                       not any(ok2 and S < Q for S, ok2 in cache["A"].items())),
                   "minimal_B": sorted(sorted(Q) for Q, ok in cache["B"].items() if ok and
                                       not any(ok2 and S < Q for S, ok2 in cache["B"].items()))}
            if found:
                QA = frozenset(found[0]) | byz
                QB = frozenset(found[1]) | byz
                wa = wit["A"].get(QA) or next(w for S, w in wit["A"].items() if S <= QA)
                wb = wit["B"].get(QB) or next(w for S, w in wit["B"].items() if S <= QB)
                rec["witness"] = {
                    "H_A": found[0], "H_B": found[1],
                    "A_first_final": wa.first_fin, "B_first_final": wb.first_fin,
                    "A_effects": wa.effects, "B_effects": wb.effects,
                    "overlap": sorted(set(wa.first_fin[1]) & set(wb.first_fin[1])),
                    "A_trace": fmt_trace(wa), "B_trace": fmt_trace(wb)}
                conflicts.append(rec)
            results.append(rec)
            log(json.dumps({k: v for k, v in rec.items() if k != "witness"}))
    return {"model": "M2T", "mode": "partition", "n": n, "T": T, "W": W, "f": f, "registered": n + 2,
            "variant": variant, "D": D, "mutation": mutation, "byz_mhpf": byz_mhpf, "max_changes": max_changes,
            "configs": len(results), "conflicts": len(conflicts), "states": total_states,
            "first_conflict": conflicts[0] if conflicts else None, "results": results}


def coverage_two_effects(n, variant, D, L1, byz_mhpf, limit_states):
    """Depth-first search on one branch with every registered validator honest, the reference gate and the
    check allowed to record one change above P, for a state with two effects above P. I-E1 is checked in
    every state the search builds (a second effect above P before the first final height above P raises)."""
    P = None
    for cand in range(n + 1, 6 * n):
        b0, p = build_prefix(n, L1, cand)
        if variant == "due" and b0.pending is not None and b0.tally.finalized >= b0.pending[0] and b0.setlog[-1][0] == 0:
            P = cand
        if variant == "notdue" and b0.pending is not None and b0.tally.finalized < b0.pending[0]:
            P = cand
    root, p = build_prefix(n, L1, P)
    reg = list(range(n + 2))
    seen = set()
    stack = [root]
    built = 0
    try:
        while stack:
            b = stack.pop()
            k = b.key()
            if k in seen:
                continue
            seen.add(k)
            if limit_states and len(seen) > limit_states:
                return {"goal": "two_effects", "P": P, "L1": L1, "witness": None, "states": len(seen), "incomplete": True}
            if b.tally.tip >= P + D:
                continue
            for (v, opens, rec, m) in moves(b, reg, frozenset(), reg, 1, byz_mhpf, takes_effect):
                nb = step(b, v, opens, rec, m, takes_effect, frozenset(), 1)
                if nb is None:
                    continue
                built += 1
                if len(nb.effects) >= 2:
                    e2 = nb.effects[1]
                    return {"goal": "two_effects", "P": P, "L1": L1, "states": len(seen), "built": built,
                            "witness": {"effects": nb.effects, "first_final_above_P": nb.first_fin,
                                        "finalized_at_second_effect_parent": nb.trace[-2][6] if len(nb.trace) > 1 else None,
                                        "trace": fmt_trace(nb)}}
                stack.append(nb)
    except Violation as e:
        return {"goal": "two_effects", "P": P, "L1": L1, "violation": e.info}
    return {"goal": "two_effects", "P": P, "L1": L1, "witness": None, "states": len(seen), "built": built}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=5)
    ap.add_argument("--f", type=int, default=None, help="Byzantine count; default floor((n-1)/3)")
    ap.add_argument("--variant", choices=["due", "notdue"], default="due")
    ap.add_argument("--D", type=int, default=10, help="blocks above P per branch")
    ap.add_argument("--mut", default="none", choices=["none", "second_unfinal"])
    ap.add_argument("--byz-mhpf", default="extremes", choices=["extremes", "all"])
    ap.add_argument("--max-changes", type=int, default=1)
    ap.add_argument("--L1", type=int, nargs="*", default=None)
    ap.add_argument("--byz", type=int, nargs="*", default=None, help="one Byzantine set (default: every set of size f)")
    ap.add_argument("--limit-states", type=int, default=None)
    ap.add_argument("--HA", type=int, nargs="*", default=None, help="check only this split: these honest validators on A, the rest on B")
    ap.add_argument("--goal", default=None, choices=["two_effects"],
                    help="coverage: search one branch (every validator, real gate, records on) for two effects above P")
    ap.add_argument("--records-real", action="store_true",
                    help="let the real-rule branches record changes above P too (no effect before a final height above P)")
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    f = (a.n - 1) // 3 if a.f is None else a.f
    t0 = time.time()
    if a.goal == "two_effects":
        res = coverage_two_effects(a.n, a.variant, a.D, a.L1[0] if a.L1 else a.n - 1, a.byz_mhpf, a.limit_states)
        res["seconds"] = round(time.time() - t0, 2)
        res["argv"] = sys.argv[1:] if argv is None else argv
        if a.out:
            with open(a.out, "w") as fh:
                fh.write(json.dumps(res, indent=1, sort_keys=True, default=list) + "\n")
        print(json.dumps(res, sort_keys=True, default=list)[:4000])
        return 0 if res.get("witness") else 1
    try:
        res = partition(a.n, f, a.variant, a.D, a.mut, a.byz_mhpf, a.max_changes,
                        byz_sets=[tuple(a.byz)] if a.byz is not None else None, L1s=a.L1,
                        log=lambda s: print(s, flush=True), limit_states=a.limit_states,
                        records_real=a.records_real, only_HA=a.HA)
    except Violation as e:
        res = {"model": "M2T", "violation": e.info}
    res["seconds"] = round(time.time() - t0, 2)
    res["argv"] = sys.argv[1:] if argv is None else argv
    if a.out:
        with open(a.out, "w") as fh:
            fh.write(json.dumps(res, indent=1, sort_keys=True, default=list) + "\n")
    short = {k: v for k, v in res.items() if k not in ("results",)}
    if short.get("first_conflict"):
        short["first_conflict"] = {k: v for k, v in short["first_conflict"].items() if k != "witness"}
        w = res["first_conflict"]["witness"]
        short["witness_summary"] = {k: w[k] for k in ("H_A", "H_B", "A_first_final", "B_first_final",
                                                      "A_effects", "B_effects", "overlap")}
    print(json.dumps(short, sort_keys=True, default=list)[:3000])
    return 1 if (res.get("violation") or res.get("conflicts")) else 0


if __name__ == "__main__":
    sys.exit(main())
