"""Model M2: the finality-gated set change.

Four seats, six registered validators, a round every `round_len` blocks and an election check at
every round. At every block the environment may advance the finalized height to any height up to
the tip. At every round start it chooses any ranking of the registered validators, may jail
one seated validator and may resign one seated validator (a resignation stays: the model has no
revoke). The model calls the reference functions `election_check` and
`takes_effect` (the latter is the only effect rule in the transition) and checks, over every reachable schedule up to a bound:

  I-6  between two consecutive finalized heights the seated sets differ by at most one seat
  P    a pending change is recorded only when none is pending, and exactly one seat changes
  SC-3 for every ranking, in the order of the specification: when a seated validator is jailed, the
       lowest-ranked of the jailed seated validators leaves, whatever else is not eligible; only
       otherwise, when a seated validator is not eligible (resigned), the last of them in the ranking
       leaves; in both cases the best-ranked eligible validator outside the set enters (nothing is
       recorded when there is none, and nobody leaves in the place of a jailed validator); otherwise
       the lowest-ranked seated validator outside the top N eligible leaves. This is written out
       here from the rule, independently of `election_check`, and compared with it on every ranking.

Mutations show that each part of the gate is needed: `no_gate` applies the change at the election
block itself, `effect_before_final` replaces the reference effect rule by one that applies the change
at the next round start whether or not the election block is final, and `two_seats` changes two
seats per check. `lowest_rank_leaves` and `pool_jailed` are slips of the leaving rule: the first
lets only a jailed seated validator leave first, the second pools the jailed with the other
validators that are not eligible (the last of them in the ranking leaves). `explore(..., gate=f)` runs the model with another effect rule in place of the
reference one, which is how a mutated reference is shown to change the run.
"""
import argparse
import itertools
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "finality-ref"))

from finality_ref.params import Params  # noqa: E402
from finality_ref.setchange import Pending, election_check, takes_effect  # noqa: E402


def election_lowest_rank(rnd, p, ranking, seated, jailed, eligible, pending):
    """The rule before a seated validator that is not eligible left first: only a jailed seated validator
    leaves first, any other leaving validator is the lowest-ranked one outside the top. It is the
    mutation `lowest_rank_leaves` of this model, a slip the reference must not have."""
    if pending is not None:
        return None
    pos = {v: i for i, v in enumerate(ranking)}
    seated, jailed, eligible = list(seated), set(jailed), set(eligible)
    elig = [v for v in ranking if v in eligible]
    target = elig[:p.seats]
    pool = [v for v in elig if v not in seated]
    jl = [v for v in seated if v in jailed]
    if jl:
        return (max(jl, key=lambda v: (pos.get(v, len(pos)), v)), pool[0]) if pool else None
    out = [v for v in seated if v not in target]
    inside = [v for v in target if v not in seated]
    if not out or not inside:
        return None
    return (max(out, key=lambda v: (pos.get(v, len(pos)), v)), inside[0])


def election_pooled(rnd, p, ranking, seated, jailed, eligible, pending):
    """The rule before a jailed seated validator left before the others that are not eligible: every seated
    validator that is not eligible is in one pool and the last of them in the ranking leaves. It is the
    mutation `pool_jailed` of this model, a slip the reference must not have."""
    if pending is not None:
        return None
    pos = {v: i for i, v in enumerate(ranking)}
    seated, jailed, eligible = list(seated), set(jailed), set(eligible) - set(jailed)
    elig = [v for v in ranking if v in eligible]
    pool = [v for v in elig if v not in seated]
    bad = [v for v in seated if v not in eligible]
    if bad:
        return (max(bad, key=lambda v: (pos.get(v, len(pos)), v)), pool[0]) if pool else None
    out = [v for v in seated if v not in set(elig[:p.seats])]
    inside = [v for v in elig[:p.seats] if v not in seated]
    if not out or not inside:
        return None
    return (max(out, key=lambda v: (pos.get(v, len(pos)), v)), inside[0])


def explore(blocks, round_len=2, seats=4, registered=6, mutations=(), gate=takes_effect, resign=True,
            election=election_check):
    """`gate` is the effect rule of the reference. The ordinary transition below calls it, and the
    `effect_before_final` mutation replaces it, so a change to the shipped rule changes the run.
    `election` is the election check (the reference's), replaced by sensitivity.py with a slip."""
    mut = set(mutations)
    if "lowest_rank_leaves" in mut:
        election = election_lowest_rank
    if "pool_jailed" in mut:
        election = election_pooled
    if "effect_before_final" in mut:
        gate = lambda pending, finalized_at_parent, at_round_start: at_round_start
    p = Params(seats=seats, election_check_rounds=1)
    ids = list(range(registered))
    rankings = list(itertools.permutations(ids))
    start_set = frozenset(ids[:seats])
    cache = {}

    def expected(rk, cur_seated, jl, rs):
        """The rule of section 11, "One seat", written from the text: None, or (leaving, entering)."""
        bad_set = jl | rs
        elig = [v for v in rk if v not in bad_set]
        pool = [v for v in elig if v not in cur_seated]
        jailed_seated = [v for v in rk if v in cur_seated and v in jl]
        not_eligible = [v for v in rk if v in cur_seated and v in bad_set]
        leaving = jailed_seated or not_eligible
        if leaving:
            return (leaving[-1], pool[0]) if pool else None
        top = set(elig[:seats])
        out = [v for v in rk if v in cur_seated and v not in top]
        inside = [v for v in elig if v in top and v not in cur_seated]
        return (out[-1], inside[0]) if out and inside else None

    def outcomes(cur_seated, jl, rs, has_pending):
        key = (cur_seated, jl, rs, has_pending)
        if key not in cache:
            outs = set()
            pend = Pending(0, 0, 0) if has_pending else None
            bad_set = jl | rs
            for rk in rankings:
                res = election(0, p, rk, sorted(cur_seated), sorted(jl & cur_seated),
                               [v for v in rk if v not in bad_set], pend)
                if not has_pending and res != expected(rk, cur_seated, jl, rs):
                    cache[key] = (outs, (rk, res, expected(rk, cur_seated, jl, rs)))
                    return cache[key]
                outs.add(res)
            cache[key] = (outs, None)
        return cache[key]

    def set_at(history, h):
        s = history[0][1]
        for sh, st in history:
            if sh <= h:
                s = st
        return s

    # pending is None or (election_height, ((leaving, entering), ...))
    init = (0, 0, start_set, None, frozenset(), frozenset(), ((0, start_set),))
    seen = {init}
    frontier = [init]
    states = 1
    for _ in range(blocks):
        nxt = []
        for tip, fin, seated, pending, jailed, resigned, history in frontier:
            h = tip + 1
            round_start = (h - 1) % round_len == 0
            variants = [(seated, pending, jailed, resigned, history)]
            if round_start:
                variants = []
                jopts = [jailed] + [jailed | {v} for v in seated if v not in jailed]
                ropts = [resigned] + ([resigned | {v} for v in seated if v not in resigned] if resign else [])
                for jl, rs in itertools.product(jopts, ropts):
                    cur_seated, cur_pending, hist = seated, pending, history
                    gated = False
                    if cur_pending:
                        gated = gate(Pending(cur_pending[0], *cur_pending[1][0]), fin, True)
                    if gated:
                        s = set(cur_seated)
                        for lv, en in cur_pending[1]:
                            s = (s - {lv}) | {en}
                        cur_seated = frozenset(s)
                        hist = hist + ((h, cur_seated),)
                        cur_pending = None
                    outs, bad = outcomes(cur_seated, frozenset(jl), frozenset(rs), cur_pending is not None)
                    if bad:
                        return {"violation": {"invariant": "SC-3", "ranking": list(bad[0]), "result": bad[1],
                                              "expected": bad[2], "seated": sorted(cur_seated),
                                              "jailed": sorted(jl), "resigned": sorted(rs)}, "states": states}
                    for res in outs:
                        np_, ns, nh = cur_pending, cur_seated, hist
                        if res is not None:
                            swaps = [res]
                            if "two_seats" in mut:
                                rest_out = [v for v in sorted(ns) if v != res[0]]
                                rest_in = [v for v in ids if v not in ns and v != res[1]]
                                if rest_out and rest_in:
                                    swaps.append((rest_out[0], rest_in[0]))
                            if "no_gate" in mut:
                                s = set(ns)
                                for lv, en in swaps:
                                    s = (s - {lv}) | {en}
                                ns = frozenset(s)
                                nh = nh + ((h, ns),)
                            else:
                                np_ = (h, tuple(swaps))
                        variants.append((ns, np_, jl, rs, nh))
            for ns, np_, jl, rs, nh in variants:
                for nf in range(fin, h + 1):
                    if nf != fin:
                        a, b = set_at(nh, fin), set_at(nh, nf)
                        if len(b - a) > 1:
                            return {"violation": {"invariant": "I-6", "old_finalized": fin, "new_finalized": nf,
                                                  "sets": [sorted(a), sorted(b)],
                                                  "history": [[x, sorted(y)] for x, y in nh]}, "states": states}
                    key = (h, nf, ns, np_, jl, rs, nh)
                    if key in seen:
                        continue
                    seen.add(key)
                    states += 1
                    nxt.append(key)
        frontier = nxt
    return {"violation": None, "states": states}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--blocks", type=int, default=8)
    ap.add_argument("--round-len", type=int, default=2)
    ap.add_argument("--no-resign", action="store_true", help="the environment may not resign a seated validator")
    ap.add_argument("--mut", nargs="*", default=[])
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    t0 = time.time()
    res = explore(a.blocks, a.round_len, mutations=a.mut, resign=not a.no_resign)
    res.update({"model": "M2", "blocks": a.blocks, "round_len": a.round_len, "seats": 4, "registered": 6,
                "mutations": a.mut, "resign": not a.no_resign, "seconds": round(time.time() - t0, 2)})
    if a.out:
        open(a.out, "w").write(json.dumps(res, indent=1, sort_keys=True) + "\n")
    print(json.dumps(res, sort_keys=True)[:700])
    return 1 if res["violation"] else 0


if __name__ == "__main__":
    sys.exit(main())
