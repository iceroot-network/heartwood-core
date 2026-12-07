"""Conditional progress of a claim request on one branch, with explicit request variables and weak fairness.

    python3 -B progress.py [--max-height H] [--mutation NAME]

The property (docs/spec/assets.md section 11 and the plan's definition):

    always( (pending and valid and not included) implies eventually( included or not pending or not valid ) )

On a fixed branch of height h a claim request R (a lock, a submitter, the right secret) is `pending` while the lock is
open and R is not in the branch, `valid` while every precondition of the claim holds in the next block's context
(the lock is open, the secret matches, the parent's finalized height as the next block will read it is below the
expiry), and `included` once a block of the branch carries it. The next block's context (finalized height, pause flag)
is part of the state and changes as blocks are added. The action IncludeClaim adds a block with R. The environment may
add empty blocks, advance finality and set or clear the pause flag. Weak fairness: if IncludeClaim is enabled in every
state from some point on, it is taken.

The system is finite (height at most H) and stutters at the bound. Enabledness is the existence of the outgoing
`include_claim` edge (at the bound that edge leads to an absorbing state where the request is included), never a
predicate on the side. A violation of the property under weak fairness is a fair infinite path that stays pending and
valid and never includes R: a cycle of pending and valid states (the environment toggles the pause flag, so every state
has one) in which IncludeClaim has no edge in at least one state, since weak fairness only forces an action that is enabled
in every state of the cycle. The script builds the reachable states, finds the strongly connected components of the
pending and valid subgraph, and reports the states of the cycles without the edge. It also reports the non-vacuity facts
(a reachable pending valid request, and a path on which it stays valid until it is included).
"""

import argparse
import json
import sys

import model as M

SENDER, RECIPIENT, EXPIRY = "A", "B", 2
SUBMITTER = "C"


def lock_cfg(mutation):
    return M.Cfg(locks=((SENDER, RECIPIENT, EXPIRY),), mutation=mutation)


def include_edge(cfg, state, max_height):
    """The state reached by IncludeClaim from `state` under the rule being tested, or None when there is no such edge.
    A block carrying the request below the bound is a new block; at the bound the same edge leads to the absorbing state
    where the request is included (the system stutters there), so enabledness is the existence of the edge at every height."""
    h, plen, fin_ctx, paused, ended, included = state
    if included or ended or not M.claim_valid(cfg, True, True, EXPIRY, fin_ctx, paused, h + 1):
        return None
    return (h + 1 if h < max_height else h, plen, fin_ctx, paused, ended, True)


def spec_valid(state):
    h, plen, fin_ctx, paused, ended, included = state
    return not ended and not included and M.spec_claim_valid(True, True, EXPIRY, fin_ctx)


def step(cfg, state, max_height):
    h, plen, fin_ctx, paused, ended, included = state
    out = []
    if h < max_height:
        # an empty block: the finalized height as the next block reads it may advance, within what is finalized
        for fin in range(fin_ctx, min(plen, h) + 1):
            for p in (False, True):
                out.append(("empty_block", (h + 1, plen, fin, p, ended, included)))
        if not included and not ended and fin_ctx >= EXPIRY:
            out.append(("refund_by_sender", (h + 1, plen, fin_ctx, paused, "refund", included)))
    inc = include_edge(cfg, state, max_height)
    if inc is not None:
        out.append(("include_claim", inc))
    if plen < h:
        out.append(("finalize", (h, plen + 1, fin_ctx, paused, ended, included)))
    out.append(("pause_toggle", (h, plen, fin_ctx, not paused, ended, included)))
    return out


def sccs(nodes, edges):
    """Strongly connected components (iterative Tarjan) of the graph `edges` (node -> list of nodes) on `nodes`."""
    index, low, on, stack, out, counter = {}, {}, set(), [], [], [0]
    for root in nodes:
        if root in index:
            continue
        work = [(root, iter(edges.get(root, ())))]
        index[root] = low[root] = counter[0]
        counter[0] += 1
        stack.append(root)
        on.add(root)
        while work:
            v, it = work[-1]
            advanced = False
            for w in it:
                if w not in index:
                    index[w] = low[w] = counter[0]
                    counter[0] += 1
                    stack.append(w)
                    on.add(w)
                    work.append((w, iter(edges.get(w, ()))))
                    advanced = True
                    break
                if w in on:
                    low[v] = min(low[v], index[w])
            if advanced:
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[v])
            if low[v] == index[v]:
                comp = []
                while True:
                    w = stack.pop()
                    on.discard(w)
                    comp.append(w)
                    if w == v:
                        break
                out.append(comp)
    return out


def fair_violations(cfg, seen, max_height):
    """States on a weakly fair infinite path that stays pending and valid for ever and never includes the request.
    Such a path stays in the subgraph R of pending and valid states and ends in a cycle of R. Weak fairness only forces
    IncludeClaim when it is enabled in every state of the cycle, so a cycle of R with a state where the include edge is
    missing is a violation. A state of R with no way out at all stutters for ever, which is a cycle of its own."""
    r = {st for st in seen if spec_valid(st)}
    edges = {st: [new for ev, new in step(cfg, st, max_height) if ev != "include_claim" and new in r] for st in r}
    bad = []
    for comp in sccs(sorted(r), edges):
        looping = len(comp) > 1 or comp[0] in edges[comp[0]] or not step(cfg, comp[0], max_height)
        if looping and any(include_edge(cfg, st, max_height) is None for st in comp):
            bad.extend(st for st in comp if include_edge(cfg, st, max_height) is None)
    return bad


def run(max_height, mutation):
    cfg = lock_cfg(mutation)
    start = (0, 0, 0, False, None, False)
    seen, prev, frontier = {start}, {start: None}, [start]
    while frontier:
        nxt = []
        for st in frontier:
            for ev, new in step(cfg, st, max_height):
                if new not in seen:
                    seen.add(new)
                    prev[new] = (st, ev)
                    nxt.append(new)
        frontier = nxt
    def trace(st):
        out = []
        while prev[st]:
            st, ev = prev[st]
            out.append(ev)
        return out[::-1]
    violations = fair_violations(cfg, seen, max_height)
    pending_valid = [st for st in seen if spec_valid(st)]
    included = [st for st in seen if st[5]]
    omitted_then_refunded = [st for st in seen if st[4] == "refund" and not st[5]]
    result = {"mutation": mutation, "states": len(seen), "pending_and_valid_states": len(pending_valid),
              "states_with_the_request_included": len(included), "states_where_it_was_omitted_and_the_sender_refunded": len(omitted_then_refunded),
              "violations": len(violations)}
    if violations:
        result["counterexample"] = trace(min(violations))
    # non-vacuity: a path from a pending valid state on which the request stays valid until it is included
    result["witness_path_to_inclusion"] = trace(min(included)) if included else None
    result["witness_path_to_omission_and_refund"] = trace(min(omitted_then_refunded)) if omitted_then_refunded else None
    return result


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-height", type=int, default=6)
    ap.add_argument("--mutation", default="")
    a = ap.parse_args(argv)
    r = run(a.max_height, a.mutation)
    print(json.dumps(r, sort_keys=True))
    if a.mutation:
        return 0 if r["violations"] else 1       # a mutation must be caught
    vacuous = not (r["pending_and_valid_states"] and r["states_with_the_request_included"] and r["states_where_it_was_omitted_and_the_sender_refunded"])
    return 1 if r["violations"] or vacuous else 0


if __name__ == "__main__":
    sys.exit(main())
