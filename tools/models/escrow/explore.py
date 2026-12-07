"""Breadth-first, exhaustive search of the escrow abstraction of model.py within its bounds.

    python3 -B explore.py [--locks 1|2] [--max-height H] [--max-blocks N] [--mutation NAME] [--stop-at-first INVARIANT]

Every reachable state (as a canonical tree) is checked against the invariants of model.check_invariants, and
every transition against the includability check (an action the specification admits must be admitted). The
run records witnesses for the outcomes that must be reachable (so no check passes vacuously) and, for a
mutation, the first counterexample of each violated invariant. Exit status: 0 no violation and every witness reached, 1 violations found, 2 the search did not finish,
3 a required witness was not reached (the bounds are too small for the check to mean anything).
"""

import argparse
import hashlib
import json
import sys
import time

import model as M

LOCK_SETS = {1: (("A", "B", 2),), 2: (("A", "B", 2), ("B", "A", 3))}

WITNESS_NAMES = ("claim_valid_at_genesis", "claim_included_after_empty_blocks", "claim_omitted_then_refunded",
                 "claim_above_expiry_on_losing_branch", "claim_resubmitted_and_final_on_the_winning_branch",
                 "claim_at_or_below_expiry_final", "claim_valid_during_pause",
                 "refund_valid_during_pause", "both_branches_end_the_lock_differently", "pause_flag_set_on_a_block")


def digest(root):
    return hashlib.blake2b(repr(root).encode(), digest_size=12).digest()


def witnesses(cfg, root):
    """Names of the witness outcomes this state shows."""
    found = set()
    flen, _ = M.final_length(root)
    alive = {p for p, n, a in M.alive_nodes(root)}
    for path, node, anc in M.walk(root):
        a = node[2]
        chain = list(anc) + [node]
        if a is None:
            continue
        lock = a[1]
        sender, recipient, expiry = cfg.locks[lock]
        if node[4]:
            found.add("pause_flag_set_on_a_block")
            if a[0] == "claim":
                found.add("claim_valid_during_pause")
            else:
                found.add("refund_valid_during_pause")
        if a[0] == "claim":
            empties = [n for n in anc[1:] if n[2] is None]
            if empties and len(empties) == len(anc) - 1:
                found.add("claim_included_after_empty_blocks")
            if node[1] > expiry and node[3] < expiry and path not in alive:
                for p2, n2, a2 in M.walk(root):
                    if n2[0] and n2[2] and n2[2][0] == "refund" and n2[2][1] == lock:
                        found.add("claim_above_expiry_on_losing_branch")
            if node[0] and node[1] <= expiry:
                found.add("claim_at_or_below_expiry_final")
        if a[0] == "refund" and node[3] >= expiry:
            if not any(n[2] and n[2][0] == "claim" and n[2][1] == lock for n in chain):
                found.add("claim_omitted_then_refunded")
    # a claim lost on a dead branch and the same claim included again and final on the winning branch
    dead_claims = {(n[2][1], n[2][2], n[2][3]) for p, n, a in M.walk(root) if n[2] and n[2][0] == "claim" and p not in alive}
    final_claims = {(n[2][1], n[2][2], n[2][3]) for p, n, a in M.walk(root) if n[0] and n[2] and n[2][0] == "claim"}
    if dead_claims & final_claims:
        found.add("claim_resubmitted_and_final_on_the_winning_branch")
    # two alive-or-final branches that end one lock differently (one claims, one refunds), not both final
    kinds = {}
    for path, node, anc in M.walk(root):
        if node[2]:
            kinds.setdefault(node[2][1], set()).add(node[2][0])
    if any(len(v) == 2 for v in kinds.values()):
        found.add("both_branches_end_the_lock_differently")
    return found


def run(cfg, stop_when=None, time_limit=None, verbose=False):
    t0 = time.time()
    start = M.ROOT
    seen = {digest(start)}
    prev = {digest(start): None}
    frontier = [start]
    counter = {}
    witness_trace = {}
    states = transitions = 0
    level = 0
    # a claim is valid at the genesis exactly when the specification admits one there
    for lock, (sender, recipient, expiry) in enumerate(cfg.locks):
        claim = M.make_action(cfg, [M.ROOT], "claim", lock, recipient, True)
        if M.action_spec_valid(cfg, [M.ROOT], claim, 0, False, 1) and M.action_valid(cfg, [M.ROOT], claim, 0, False, 1):
            witness_trace["claim_valid_at_genesis"] = []
    complete = True
    while frontier:
        nxt = []
        level += 1
        for root in frontier:
            states += 1
            for event, new_root, viol in M.successors(cfg, root):
                transitions += 1
                if new_root is None:                       # a refused action that the specification admits
                    for b in viol:
                        if b not in counter:
                            counter[b] = {"trace": trace(prev, digest(root)) + [event], "state": root}
                    if stop_when and stop_when <= set(counter):
                        return result(cfg, states, transitions, level, counter, witness_trace, True, time.time() - t0)
                    continue
                d = digest(new_root)
                bad = list(viol)
                if d not in seen:
                    seen.add(d)
                    prev[d] = (digest(root), event)
                    bad += M.check_invariants(cfg, new_root)
                    for w in witnesses(cfg, new_root):
                        if w not in witness_trace:
                            witness_trace[w] = trace(prev, d)
                    nxt.append(new_root)
                elif viol:
                    prev.setdefault(d, (digest(root), event))
                for b in bad:
                    if b not in counter:
                        counter[b] = {"trace": trace(prev, d) if d in prev else [event], "state": new_root}
                        if verbose:
                            print("VIOLATION", b, file=sys.stderr)
                if bad and stop_when and stop_when <= set(counter):
                    return result(cfg, states, transitions, level, counter, witness_trace, True, time.time() - t0)
            if time_limit and time.time() - t0 > time_limit:
                complete = False
                break
        if not complete:
            break
        frontier = nxt
    return result(cfg, states, transitions, level, counter, witness_trace, complete, time.time() - t0, len(seen))


def trace(prev, d):
    out = []
    while prev.get(d):
        d, ev = prev[d]
        out.append(ev)
    out.reverse()
    return out


def result(cfg, states, transitions, level, counter, witness_trace, complete, seconds, distinct=None):
    return {"locks": [list(l) for l in cfg.locks], "max_height": cfg.max_height, "max_blocks": cfg.max_blocks,
            "mutation": cfg.mutation, "complete": complete, "states_expanded": states, "transitions": transitions,
            "distinct_states": distinct, "levels": level, "seconds": round(seconds, 1),
            "violations": {k: v["trace"] for k, v in sorted(counter.items())},
            "witnesses": {k: v for k, v in sorted(witness_trace.items())},
            "missing_witnesses": [w for w in WITNESS_NAMES if w not in witness_trace]}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--locks", type=int, default=1)
    ap.add_argument("--max-height", type=int, default=4)
    ap.add_argument("--max-blocks", type=int, default=5)
    ap.add_argument("--mutation", default="")
    ap.add_argument("--stop-at-first", default="", help="stop when this invariant is violated")
    ap.add_argument("--all-fin", action="store_true", help="try every allowed finalized height, not only the lowest and the highest")
    ap.add_argument("--no-witness-check", action="store_true", help="do not fail when a required witness is not reached")
    ap.add_argument("--time-limit", type=float, default=None)
    ap.add_argument("--json", default=None)
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args(argv)
    cfg = M.Cfg(locks=LOCK_SETS[a.locks], max_height=a.max_height, max_blocks=a.max_blocks, mutation=a.mutation, extremes=not a.all_fin)
    r = run(cfg, {a.stop_at_first} if a.stop_at_first else None, a.time_limit, a.verbose)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(r, f, indent=1, sort_keys=True)
    print(json.dumps({k: v for k, v in r.items() if k not in ("witnesses",)}, sort_keys=True)[:2000])
    print("witnesses:", sorted(r["witnesses"]))
    if r["violations"]:
        for k, t in r["violations"].items():
            print("VIOLATION", k, "after", len(t), "events")
        return 1
    if r["missing_witnesses"] and not a.mutation and not a.no_witness_check:
        print("MISSING WITNESSES (the run is vacuous at these bounds):", ", ".join(r["missing_witnesses"]))
        return 3
    return 0 if r["complete"] else 2


if __name__ == "__main__":
    sys.exit(main())
