"""Sensitivity of the models to the shipped reference.

A model that imports a reference function must call it, so that a slip in the function changes the
run. Each check below weakens one reference function in process (the mutation is passed to the
model, or patched into the reference module) and requires the model to report a violation. The
unweakened run is required to pass first.

    python3 sensitivity.py
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "finality-ref"))

import m2, m4, m5  # noqa: E402
from finality_ref import stall  # noqa: E402
from finality_ref.recovery import APPLY, REJECT, VOID  # noqa: E402


def check(name, baseline, weakened):
    ok0, ok1 = baseline() is None, weakened() is not None
    print("%-62s baseline passes: %-5s weakened is caught: %s" % (name, ok0, ok1))
    return ok0 and ok1


def main():
    results = []
    results.append(check("M2 effect rule: applies at the first round start",
                         lambda: m2.explore(6)["violation"],
                         lambda: m2.explore(6, gate=lambda pend, fin, start: start)["violation"]))
    results.append(check("M2 election: a resigned seated validator waits for its rank",
                         lambda: m2.explore(4)["violation"],
                         lambda: m2.explore(4, election=m2.election_lowest_rank)["violation"]))
    results.append(check("M2 election: a jailed seated validator is pooled with the others",
                         lambda: m2.explore(4)["violation"],
                         lambda: m2.explore(4, election=m2.election_pooled)["violation"]))
    results.append(check("M4 demotion: never reverts",
                         lambda: m4.explore()["violation"],
                         lambda: m4.explore(demotion_fn=lambda *a: "Keep")["violation"]))
    results.append(check("M4 demotion: reverts a tip below the finalized height",
                         lambda: m4.explore()["violation"],
                         lambda: m4.explore(demotion_fn=lambda is_pair, child, tip, fin:
                                            "RevertTip" if is_pair and not child else "Keep")["violation"]))

    def pause_without_registration():
        saved = stall.PAUSE_ALLOWED
        stall.PAUSE_ALLOWED = saved - {"validator_registration"}
        try:
            return m5.part_a(400, 5, set())[0]
        finally:
            stall.PAUSE_ALLOWED = saved

    results.append(check("M5 pause list: registration removed",
                         lambda: m5.part_a(400, 5, set())[0], pause_without_registration))

    def old_order(rec, *, parent_finalized, parent_sequence, anchor_is_ancestor):
        if rec.set_id <= parent_sequence or not anchor_is_ancestor:
            return REJECT
        return VOID if rec.anchor_height < parent_finalized else APPLY

    results.append(check("M5 recovery: sequence checked before the overtaken test",
                         lambda: m5.part_b(set())[0], lambda: m5.part_b(set(), decide=old_order)[0]))
    print("all caught" if all(results) else "SOME NOT CAUGHT")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
