"""Run the baseline searches and the six mutations; write one JSON record per run under runs/ and a summary.

    python3 -B run_suite.py [--quick]

A mutation is caught when the run reports the invariant named for it in MAPPING (and the unmutated baseline at
the same bounds reports nothing). Compilation errors and unrelated failures are not kills.
"""

import json
import os
import sys

import explore
import model as M

HERE = os.path.dirname(os.path.abspath(__file__))
MAPPING = {
    "refund_by_height": "I3_refund_before_expiry_final",
    "claim_by_height": "includable_action_refused",
    "fin_including_self": "I3_refund_before_expiry_final",
    "claim_refused_in_pause": "includable_action_refused",
    "lock_not_removed": "I1_lock_ended_twice_on_a_chain",
    "refund_by_any_account": "I7_refund_submitter_is_not_the_lock_sender",
    "claim_credits_submitter": "I7_credited_account_is_not_the_specified_one",
    "refund_credits_recipient": "I7_credited_account_is_not_the_specified_one",
    "total_not_decreased": "I6_escrow_total_differs_from_open_entries",
}
BASELINES = [(1, 4, 5), (1, 4, 6), (2, 4, 5)]
QUICK = [(1, 3, 4), (1, 4, 5)]


def run_one(locks, height, blocks, mutation="", limit=None):
    cfg = M.Cfg(locks=explore.LOCK_SETS[locks], max_height=height, max_blocks=blocks, mutation=mutation)
    return explore.run(cfg, stop_when={MAPPING[mutation]} if mutation else None, time_limit=limit)


def main(argv):
    quick = "--quick" in argv
    os.makedirs(os.path.join(HERE, "runs"), exist_ok=True)
    summary = {"baselines": [], "mutations": []}
    for locks, h, b in (QUICK if quick else BASELINES):
        r = run_one(locks, h, b)
        name = f"baseline-l{locks}-h{h}-b{b}"
        json.dump(r, open(os.path.join(HERE, "runs", name + ".json"), "w"), indent=1, sort_keys=True)
        summary["baselines"].append({"run": name, **{k: r[k] for k in ("complete", "distinct_states", "transitions", "seconds")},
                                     "violations": sorted(r["violations"]), "missing_witnesses": r["missing_witnesses"]})
        print(name, summary["baselines"][-1], flush=True)
        if r["violations"]:
            print("BASELINE VIOLATES", sorted(r["violations"]))
            return 1
    for m in M.ALL_MUTATIONS:
        r = run_one(1, 4, 5, m)
        want = MAPPING[m]
        caught = want in r["violations"]
        name = f"mutation-{m}"
        json.dump(r, open(os.path.join(HERE, "runs", name + ".json"), "w"), indent=1, sort_keys=True)
        summary["mutations"].append({"mutation": m, "expected_assertion": want, "caught": caught, "violations": sorted(r["violations"]),
                                     "counterexample_events": len(r["violations"].get(want, [])), "seconds": r["seconds"]})
        print(name, summary["mutations"][-1], flush=True)
    json.dump(summary, open(os.path.join(HERE, "runs", "summary.json"), "w"), indent=1, sort_keys=True)
    ok = all(x["caught"] for x in summary["mutations"])
    print("all mutations caught" if ok else "A MUTATION WAS NOT CAUGHT")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
