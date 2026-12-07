"""Run every model check and write one JSON record per run under runs/, then a summary.

    nice -n 19 python3 run_suite.py [--workers 3] [--only NAME ...]

Each record holds the tool (this repository's Python explicit-state checker and random search,
not an external model checker), the bounds, the number of states or walks, the duration and the
outcome. A mutation run is expected to end in a violation; its trace is the archived witness.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
RUNS = os.path.join(HERE, "runs")

M1 = ["m1.py"]
RND = ["--slots", "26", "--max-height", "10", "--bbs", "2", "--random", "200000", "--time-limit", "1200"]
RND1 = ["--slots", "26", "--max-height", "10", "--bbs", "1", "--random", "200000", "--time-limit", "1200"]

SUITE = {
    # the protocol as specified
    "m1-n4-f1-exhaustive": (M1, ["--n", "4", "--byz", "3", "--slots", "12", "--bbs", "1", "--extremes"], "none"),
    "m1-n4-f1-exhaustive-wide": (M1, ["--n", "4", "--byz", "3", "--slots", "8", "--bbs", "2"], "none"),
    "m1-n4-f1-random": (M1, ["--n", "4", "--byz", "3", "--seed", "11"] + RND, "none"),
    "m1-n4-f2-random": (M1, ["--n", "4", "--byz", "2", "3", "--seed", "12"] + RND, "none"),
    "m1-n7-f2-random": (M1, ["--n", "7", "--byz", "5", "6", "--seed", "13", "--slots", "32", "--max-height", "12",
                              "--bbs", "1", "--random", "60000", "--time-limit", "1500"], "none"),
    "m1-n7-f3-random": (M1, ["--n", "7", "--byz", "4", "5", "6", "--seed", "14", "--slots", "32", "--max-height", "12",
                              "--bbs", "1", "--random", "60000", "--time-limit", "1500"], "none"),
    # mutations: each must be caught
    "m1-mut-threshold_floor": (M1, ["--n", "4", "--byz", "3", "--slots", "12", "--bbs", "1", "--extremes",
                                    "--mut", "threshold_floor"], "violation"),
    "m1-mut-precommit_after_prevote": (M1, ["--n", "4", "--byz", "3", "--seed", "21", "--mut", "precommit_after_prevote"] + RND1, "violation"),
    "m1-mut-no_own_prevote_floor": (M1, ["--n", "4", "--byz", "3", "--seed", "22", "--mut", "no_own_prevote_floor"] + RND1, "violation"),
    "m1-mut-no_mhpf_lower_bound": (M1, ["--n", "4", "--byz", "2", "3", "--seed", "23", "--mut", "no_mhpf_lower_bound"] + RND1, "open"),
    "m1-mut-no_ownlatest_floor": (M1, ["--n", "4", "--byz", "2", "3", "--seed", "24", "--no-rule3", "--mut", "no_ownlatest_floor"] + RND1, "open"),
    "m1-mut-predicate_no_cond1": (M1, ["--n", "4", "--byz", "2", "3", "--seed", "25", "--mut", "predicate_no_cond1"] + RND1, "open"),
    "m1-mut-predicate_no_cond2": (M1, ["--n", "4", "--byz", "2", "3", "--seed", "26", "--mut", "predicate_no_cond2"] + RND1, "violation"),
    "m1-mut-predicate_no_cond3": (M1, ["--n", "4", "--byz", "2", "3", "--seed", "27", "--mut", "predicate_no_cond3"] + RND1, "open"),
    "m1-mut-honest_ignores_record": (M1, ["--n", "4", "--byz", "3", "--slots", "12", "--bbs", "1", "--extremes",
                                          "--mut", "honest_ignores_record"], "violation"),
    "m1-mut-no_presign_check": (M1, ["--n", "4", "--byz", "3", "--slots", "12", "--bbs", "1", "--extremes",
                                     "--mut", "no_presign_check"], "violation"),
    # M2: the gated set change
    "m2-gate": (["m2.py"], ["--blocks", "10", "--no-resign"], "none"),
    "m2-gate-resign": (["m2.py"], ["--blocks", "10"], "none"),
    "m2-mut-lowest_rank_leaves": (["m2.py"], ["--blocks", "6", "--mut", "lowest_rank_leaves"], "violation"),
    "m2-mut-pool_jailed": (["m2.py"], ["--blocks", "6", "--mut", "pool_jailed"], "violation"),
    "m2-mut-no_gate": (["m2.py"], ["--blocks", "8", "--mut", "no_gate"], "violation"),
    "m2-mut-effect_before_final": (["m2.py"], ["--blocks", "8", "--mut", "effect_before_final"], "violation"),
    "m2-mut-two_seats": (["m2.py"], ["--blocks", "8", "--mut", "two_seats"], "violation"),
    # M3: the forger's record
    "m3-no-loss": (["m3.py"], ["--heights", "5", "--steps", "8", "--no-loss"], "none"),
    "m3-loss-confirm-raised": (["m3.py"], ["--heights", "4", "--steps", "8", "--mode", "raise"], "none"),
    "m3-loss-confirm-bounded": (["m3.py"], ["--heights", "4", "--steps", "8", "--mode", "bounded"], "none"),
    "m3-loss-confirm-unbounded": (["m3.py"], ["--heights", "4", "--steps", "8", "--mode", "unbounded"], "violation"),
    "m3-mut-confirm_uses_own_latest_only": (["m3.py"], ["--heights", "4", "--steps", "8", "--mode", "bounded",
                                                        "--mut", "confirm_uses_own_latest_only"], "violation"),
    "m3-mut-no_presign_check": (["m3.py"], ["--heights", "4", "--steps", "6", "--no-loss", "--mut", "no_presign_check"], "violation"),
    "m3-mut-restart_without_record_max": (["m3.py"], ["--heights", "4", "--steps", "6", "--no-loss",
                                                      "--mut", "restart_without_record_max"], "violation"),
    # M4: fork choice and demotion on node views
    "m4-forkchoice": (["m4.py"], [], "none"),
    "m4-mut-no_finality_refusal": (["m4.py"], ["--mut", "no_finality_refusal"], "violation"),
    "m4-mut-prefer_lower_height": (["m4.py"], ["--mut", "prefer_lower_height"], "violation"),
    "m4-mut-slot_flag_wins_always": (["m4.py"], ["--mut", "slot_flag_wins_always"], "violation"),
    "m4-mut-demote_with_child": (["m4.py"], ["--mut", "demote_with_child"], "violation"),
    "m4-mut-demote_below_final": (["m4.py"], ["--mut", "demote_below_final"], "violation"),
    "m4-mut-no_demotion": (["m4.py"], ["--mut", "no_demotion"], "violation"),
    # M5: stall, pause and recovery
    "m5-stall-walks": (["m5.py"], ["--walks", "20000"], "none"),
    "m5-recovery": (["m5.py"], ["--recovery"], "none"),
    "m5-mut-pause_ignores_kind": (["m5.py"], ["--mut", "pause_ignores_kind"], "violation"),
    "m5-mut-counter_not_reset": (["m5.py"], ["--recovery", "--mut", "counter_not_reset"], "violation"),
    "m5-mut-counts_kept": (["m5.py"], ["--recovery", "--mut", "counts_kept"], "violation"),
    "m5-mut-finalized_lowered": (["m5.py"], ["--recovery", "--mut", "finalized_lowered"], "violation"),
    "redundancy-cond1": (["redundancy.py"], [], "result"),
    # the expiry scenario
    "expiry-sticky": (["expiry.py"], [], "result"),
}


NO_OUT = ('expiry.py', 'redundancy.py')


def one(name):
    script, args, expect = SUITE[name]
    out = os.path.join(RUNS, name + ".json")
    t0 = time.time()
    cmd = ["nice", "-n", "19", sys.executable, os.path.join(HERE, script[0])] + args
    if script[0] not in NO_OUT:
        cmd += ["--out", out]
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=HERE,
                       env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    if script[0] in NO_OUT:
        open(out, "w").write(p.stdout)
        res = {"outcome": "ok" if p.returncode == 0 else "FAILED"}
    else:
        data = json.load(open(out))
        found = data.get("violation") is not None
        if expect == "open":     # a mutation no search here has caught; documented, not a failure
            outcome = "caught" if found else "not caught within the bounds (documented)"
        else:
            outcome = "ok" if (found == (expect == "violation")) else "UNEXPECTED"
        res = {"outcome": outcome,
               "violation": (data["violation"] or {}).get("invariant") if found else None,
               "states": data.get("states"), "walks": data.get("walks")}
    res.update({"run": name, "expected": expect, "seconds": round(time.time() - t0, 1), "exit": p.returncode})
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args()
    os.makedirs(RUNS, exist_ok=True)
    names = a.only or list(SUITE)
    with ThreadPoolExecutor(a.workers) as ex:
        results = []
        for r in ex.map(one, names):
            print(json.dumps(r, sort_keys=True), flush=True)
            results.append(r)
    path = os.path.join(RUNS, "summary.json")
    if a.only and os.path.exists(path):          # a partial run replaces its own rows in the summary
        old = {r["run"]: r for r in json.load(open(path))["results"]}
        old.update({r["run"]: r for r in results})
        results = [old[n] for n in SUITE if n in old]
    summary = {"python": sys.version.split()[0], "results": results}
    json.dump(summary, open(path, "w"), indent=1, sort_keys=True)
    bad = [r for r in results if r["outcome"] in ("UNEXPECTED", "FAILED")]
    print("all runs as expected" if not bad else "UNEXPECTED: " + ", ".join(r["run"] for r in bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
