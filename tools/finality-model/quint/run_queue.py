"""The ordered list of Quint/Apalache runs of build A, run one after the other, each under heavy at nice 19
(no build lock: CoS rule of 5 Nov 2026), smallest first. A run whose record.json exists is skipped.

    python3 run_queue.py [--deadline-utc 2026-11-05T12:00:00Z] [--only ID ...]

No new run is started after the deadline. Each entry is (id, model, params, mutation, invariants,
steps, timeout seconds, expected outcome, note). Bounds below the table's depth are recorded as
such in the note: a bound below the plan's is never a claim of the plan's coverage.
"""
import argparse
import datetime
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RUNS = os.path.normpath(os.path.join(HERE, "..", "runs", "quint"))

# The host's build lock file and the memory-capped launcher (the lock is held for each run).
BUILD_LOCK = os.environ.get("BUILD_LOCK", ".build.lock")
HEAVY = os.environ.get("HEAVY", os.path.expanduser("~/.local/bin/heavy"))

M1_P = "N=4 NB=1 BRANCH=2 BBS=2 POLICY_ALL=false RULE3=true W=11"
M2_P = "N=4 R=6 NB=0 BRANCH=2 BBS=1 K=1 M=1 JAIL=true POLICY_ALL=false RULE3=true W=11 ABSTRACT=true"

BASE = "inv1 inv2 inv3 inv4 sane"
Q = [
    # id, model, params, mutation, invariants, steps, timeout, expect, note
    # NOTE: the block table has one entry per step, so B = steps + 1 in every entry.
    ("m1-n4-wfinal", "m1", M1_P + " H=6 B=7", "none", "wFinal", 6, 3600, "violation",
     "reachability witness: a height above the anchor is finalized (negated coverage target)"),
    ("m1-n4-wfloor", "m1", M1_P + " H=7 B=9", "none", "wFloor", 8, 7200, "violation",
     "reachability witness: the own-prevote floor removes a precommit credit after a branch switch"),
    ("m1-n4-mut-threshold_floor", "m1", "N=4 NB=1 BRANCH=2 BBS=1 POLICY_ALL=false RULE3=true W=11 H=4 B=11",
     "threshold_floor", "inv1", 10, 7200, "violation", "depth 4 (below the table's 8): the witness needs two short finalizations"),
    ("m1-n4-mut-no_presign_check", "m1", "N=4 NB=1 BRANCH=2 BBS=1 POLICY_ALL=false RULE3=true W=11 H=4 B=9",
     "no_presign_check", "inv3", 8, 7200, "violation", "honest contradiction without the pre-signing check"),
    ("m1-n4-mut-honest_ignores_record", "m1", "N=4 NB=1 BRANCH=2 BBS=1 POLICY_ALL=false RULE3=true W=11 H=4 B=9",
     "honest_ignores_record", "inv3", 8, 7200, "violation", "honest contradiction when the record is ignored"),
    ("m1-n4-base-s8", "m1", M1_P + " H=8 B=9", "none", BASE, 8, 21600, "pass",
     "M1 at the table's n=4, depth 8, branching 2, f=1; length 8 (the table's 10 = depth + 2 reverts is run separately)"),
    ("m2a-n4-base-s9", "m2", M2_P + " H=8 B=10", "none", "inv6 inv6h inv4 pendOk sane", 9, 21600, "pass",
     "M2 in the abstract mode (environment finality) at n=4: I-6 both readings, I-4, pending-change shape"),
    ("m2a-n4-wjail", "m2", M2_P + " H=6 B=7", "none", "wJail", 6, 7200, "violation",
     "reachability witness: a seated validator is jailed"),
    ("m2a-n4-wpend", "m2", M2_P + " H=7 B=9", "none", "wEffect", 8, 7200, "violation",
     "reachability witness: a change takes effect"),
    ("m2a-n4-mut-two_seats", "m2", M2_P + " H=7 B=11", "two_seats", "inv6", 10, 7200, "violation",
     "two seats per change: I-6 fails"),
    ("m2a-n4-mut-no_gate", "m2", M2_P + " H=7 B=11", "no_gate", "inv6", 10, 7200, "violation",
     "change without the gate: I-6 fails"),
    ("m2a-n4-mut-effect_before_final", "m2", M2_P + " H=9 B=13", "effect_before_final", "inv6", 12, 21600, "violation",
     "effect before the election block is final: I-6 fails"),
    ("m1-n4-base-s10", "m1", M1_P + " H=8 B=11", "none", BASE, 10, 86400, "pass",
     "the table's n=4 bound: depth 8, length 10 = depth + 2 reverts"),
]


# A ladder of small instances far below the table's bounds: each finishes in minutes, so every row
# of the toolchain (typecheck, solver, record, archived trace) is exercised end to end, and the time
# per size is measured for the planning of the table's runs. A result here says nothing about the
# table's bounds.
M1_S = "N=4 NB=1 BRANCH=2 BBS=1 POLICY_ALL=false RULE3=true W=11"
M2_S = "N=4 R=6 NB=0 BRANCH=2 BBS=1 K=1 M=1 JAIL=true POLICY_ALL=false RULE3=true W=11 ABSTRACT=true"
LADDER = [
    ("m1-n4-wfork", "m1", M1_S + " H=2 B=4", "none", "wFork", 3, 1800, "violation",
     "ladder: a fork (a block with two children) is reachable"),
    ("m1-n4-ladder-h3", "m1", M1_S + " H=3 B=6", "none", BASE, 5, 3600, "pass",
     "ladder: depth 3, length 5; no finalization fits at this depth (the tally runs, the invariants hold)"),
    ("m2a-n4-wjail-ladder", "m2", M2_S + " H=3 B=4", "none", "wJail", 3, 1800, "violation",
     "ladder: a seated validator is jailed (abstract mode)"),
    ("m1-n4-ladder-h4", "m1", M1_S + " H=4 B=7", "none", BASE, 6, 3600, "pass",
     "ladder: depth 4, length 6"),
    ("m2a-n4-ladder-h3", "m2", M2_S + " H=3 B=6", "none", "inv6 inv6h inv4 pendOk sane", 5, 3600, "pass",
     "ladder: depth 3, length 5 (abstract mode)"),
    ("m1-n4-mut-no_presign_check-h3", "m1", M1_S + " H=3 B=8", "no_presign_check", "inv3", 7, 3600, "violation",
     "honest contradiction without the pre-signing check, at depth 3"),
    ("m1-n4-mut-honest_ignores_record-h3", "m1", M1_S + " H=3 B=8", "honest_ignores_record", "inv3", 7, 3600, "violation",
     "honest contradiction when the record is ignored, at depth 3"),
    ("m1-n4-ladder-h5", "m1", M1_S + " H=5 B=8", "none", BASE, 7, 7200, "pass",
     "ladder: depth 5, length 7"),
]


# Random simulation (quint run, TypeScript evaluator) at the table's sizes and beyond. A trace found
# here is an execution of the model, so it is an archived reachable witness (a mutant's failure, a
# coverage target); a simulation that finds nothing proves nothing and is recorded as such. Each
# entry: id, model, params, mutation, invariants, steps, samples, timeout, expected outcome, note.
M1_R = "N=4 NB=1 BRANCH=2 BBS=1 POLICY_ALL=false RULE3=true W=11 H=12 B=33"
M1_R3 = "N=4 NB=1 BRANCH=2 BBS=1 POLICY_ALL=false RULE3=false W=11 H=12 B=33"
M2_T = "N=4 R=6 NB=0 BRANCH=2 BBS=1 K=1 M=1 JAIL=true POLICY_ALL=true RULE3=true W=11 H=14 B=36"
SIM = [
    ("sim-m1-n4-wfinal", "m1", M1_R, "none", "wFinal", 32, 20000, 900, "violation", "coverage: a finalization"),
    ("sim-m1-n4-wfinal2", "m1", M1_R, "none", "wFinal2", 32, 20000, 900, "violation", "coverage: the finalized height reaches 2 on a chain"),
    ("sim-m1-n4-wfloor", "m1", M1_R, "none", "wFloor", 32, 20000, 900, "violation", "coverage: the own-prevote floor removes a precommit credit"),
    ("sim-m1-n4-base", "m1", M1_R, "none", BASE, 32, 3000, 1800, "pass", "no violation found in the samples (not a proof)"),
    ("sim-m1-n4-mut-threshold_floor", "m1", M1_R, "threshold_floor", "inv1", 32, 20000, 900, "violation", "agreement fails"),
    ("sim-m1-n4-mut-precommit_after_prevote", "m1", M1_R, "precommit_after_prevote", "inv1", 32, 60000, 1800, "violation", "agreement fails"),
    ("sim-m1-n4-mut-no_own_prevote_floor", "m1", M1_R, "no_own_prevote_floor", "inv1", 32, 60000, 1800, "violation", "agreement fails with a branch-switching validator"),
    ("sim-m1-n4-mut-no_mhpf_lower_bound", "m1", M1_R, "no_mhpf_lower_bound", "inv1", 32, 60000, 1800, "violation", "plan: I-1; no search of the Python models caught it"),
    ("sim-m1-n4-mut-no_ownlatest_floor", "m1", M1_R3, "no_ownlatest_floor", "inv1", 32, 60000, 1800, "violation", "plan: both ownLatest+1 and maxPrevoted+1 removed, validity rule 3 not enforced"),
    ("sim-m1-n4-mut-predicate_no_cond2", "m1", M1_R, "predicate_no_cond2", "inv2", 32, 60000, 1800, "violation", "accountability fails"),
    ("sim-m1-n4-mut-predicate_no_cond3", "m1", M1_R, "predicate_no_cond3", "inv2", 32, 60000, 1800, "violation", "plan: I-2; no search of the Python models caught it"),
    ("sim-m1-n4-mut-predicate_no_cond1", "m1", M1_R, "predicate_no_cond1", "inv2", 32, 60000, 1800, "pass", "expected equivalent: condition 1 is covered by condition 2 for every valid pair"),
    ("sim-m1-n4-mut-no_presign_check", "m1", M1_R, "no_presign_check", "inv3", 32, 20000, 900, "violation", "honest contradiction"),
    ("sim-m1-n4-mut-honest_ignores_record", "m1", M1_R, "honest_ignores_record", "inv3", 32, 20000, 900, "violation", "honest contradiction"),
    ("sim-m1-n4-mut-mhp_unvalidated", "m1", M1_R, "mhp_unvalidated", "inv1", 32, 20000, 900, "pass", "expected equivalent for I-1: the tally reads no MHP"),
    ("sim-m2-n4-base-abstract", "m2", M2_T + " ABSTRACT=true", "none", "inv6 inv6h inv4 pendOk sane", 35, 4000, 1800, "pass", "no violation found in the samples (not a proof)"),
    ("sim-m2-n4-base-tally", "m2", M2_T + " ABSTRACT=false", "none", "inv1 inv6 inv6h inv4 pendOk sane", 35, 1500, 1800, "pass", "no violation found in the samples (not a proof); NB=0"),
    ("sim-m2-n4-mut-no_gate", "m2", M2_T + " ABSTRACT=true", "no_gate", "inv6", 35, 20000, 900, "violation", "I-6 fails"),
    ("sim-m2-n4-mut-two_seats", "m2", M2_T + " ABSTRACT=true", "two_seats", "inv6", 35, 20000, 900, "violation", "I-6 fails"),
    ("sim-m2-n4-mut-effect_before_final", "m2", M2_T + " ABSTRACT=true", "effect_before_final", "inv6", 35, 20000, 900, "violation", "I-6 fails"),
    ("sim-m2-n4-wjail", "m2", M2_T + " ABSTRACT=true", "none", "wJail", 35, 20000, 900, "violation", "coverage: a jailed seated validator"),
    ("sim-m2-n4-weffect", "m2", M2_T + " ABSTRACT=true", "none", "wEffect", 35, 20000, 900, "violation", "coverage: a change takes effect"),
    ("sim-m2-n4-wpendacross", "m2", M2_T + " ABSTRACT=true", "none", "wPendAcross", 35, 20000, 900, "violation", "coverage: a pending change survives a round start"),
    ("sim-m2-n4-wbranch", "m2", M2_T + " ABSTRACT=true", "none", "wBranch", 35, 60000, 1800, "violation", "coverage: one election block, the change takes effect in different rounds on two chains"),
    ("sim-m2-n4-wcrossfin-tally", "m2", M2_T + " ABSTRACT=false", "none", "wCrossFin", 35, 20000, 1800, "violation", "coverage: a finalization before a change and another after it (with the tally)"),
]


# Build B: the lists of the models M3 to M5 (kind "apalache": id, model, params, mutation, invariants, steps,
# timeout, expected, note; kind "sim": id, model, params, mutation, invariants, steps, samples, timeout,
# expected, note). The lists live in queue_b.py so that this file keeps its shape.
from queue_b import EXTRA  # noqa: E402
from queue_f import EXTRA as _EXTRA_F  # noqa: E402
from queue_g import EXTRA as _EXTRA_G  # noqa: E402

EXTRA.update(_EXTRA_F)
EXTRA.update(_EXTRA_G)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--deadline-utc", default=None)
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--skip", nargs="*", default=[])
    ap.add_argument("--set", default="table", choices=["table", "ladder", "sim"] + sorted(EXTRA))
    ap.add_argument("--cap", type=int, default=0, help="upper limit of a run's time in seconds (0 = the list's own limit)")
    ap.add_argument("--suffix", default="", help="appended to every run id (a rerun keeps the earlier records)")
    a = ap.parse_args(argv)
    dl = datetime.datetime.strptime(a.deadline_utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc) \
        if a.deadline_utc else None
    if a.set in EXTRA:
        kind, lst = EXTRA[a.set]
        entries = [(r, m, p, mu, iv, st, tm, ex, nt, None) for (r, m, p, mu, iv, st, tm, ex, nt) in lst] if kind == "apalache" else \
            [(r, m, p, mu, iv, st, tm, ex, nt, sm) for (r, m, p, mu, iv, st, sm, tm, ex, nt) in lst]
    else:
        entries = [(r, m, p, mu, iv, st, tm, ex, nt, None) for (r, m, p, mu, iv, st, tm, ex, nt) in (LADDER if a.set == "ladder" else Q)] if a.set != "sim" else \
            [(r, m, p, mu, iv, st, tm, ex, nt, sm) for (r, m, p, mu, iv, st, sm, tm, ex, nt) in SIM]
    for (rid0, model, params, mut, invs, steps, tmo, expect, note, samples) in entries:
        rid = rid0 + a.suffix
        if a.only and rid0 not in a.only and rid not in a.only:
            continue
        if rid in a.skip:
            print("skip (running elsewhere):", rid, flush=True)
            continue
        rec_path = os.path.join(RUNS, rid, "record.json")
        if os.path.exists(rec_path) and json.load(open(rec_path)).get("outcome") != "stopped":
            print("skip (record exists):", rid, flush=True)
            continue
        if dl and datetime.datetime.now(datetime.timezone.utc) > dl:
            print("deadline passed, not started:", rid, flush=True)
            continue
        # CoS rule of 5 Nov 2026: the build lock is for cargo builds and tests only; a model run goes under
        # heavy (memory cap) at nice 19 without the lock, at most two campaigns at once on this host.
        cmd = ["nice", "-n", "19", "env", "HEAVY_MEM=10G", "LANE_DEV1=1",
               HEAVY, "python3", os.path.join(HERE, "run_quint.py"),
               "--id", rid, "--model", model, "--params"] + params.split() + \
              ["--mut", mut] + (["--temporal", invs[len("temporal:"):]] if invs.startswith("temporal:") else
                                (["--engine", "tlc", "--temporal", invs[len("tlc:"):]] if invs.startswith("tlc:") else ["--invariants"] + invs.split())) + \
              ["--steps", str(steps), "--timeout", str(min(tmo, a.cap) if a.cap else tmo), "--expect", expect, "--note", note] + \
              ([] if samples is None else ["--engine", "sim", "--samples", str(samples)])
        print("start", rid, datetime.datetime.now(datetime.timezone.utc).strftime("%H:%M:%SZ"), flush=True)
        proc = subprocess.Popen(cmd)
        pid_dir = os.environ.get("FINALITY_PID_DIR")
        if pid_dir:
            # the process id of the job itself (the command chain ends in an exec), one file per run
            open(os.path.join(pid_dir, rid + ".pid"), "w").write("%d\n" % proc.pid)
        r = subprocess.CompletedProcess(cmd, proc.wait())
        print("end", rid, "exit", r.returncode, datetime.datetime.now(datetime.timezone.utc).strftime("%H:%M:%SZ"), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
