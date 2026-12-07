"""Run one Quint model-checking job with Apalache and write its run record.

    python3 run_quint.py --id m1-n4-base --model m1 --params N=4 NB=1 H=8 B=11 BRANCH=2 BBS=2 \
        POLICY_ALL=false RULE3=true W=11 --mut none --invariants inv1 inv2 inv3 inv4 sane \
        --steps 10 --timeout 86400 --expect pass

Writes runs/quint/<id>/ : instance.qnt (the wrapper that fixes the constants), record.json, run.log
(the tool output, shortened if very long) and, when a violation is found, violation.itf.json (the
counterexample in the Informal Trace Format, from Apalache's own output) and violation.txt (the
trace as quint prints it). The record states the tool versions, the bounds, the command, the
duration and the outcome. It is the only writer of those files.

Outcome values:  pass (no violation up to the step bound), violation (counterexample archived),
deadlock (no step is enabled, i.e. the block table B is smaller than the step bound plus one: not a result),
timeout (the time limit ended the run; `checked_to_step` is the last length fully checked), error,
stopped (the run was ended before its end by a signal sent to this runner, or its record was written by
`--record-stopped` for a run that was ended earlier; `checked_to_step` is the last length fully checked,
`stop_reason` says why; a stopped run is never "as expected" and is never a result).
A run is "as expected" when the outcome equals --expect (pass, violation, or witness = violation).

A run stopped on purpose: send SIGTERM or SIGINT to this runner by its recorded process id (not to the
tool). The runner ends the tool's process group, which it started itself, and writes the record with
outcome "stopped"; the reason is the first line of `stop-reason.txt` in the run directory when that
file exists, else "signal". A run that was ended without this record (an earlier build) gets its record
afterwards with `--record-stopped` (see below); such a record states that the log was not kept.
"""
import argparse
import datetime
import getpass
import gzip
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
RUNS = os.environ.get("FINALITY_RUNS_DIR") or os.path.normpath(os.path.join(HERE, "..", "runs", "quint"))


def sh(cmd, **kw):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **kw).stdout.strip()


def versions():
    v = {"quint": sh(["quint", "--version"]), "apalache": sh(["apalache-mc", "version"]).splitlines()[-1],
         "java": [l for l in sh(["java", "-version"]).splitlines() if "version" in l and "Picked up" not in l][0]}
    return v


def clean(text):
    """Replace host paths and the account name in tool output before it is archived."""
    repo = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
    for a, b in ((repo, "<repo>"), (os.path.expanduser("~"), "<home>")):
        text = text.replace(a, b)
    text = re.sub(r"/(?:home|tmp|mnt)/[^\s\"',;)]*", "<path>", text)
    user = os.environ.get("USER") or getpass.getuser()
    return re.sub(r"\b%s\b" % re.escape(user), "host", text) if user else text


def model_files(model, base=None):
    """The model file and every file it imports, transitively (`from "./name"`), as a sorted list of file names.
    The record of a run hashes all of them, so that a wrapper's record also pins the file that holds the rules."""
    base = base or HERE
    seen, todo = set(), [model + ".qnt"]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        with open(os.path.join(base, name)) as f:
            text = f.read()
        for m in re.finditer(r'^\s*import\b[^\n]*\bfrom\s+"\./([A-Za-z0-9_]+)"', text, re.M):
            todo.append(m.group(1) + ".qnt")
    return sorted(seen)


def itf_val(x):
    if isinstance(x, dict):
        if "#bigint" in x:
            return int(x["#bigint"])
        if "#map" in x:
            return {itf_val(k): itf_val(v) for k, v in x["#map"]}
        if "#set" in x:
            return sorted(itf_val(v) for v in x["#set"])
        return {k: itf_val(v) for k, v in x.items()}
    if isinstance(x, list):
        return [itf_val(v) for v in x]
    return x


def summarise(trace):
    """The last state of a counterexample as a table of its blocks (the full trace is archived beside it)."""
    states = [{k.split("::")[-1]: itf_val(v) for k, v in s.items() if k != "#meta"} for s in trace["states"]]
    st = states[-1]
    if "alive" not in st:
        # a model without a block table (M3, M4, M5): the last state as it is, and the whole sequence of states
        return {"states_in_trace": len(states), "final_state": st, "states": states}
    blocks = []
    for b in range(st.get("cnt", 0)):
        if not st["alive"][b]:
            continue
        row = {"block": b, "parent": st["par"][b], "height": st["hgt"][b], "producer": st["prod"][b],
               "slot": st["slotOf"][b], "mhpf": st["mhpfOf"][b], "finalized_after": st["finF"][b]}
        if "seatsF" in st:
            n = len(st["seatsF"]) // len(st["alive"])
            row["seats"] = [st["seatsF"][b * n + i] for i in range(n)]
            row["sequence"] = st["seqF"][b]
            row["round"] = st["rndOf"][b]
            if st["pEF"][b] >= 0:
                row["pending"] = {"election_height": st["pEF"][b], "leaving": st["pL1F"][b], "entering": st["pN1F"][b]}
        blocks.append(row)
    keys = [k for k in ("byz", "slot", "rnd", "guiltyS", "bAgree", "bI3", "b6", "b6h") if k in st]
    return {"states_in_trace": len(states), "final_state": {k: st[k] for k in keys}, "blocks": blocks}


def render(v):
    return v if v in ("true", "false") or re.fullmatch(r"-?\d+", v) else '"%s"' % v


def record_stopped(a):
    """The record of a run that was ended on purpose before it finished, written for a run that left none."""
    if not a.stop_reason:
        sys.exit("--record-stopped needs --stop-reason")
    out = os.path.join(RUNS, a.id)
    if os.path.exists(os.path.join(out, "record.json")):
        sys.exit("a record exists for " + a.id)
    os.makedirs(out, exist_ok=True)
    params = dict(p.split("=", 1) for p in a.params)
    params["MUT"] = a.mut
    rec = {
        "id": a.id, "model": a.model, "mutation": a.mut, "params": params, "invariants": a.invariants,
        "step_bound": a.steps, "command": None, "cwd": os.path.relpath(out, os.path.join(HERE, "..", "..")),
        "tools": versions(), "host": {"cpus": os.cpu_count(), "xmx": a.xmx},
        "started_utc": None, "seconds": round(a.stop_seconds, 1), "timeout_s": a.timeout,
        "outcome": "stopped", "checked_to_step": a.stop_checked, "engine": a.engine,
        "samples": a.samples if a.engine == "sim" else None, "seed": a.seed if a.engine == "sim" else None,
        "expected": a.expect, "as_expected": False, "note": a.note,
        "stop_reason": a.stop_reason, "stop_signal": None,
        "record_written_after_the_run": True,
        "log_kept": False,
        "model_sha256": None,
    }
    json.dump(rec, open(os.path.join(out, "record.json"), "w"), indent=1, sort_keys=True)
    open(os.path.join(out, "record.json"), "a").write("\n")
    print(json.dumps({k: rec[k] for k in ("id", "outcome", "expected", "as_expected", "seconds", "checked_to_step")}))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--id", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--params", nargs="*", default=[])
    ap.add_argument("--mut", default="none")
    ap.add_argument("--invariants", nargs="+", default=[])
    ap.add_argument("--temporal", default="",
                    help="temporal property names (Apalache's temporal mode, `quint verify --temporal`); the tool asks "
                         "once whether to proceed with Apalache's experimental support, and the runner answers yes; "
                         "weak fairness is written into the property (no `weakFair`: Apalache does not support it)")
    ap.add_argument("--steps", type=int, required=True)
    ap.add_argument("--timeout", type=int, default=86400)
    ap.add_argument("--expect", choices=["pass", "violation"], required=True)
    ap.add_argument("--note", default="")
    ap.add_argument("--xmx", default="6g")
    ap.add_argument("--engine", choices=["apalache", "sim", "tlc"], default="apalache",
                    help="sim: random simulation with the TypeScript evaluator (witnesses only, never a proof); "
                         "tlc: the TLC model checker bundled in the Apalache jar (`quint verify --backend tlc`), "
                         "explicit-state over the whole reachable graph, native weak fairness, for temporal properties")
    ap.add_argument("--samples", type=int, default=1000)
    ap.add_argument("--seed", default="0x1f2e3d")
    ap.add_argument("--record-stopped", action="store_true",
                    help="write the record of a run that was ended earlier without one (no tool is run); needs "
                         "--stop-reason, --stop-seconds and --stop-checked")
    ap.add_argument("--stop-reason", default="")
    ap.add_argument("--stop-seconds", type=float, default=0.0)
    ap.add_argument("--stop-checked", type=int, default=0, help="the last length fully checked before the run was ended")
    a = ap.parse_args(argv)
    if a.record_stopped:
        return record_stopped(a)
    if not a.invariants and not a.temporal:
        sys.exit("give --invariants or --temporal")

    out = os.path.join(RUNS, a.id)
    os.makedirs(out, exist_ok=True)
    params = dict(p.split("=", 1) for p in a.params)
    params["MUT"] = a.mut
    wrapper = ("module inst {\n  import %s(%s).* from \"../../../quint/%s\"\n}\n"
               % (a.model, ", ".join("%s = %s" % (k, render(v)) for k, v in sorted(params.items())), a.model))
    inst = os.path.join(out, "instance.qnt")
    open(inst, "w").write(wrapper)
    # one Apalache server per run (the default port is shared by every quint verify on the host, and a
    # run that ends shuts the shared server down under the others)
    port = 9000 + zlib.crc32(a.id.encode()) % 900
    if a.engine == "tlc":
        if not a.temporal:
            sys.exit("--engine tlc is for temporal properties (--temporal)")
        json.dump({"maxHeap": "-Xmx%s" % a.xmx.upper(), "workers": 3}, open(os.path.join(out, "tlc-config.json"), "w"))
        cmd = ["quint", "verify", "instance.qnt", "--main", "inst", "--temporal", a.temporal, "--backend", "tlc",
               "--tlc-config", "tlc-config.json", "--verbosity", "3", "--server-endpoint", "localhost:%d" % port]
    elif a.engine == "apalache":
        cmd = ["quint", "verify", "instance.qnt", "--main", "inst"] + \
              (["--temporal", a.temporal] if a.temporal else ["--invariants"] + a.invariants) + \
              ["--max-steps", str(a.steps), "--verbosity", "3", "--server-endpoint", "localhost:%d" % port]
    else:
        cmd = ["quint", "run", "instance.qnt", "--main", "inst", "--backend", "typescript", "--max-steps", str(a.steps),
               "--max-samples", str(a.samples), "--seed", a.seed, "--invariants"] + a.invariants + \
              ["--n-traces", "1", "--out-itf", "trace_{seq}.itf.json"]
    env = dict(os.environ, JVM_ARGS="-Xmx%s" % a.xmx)
    start = datetime.datetime.now(datetime.timezone.utc)
    t0 = time.time()
    raw = os.path.join(out, "tool-output.tmp")
    stopped = []

    def on_signal(signum, _frame):
        stopped.append(signum)
        raise KeyboardInterrupt

    old = {sg: signal.signal(sg, on_signal) for sg in (signal.SIGTERM, signal.SIGINT)}
    proc = None
    try:
        with open(raw, "w") as fo:
            # own session: the tool and everything it starts end together when this runner is told to stop
            proc = subprocess.Popen(["timeout", "--signal=TERM", str(a.timeout)] + cmd, cwd=out, env=env,
                                    stdin=subprocess.PIPE if (a.temporal and a.engine == "apalache") else None,
                                    stdout=fo, stderr=subprocess.STDOUT, text=True, start_new_session=True)
            if a.temporal and a.engine == "apalache":
                proc.stdin.write("y\n")      # the tool's one question about Apalache's experimental temporal mode
                proc.stdin.close()
            rc = proc.wait()
    except KeyboardInterrupt:
        rc = -1
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)       # proc.pid is the process group this runner started
                proc.wait(timeout=60)
            except Exception:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=60)
                except Exception:
                    pass
    except Exception as e:  # pragma: no cover
        rc = 1
        open(raw, "a").write(str(e))
    finally:
        for sg, h in old.items():
            signal.signal(sg, h)
    text = open(raw, errors="replace").read() if os.path.exists(raw) else ""
    if os.path.exists(raw):
        os.remove(raw)
    secs = time.time() - t0
    # a length is fully checked when the checker has gone on to pick the transition after that state
    picks = [int(x) for x in re.findall(r"Step (\d+): picking a transition", text)]
    checked = max(picks) if picks else 0
    if stopped:
        outcome = "stopped"           # ended on purpose before its end: not a result
    elif "reached a deadlock" in text or "Found a deadlock" in text:
        outcome = "deadlock"          # no step is enabled: the block table is too small for the step bound
    elif "[violation]" in text or "found a counterexample" in text:
        outcome = "violation"
    elif "[ok] No violation found" in text:
        outcome = "pass"              # for engine sim: no violation in the samples run (not a proof)
    elif rc == 124:
        outcome = "timeout"
    else:
        outcome = "error"
    rec = {
        "id": a.id, "model": a.model, "mutation": a.mut, "params": params, "invariants": a.invariants,
        "temporal": a.temporal or None,
        "step_bound": a.steps, "command": " ".join(cmd), "cwd": os.path.relpath(out, os.path.join(HERE, "..", "..")),
        "tools": versions(), "host": {"cpus": os.cpu_count(), "xmx": a.xmx},
        "started_utc": start.strftime("%Y-%m-%dT%H:%M:%SZ"), "seconds": round(secs, 1), "timeout_s": a.timeout,
        "outcome": outcome, "checked_to_step": checked if outcome != "pass" else a.steps,
        "tlc_states": (lambda m: {"generated": int(m.group(1)), "distinct": int(m.group(2))} if m else None)(re.search(r"(\d+) states generated, (\d+) distinct states found, 0 states left", text)) if a.engine == "tlc" else None,
        "engine": a.engine, "samples": a.samples if a.engine == "sim" else None,
        "seed": a.seed if a.engine == "sim" else None,
        "expected": a.expect, "as_expected": outcome == a.expect, "note": a.note,
        "model_sha256": {f: hashlib.sha256(open(os.path.join(HERE, f), "rb").read()).hexdigest()
                         for f in model_files(a.model)},
    }
    if outcome == "stopped":
        reason_file = os.path.join(out, "stop-reason.txt")
        reason = open(reason_file).read().strip().splitlines()[0] if os.path.exists(reason_file) and open(reason_file).read().strip() else "signal"
        rec["stop_reason"] = reason
        rec["stop_signal"] = signal.Signals(stopped[0]).name
        rec["as_expected"] = False
    m = re.findall(r"found an issue|Found an issue \((\d+)ms\)", text)
    if outcome == "violation":
        itf = None
        for root, _, files in os.walk(out):
            for f in files:
                if (f.startswith("violation") or f.startswith("trace_")) and f.endswith(".itf.json"):
                    p2 = os.path.join(root, f)
                    if itf is None or os.path.getmtime(p2) > os.path.getmtime(itf):
                        itf = p2
        if itf:
            data = clean(open(itf).read())
            with gzip.open(os.path.join(out, "violation.itf.json.gz"), "wt") as g:
                g.write(data)
            if os.path.basename(itf).startswith("trace_"):
                os.remove(itf)
            rec["counterexample"] = "violation.itf.json.gz"
            summ = summarise(json.loads(data))
            json.dump(summ, open(os.path.join(out, "witness.json"), "w"), indent=1, sort_keys=True)
            open(os.path.join(out, "witness.json"), "a").write("\n")
            rec["witness_summary"] = "witness.json"
        i = text.find("[State 0]")
        open(os.path.join(out, "violation.txt"), "w").write(clean(text[i:] if i >= 0 else text[-20000:])[:40000])
        rec["violation_trace_text"] = "violation.txt"
        viol = re.findall(r"violated invariants?:?\s*(.*)", text)
        names = [n for n in a.invariants if re.search(r"\b%s\b" % re.escape(n), text[text.find("[violation]") - 400:] if "[violation]" in text else "")]
        rec["violation_mentions"] = names
    log = text if len(text) < 60000 else text[:20000] + "\n... (shortened) ...\n" + text[-30000:]
    open(os.path.join(out, "run.log"), "w").write(clean(log))
    shutil.rmtree(os.path.join(out, "_apalache-out"), ignore_errors=True)
    shutil.rmtree(os.path.join(out, "tmp"), ignore_errors=True)
    json.dump(rec, open(os.path.join(out, "record.json"), "w"), indent=1, sort_keys=True)
    open(os.path.join(out, "record.json"), "a").write("\n")
    print(json.dumps({k: rec[k] for k in ("id", "outcome", "expected", "as_expected", "seconds", "checked_to_step")}))
    return 0 if rec["as_expected"] else 1


if __name__ == "__main__":
    sys.exit(main())
