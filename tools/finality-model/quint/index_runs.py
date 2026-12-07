"""Write runs/quint/INDEX.md: one row per run record (tool versions, bounds, duration, outcome).

    python3 -I index_runs.py
"""
import glob
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
RUNS = os.path.normpath(os.path.join(HERE, "..", "runs", "quint"))


def main():
    rows = []
    for f in sorted(glob.glob(os.path.join(RUNS, "*", "record.json"))):
        r = json.load(open(f))
        p = r["params"]
        bounds = " ".join("%s=%s" % (k, p[k]) for k in ("N", "NH", "R", "NREG", "NB", "H", "D", "S", "B", "BRANCH", "BBS", "K", "M", "ABSTRACT", "MODE", "G", "ALERT", "PAUSE", "LIM", "RMAX", "RET", "Q", "MAJ", "REQFIN", "REC", "BE", "SMAX", "EP", "SYNC", "WAIT") if k in p)
        eng = r.get("engine", "apalache")
        if eng == "sim":
            how = "simulation, %s samples, seed %s, %s steps" % (r.get("samples"), r.get("seed"), r["step_bound"])
        else:
            if eng == "tlc":
                st = r.get("tlc_states")
                how = "TLC (temporal property)%s" % ((", %s distinct states" % format(st["distinct"], ",")) if st else "")
            else:
                how = "Apalache%s, length %s" % (" (temporal mode)" if r.get("temporal") else "", r["step_bound"])
        outcome = r["outcome"]
        if outcome == "pass" and eng == "sim":
            outcome = "no violation in the samples (not a proof)"
        elif outcome == "timeout" and eng == "sim":
            outcome = "time limit reached without a violation (not a proof)"
        elif outcome == "stopped":
            outcome = ("stopped before its end (%s); no verdict" % r.get("stop_reason", "")) if eng == "tlc" else \
                "stopped before its end (%s); lengths up to %s fully checked, no violation" % (r.get("stop_reason", ""), r["checked_to_step"])
        elif outcome == "timeout" and eng == "tlc":
            outcome = "time limit reached; no verdict"
        elif outcome == "timeout":
            outcome = "time limit reached; lengths up to %s fully checked, no violation" % r["checked_to_step"]
        rows.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            r["id"], r["model"], r["mutation"], bounds, (("temporal " + r["temporal"]) if r.get("temporal") else ", ".join(r["invariants"])), how,
            "%.0f s" % r["seconds"], outcome, "yes" if r["as_expected"] else "NO (expected %s)" % r["expected"]))
    head = ("# Quint run records\n\nTools: quint %s, Apalache %s, %s. One directory per run holds `record.json` (command, bounds, "
            "duration, outcome, checksums of the model files), `run.log`, and for a violation `violation.itf.json.gz` "
            "(the whole trace), `violation.txt` and `witness.json` (the final block table).\n\n"
            "| run | model | mutation | bounds | checked | method | duration | outcome | as expected |\n"
            "|---|---|---|---|---|---|---|---|---|\n") % (
        json.load(open(f))["tools"]["quint"], json.load(open(f))["tools"]["apalache"], json.load(open(f))["tools"]["java"]) if rows else ""
    open(os.path.join(RUNS, "INDEX.md"), "w").write(head + "\n".join(rows) + "\n")
    print(len(rows), "records")


if __name__ == "__main__":
    main()
