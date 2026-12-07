"""Writes runs/SUMMARY.txt from the run records in runs/.   python3 summary.py [RUNS_DIR]"""
import glob
import json
import os
import sys

here = os.path.dirname(os.path.abspath(__file__))
runs = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "runs")
KEYS = ("fin", "mhp", "pv", "pc", "dg")
HEAD = "finalized, prevoted height, own prevote, own precommit, vote counts"
out = ["Calibration against the vendored Lisk BFT module 0.3.4 (real dependencies)", ""]
out.append("Differences per set (blocks that differ in: %s)" % HEAD)
out.append("%-9s %-10s %7s %9s %9s %9s  %s  %s" % ("set", "mode", "chains", "generated", "compared", "rejected", "differences", "commit"))
muts = []
profiles = []
for f in sorted(glob.glob(os.path.join(runs, "calibration-*.json"))):
    r = json.load(open(f))
    if r.get("reference_mutation"):
        muts.append(r)
        continue
    rej = sum(s["rejected_by_lisk"] for s in r["summary"].values())
    profiles.append(r)
    gen = r.get("blocks_generated", r["blocks"])   # records before the rejection counts: compared blocks only
    out.append("%-9s %-10s %7d %9d %9d %9d  %s  %s" % (r["set"], r["mode"], r["chains"], gen, r["blocks"], rej,
               "/".join(str(r["total_diff"][k]) for k in KEYS), r["tools"]["tool_commit"][:8]))
out.append("")
out.append("Blocks per profile, compared and generated (a chain the module refuses is compared up to the block before the refused one;")
out.append("'declared' = the profile is declared expected to reject, a refusal in any other profile or no refusal in a declared one fails the run)")
out.append("%-9s %-10s %-20s %6s %9s %9s %8s %-9s %s" % ("set", "mode", "profile", "chains", "generated", "compared", "rejected", "at height", "refusals"))
for r in profiles:
    for k, s in r["summary"].items():
        if "blocks_generated" not in s:
            continue
        rej = s["chains_rejected"]
        out.append("%-9s %-10s %-20s %6d %9d %9d %8d %-9s %s" % (
            r["set"], r["mode"], k, s["chains"], s["blocks_generated"], s["blocks_compared"], rej,
            "%d-%d" % (s["rejection_height_min"], s["rejection_height_max"]) if rej else "-",
            "declared" if s["chains_expected_to_reject"] else ("UNDECLARED" if rej else "none")))
out.append("")
out.append("Blocks per profile held by the sticky rule (the prevoted height older than the reach), main set, lisk_mhp:")
f = os.path.join(runs, "calibration-main-lisk_mhp.json")
if os.path.exists(f):
    r = json.load(open(f))
    for k, s in r["summary"].items():
        out.append("  %-12s chains %4d blocks %7d sticky %6d" % (k, s["chains"], s["blocks"], s["blocks_with_sticky_prevoted_height"]))
out.append("")
out.append("Check of the check: the reference with one of its own mutations switched on, over the first 60 chains of the set")
out.append("(differing blocks: %s)" % HEAD)
for r in sorted(muts, key=lambda r: (r["reference_mutation"][0], r["set"])):
    out.append("  %-26s %-8s %s%s" % (r["reference_mutation"][0], r["set"], "/".join(str(r["total_diff"][k]) for k in KEYS),
               "   <- no difference: not reachable on chains the module accepts" if not any(r["total_diff"].values()) else ""))
f = os.path.join(runs, "verdicts.json")
if os.path.exists(f):
    v = json.load(open(f))
    out += ["", "Verdicts on plain values (verdicts.py)",
            "  contradiction predicate: %(ordered_pairs)d ordered pairs of %(headers)d headers, %(differences)d differences" % v["pairs"],
            "  fork choice: %(different_chain_cases)d cases, %(different_chain_differences)d differences; tie break %(tie_break_cases)d cases, %(tie_break_differences)d differences, %(tie_break_differences_with_last_slot_earlier)d with the last block in an earlier slot" % v["fork"]]
    s = v["streams"]
    out.append("  streams: %d headers in %d streams; rule 2 %d, rule 3 %d, contradicting %d; module: wrong prevoted height %d, contradicting %d; "
               "with 3n-1 headers cached the module and rule 2 agree on %d of %d headers (%d of them with rule 2 violated); headers with rule 2 violated before the cache is full (the module does not check): %d; unexplained %d" % (
                   s["headers"], s["streams"], s["ref_rule2"], s["ref_rule3"], s["ref_contradicting"], s["lisk_mhp_rejects"], s["lisk_contradicting"],
                   s["mhp_agree_at_full_cache"], s["headers_at_full_cache"], s["mhp_rule2_headers_at_full_cache"], s["explained_cache_not_full"], s["unexplained"]))
    out.append("  rule 3 headers the module accepted: %d" % s["rule3_not_seen_by_lisk"])
    out.append("  compliance (reward rule) against rule 3: " + "; ".join("%s: %d" % kv for kv in sorted(s["compliance"].items())))
    out.append("  parameters: " + "; ".join("%d seats T=%d/%d reach=%d/%d %s" % (p["seats"], p["ref_threshold"], p["lisk_prevote_threshold"], p["ref_reach"], p["lisk_processing_threshold"], "ok" if p["match"] else "DIFFERENT") for p in v["params"]))
    out.append("  standby validator: %s" % v["standby"])
f = os.path.join(runs, "figures.json")
if os.path.exists(f):
    g = json.load(open(f))
    out += ["", "Published figures, %d runs per row" % g["runs_per_figure"]]
    for row in g["rows"]:
        out.append("  %s: best case ref %d, module %d; first block of a round ref %.1f (se %.1f), module %.1f; all blocks ref %.1f, module %.1f; identical finalized sequences %s" % (
            row["label"], row["best_case_ref"], row["best_case_lisk"], row["first_block_of_round_ref"]["mean"], row["first_block_of_round_ref"]["std_error"],
            row["first_block_of_round_lisk"]["mean"], row["all_blocks_ref"]["mean"], row["all_blocks_lisk"]["mean"], row["identical_finalized_sequences_on_all_runs"]))
text = "\n".join(out) + "\n"
open(os.path.join(runs, "SUMMARY.txt"), "w").write(text)
print(text)
