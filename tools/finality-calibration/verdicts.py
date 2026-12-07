"""Verdict agreement between finality-ref and the vendored Lisk BFT module, on plain values.

    python3 verdicts.py [--out DIR]

Four checks, each over well-formed abstract values (heights and counts; no key, signature or byte string):
  pairs    the contradiction predicate on every ordered pair of distinct headers of one producer on a grid
  fork     the fork-choice comparison (larger prevoted height, then greater height) and the tie break
  streams  header verdicts over generated streams: the prevoted-height rule and the contradiction with the
           producer's latest header, against rules 2 and 3 and the evidence predicate of finality-ref
  params   threshold, reach and window constants of the module against finality-ref's parameters
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "finality-ref"))
sys.dont_write_bytecode = True

from finality_ref.evidence import HV, contradicting  # noqa: E402
from finality_ref.forkchoice import TipView, prefer  # noqa: E402
from finality_ref.params import scaled, threshold  # noqa: E402
from finality_ref.rng import Rng  # noqa: E402
from finality_ref.tally import Tally  # noqa: E402
from finality_ref.validity import ENFORCED, header_validity  # noqa: E402


def node(req):
    r = subprocess.run(["nice", "-n", "10", "node", os.path.join(HERE, "run_verdicts.js")], input=json.dumps(req),
                       capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


def check_pairs(maxh=8, maxp=8):
    hs = [(h, f, m) for h in range(1, maxh + 1) for f in range(h) for m in range(maxp + 1)]
    pairs = [(a, b) for a in hs for b in hs]
    ans = node({"task": "pairs", "pairs": pairs})["contradicting"]
    diff = 0
    kinds = {}
    for k, (a, b) in enumerate(pairs):
        x = HV(a[0], b"p", a[1], a[2], b"\x01")
        y = HV(b[0], b"p", b[1], b[2], b"\x02")
        r = contradicting(x, y)
        kinds[r] = kinds.get(r, 0) + 1
        if (r is not None) != bool(ans[k]):
            diff += 1
    return {"headers": len(hs), "ordered_pairs": len(pairs), "differences": diff,
            "pairs_by_ref_kind": {str(k): v for k, v in sorted(kinds.items(), key=lambda kv: str(kv[0]))}}


def check_fork():
    cases = [(lh, lm, ch, cm) for lh in range(1, 7) for lm in range(0, 7) for ch in range(1, 7) for cm in range(0, 7)]
    ans = node({"task": "fork", "cases": cases})["different"]
    diff = 0
    for k, (lh, lm, ch, cm) in enumerate(cases):
        r = prefer(TipView(lm, lh, True, True), TipView(cm, ch, True, True))
        # received_in_slot True on both sides: the tie break never applies, so TAKE is exactly isDifferentChain
        if (r == "TakeCandidate") != bool(ans[k]):
            diff += 1
    tie_cases = [(a, b, o) for a in (0, 1, 2) for b in (0, 1) for o in (-1, 0, 1)]
    tans = node({"task": "tie", "cases": tie_cases})["tie"]
    tie_rows = []
    for k, (a, b, o) in enumerate(tie_cases):
        r = prefer(TipView(3, 10, a != 0, True), TipView(3, 10, bool(b), True))
        tie_rows.append({"last_in_slot": {0: "no", 1: "yes", 2: "no arrival time"}[a], "received_in_slot": bool(b),
                         "last_slot_vs_received": {-1: "earlier", 0: "equal", 1: "later"}[o],
                         "ref_takes_candidate": r == "TakeCandidate", "lisk_tie_break": bool(tans[k])})
    tie_diff = [t for t in tie_rows if t["ref_takes_candidate"] != t["lisk_tie_break"]]
    # every difference must be a case where the two blocks sit in the same or a later slot
    unexplained = [t for t in tie_diff if t["last_slot_vs_received"] == "earlier"]
    return {"different_chain_cases": len(cases), "different_chain_differences": diff,
            "tie_break_cases": len(tie_cases), "tie_break_differences": len(tie_diff),
            "tie_break_differences_with_last_slot_earlier": len(unexplained), "tie_break_rows": tie_rows}


def gen_stream(seed, seats, rounds, rates):
    p = scaled(seats)
    rng = Rng(seed)
    t = Tally.anchored(p, 0, range(seats))
    latest = {}
    items, info = [], []
    cache = 3 * seats + 1
    for _ in range(rounds):
        for v in rng.shuffle(range(seats)):
            if rng.chance(rates["miss"]):
                continue
            h = t.tip + 1
            last = latest.get(v)
            lh = last[0] if last else 0
            mhpf = lh
            if lh < h - 1 and rng.chance(rates["jump"]):
                mhpf = lh + 1 + rng.below(h - 1 - lh)
            if lh > 0 and rng.chance(rates["lowball"]):
                mhpf = rng.below(lh)
            mhp = t.expected
            if rng.chance(rates["mhp_up"]):
                mhp = t.expected + 1
            elif t.expected > 0 and rng.chance(rates["mhp_down"]):
                mhp = t.expected - 1
            inv = header_validity(phase=ENFORCED, height=h, mhpf=mhpf, mhp=mhp, set_hash=None, expected_mhp=t.expected,
                                  chain_latest_own=lh, expected_set_hash=None, reach=p.reach, set_hash_kept=False)["invalid"]
            contra = False
            if last and last[0] >= (h - 1) - 3 * seats:
                contra = contradicting(HV(h, b"p", mhpf, mhp, b"\x02"), HV(last[0], b"p", last[1], last[2], b"\x01")) is not None
            accept = not inv
            items.append([v, mhpf, mhp, 1 if accept else 0])
            info.append({"rules": inv, "contra": contra, "latest_in_reach": bool(last and last[0] >= max(0, h - p.reach))})
            if accept:
                t.apply(h, v, mhpf)
                latest[v] = (h, mhpf, mhp)
    return {"task": "stream", "seats": seats, "threshold": p.threshold, "items": items}, info


RATES = {"miss": 80, "jump": 120, "lowball": 20, "mhp_up": 15, "mhp_down": 10}


def check_streams(count=48):
    tot = {"streams": 0, "headers": 0, "ref_rule2": 0, "ref_rule3": 0, "ref_contradicting": 0, "lisk_mhp_rejects": 0,
           "lisk_contradicting": 0, "mhp_agree_at_full_cache": 0, "headers_at_full_cache": 0, "mhp_rule2_headers_at_full_cache": 0,
           "explained_cache_not_full": 0, "unexplained": 0, "rule3_not_seen_by_lisk": 0,
           "compliance": {}}
    examples = []
    for k in range(count):
        seats = (101, 53)[k % 2]
        req, info = gen_stream(770000 + k, seats, 8, RATES)
        ans = node(req)
        tot["streams"] += 1
        for i, (inf, v, comp, c) in enumerate(zip(info, ans["verdict"], ans["compliant"], ans["cache"])):
            tot["headers"] += 1
            full = c >= 3 * seats - 1
            r2, r3, rc = 2 in inf["rules"], 3 in inf["rules"], inf["contra"]
            tot["ref_rule2"] += r2
            tot["ref_rule3"] += r3
            tot["ref_contradicting"] += rc
            tot["lisk_mhp_rejects"] += v == "mhp"
            tot["lisk_contradicting"] += v == "contradicting"
            if full:
                tot["headers_at_full_cache"] += 1
                tot["mhp_rule2_headers_at_full_cache"] += r2
                tot["mhp_agree_at_full_cache"] += (v == "mhp") == r2
            expect = "mhp" if (full and r2) else ("contradicting" if rc else "ok")
            if v != expect:
                tot["unexplained"] += 1
                if len(examples) < 5:
                    examples.append({"stream": k, "index": i, "lisk": v, "expected": expect, "ref": inf})
            elif r2 and not full and v != "mhp":
                tot["explained_cache_not_full"] += 1
            if r3 and inf["latest_in_reach"] and v == "ok":
                tot["rule3_not_seen_by_lisk"] += 1
            key = "%s / ref %s" % (comp, "refuses (rule 3)" if r3 else "accepts")
            tot["compliance"][key] = tot["compliance"].get(key, 0) + 1
    tot["examples_of_unexplained"] = examples
    return tot


def check_params():
    rows = []
    for n in (4, 7, 13, 53, 101):
        t = threshold(n)
        got = node({"task": "params", "cases": [[n, t]]})["params"][0]
        p = scaled(n)
        rows.append({"seats": n, "ref_threshold": t, "lisk_prevote_threshold": got[0], "lisk_precommit_threshold": got[1],
                     "ref_reach": p.reach, "lisk_processing_threshold": got[2], "lisk_rounds": got[4],
                     "lisk_max_headers_kept": got[3], "match": got[0] == t and got[1] == t and got[2] == p.reach and got[4] * n - 1 == p.reach})
    return rows


def check_standby():
    got = node({"task": "standby", "seats": 7, "threshold": threshold(7)})
    # finality-ref has no standby slot: every seat of a tally votes, and a producer outside the seats is refused
    p = scaled(7)
    t = Tally.anchored(p, 0, range(7))
    t.apply(1, 0, 0)
    refused = False
    try:
        t.apply(2, 99, 0)
    except Exception:
        refused = True
    return {"lisk_counts_block_of_standby_validator": bool(got["counted_standby"]),
            "lisk_counts_block_of_active_validator": bool(got["counted_active"]),
            "ref_counts_every_seated_producer": 1 in t.prevotes, "ref_refuses_unseated_producer": refused}


def main(argv):
    outdir = os.path.join(HERE, "runs")
    if argv[:1] == ["--out"]:
        outdir = argv[1]
    g = subprocess.run(["git", "-C", HERE, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    rec = {"tool_commit": g, "node": subprocess.run(["node", "--version"], capture_output=True, text=True).stdout.strip(),
           "python": sys.version.split()[0], "pairs": check_pairs(), "fork": check_fork(), "streams": check_streams(), "params": check_params(), "standby": check_standby()}
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "verdicts.json"), "w") as f:
        json.dump(rec, f, indent=1, sort_keys=True)
        f.write("\n")
    s = rec["streams"]
    print("pairs: %(ordered_pairs)d ordered pairs, %(differences)d differences" % rec["pairs"])
    print("fork choice: %(different_chain_cases)d cases, %(different_chain_differences)d differences; tie break %(tie_break_cases)d cases, %(tie_break_differences)d differences (%(tie_break_differences_with_last_slot_earlier)d with the last block in an earlier slot)" % rec["fork"])
    print("streams: %d headers in %d streams; rule 2 %d, rule 3 %d, contradicting %d; lisk mhp rejects %d, lisk contradicting %d; unexplained %d" % (
        s["headers"], s["streams"], s["ref_rule2"], s["ref_rule3"], s["ref_contradicting"], s["lisk_mhp_rejects"], s["lisk_contradicting"], s["unexplained"]))
    print("params:", all(r["match"] for r in rec["params"]))
    bad = rec["pairs"]["differences"] or rec["fork"]["different_chain_differences"] or s["unexplained"] or not all(r["match"] for r in rec["params"])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
