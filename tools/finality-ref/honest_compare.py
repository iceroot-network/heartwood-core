"""The honest-successor comparison: the successors that two trees of the reference give over honest chains.

For each honest chain (an election at rounds 3..6, with missed slots, stalled seats, entrant and seat updates, record changes,
two elections, and the old form without records) and every target, the proof asked for with a successor is verified from the
chain's first trusted point; every successor given is then the trusted point of the next proof to a later target (a chained
pass), and the points the chain itself holds between (`trust_at`) start further proofs. A verdict is kept as its outcome and the
hash of its successor. Comparing two trees: no honest successor may be lost, none gained, none changed.

usage: python3 -I honest_compare.py --ref DIR --out FILE       write the verdicts of the tree at DIR (a directory with finality_ref)
       python3 -I honest_compare.py --compare BEFORE AFTER      compare two such files (exit status 1 on any loss, gain or change)"""
import argparse
import hashlib
import json
import os
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--ref", default=os.path.dirname(os.path.abspath(__file__)))
ap.add_argument("--out")
ap.add_argument("--compare", nargs=2)
args = ap.parse_args()


def compare(a, b):
    def load(path):
        d = {}
        with open(path) as f:
            for line in f:
                r = json.loads(line)
                d[r["k"]] = r
        return d
    A, B = load(a), load(b)
    lost = [k for k in A if A[k]["succ"] and k in B and not B[k]["succ"]]
    gained = [k for k in A if not A[k]["succ"] and k in B and B[k]["succ"]]
    changed = [k for k in A if A[k]["succ"] and k in B and B[k]["succ"] and A[k]["succ"] != B[k]["succ"]]
    verdict = [k for k in A if k in B and (A[k]["ok"], A[k]["reason"], A[k]["fh"]) != (B[k]["ok"], B[k]["reason"], B[k]["fh"])]
    only = sorted(set(A) ^ set(B))
    n = lambda d, f: sum(1 for r in d.values() if f(r))
    print("cases", len(A), len(B), "common", len(set(A) & set(B)), "only_in_one", len(only))
    print("verdicts accepted", n(A, lambda r: r["ok"]), n(B, lambda r: r["ok"]), "verdict_differences", len(verdict))
    print("successors given", n(A, lambda r: r["succ"]), n(B, lambda r: r["succ"]))
    print("successors holding a pending election", n(A, lambda r: r["elec"]), n(B, lambda r: r["elec"]))
    print("chained proofs (from a successor)", n(A, lambda r: "|chain" in r["k"]), n(B, lambda r: "|chain" in r["k"]))
    print("LOST", len(lost), "GAINED", len(gained), "CHANGED", len(changed))
    for k in (lost + gained + changed + verdict + only)[:10]:
        print("  ", k)
    return 1 if (lost or gained or changed or verdict or only or not A) else 0


def generate(ref, out):
    sys.path.insert(0, ref)
    from finality_ref import authchain as ac, proofchain as pc
    from finality_ref.params import scaled
    from finality_ref.rng import Rng

    def norm(s):
        s = dict(s)
        s["pending_keys"] = sorted(s["pending_keys"], key=lambda x: (x[1], x[0], x[2]))
        return json.dumps(s, sort_keys=True, separators=(",", ":"))

    def families():
        for ecr in (1, 2):
            for seed in range(1, 40):
                for er in range(3, 7):
                    for rounds in (9, 12):
                        yield "base", ecr, seed, er, rounds, {}
        for ecr in (1, 2):
            for seed in range(1, 21):
                for er in (3, 4, 5):
                    for miss in (10, 25):
                        yield "miss%d" % miss, ecr, seed, er, 12, {"miss": miss}
                    yield "stall2", ecr, seed, er, 12, {"stall": {r: [2, 3] for r in range(er + 1, er + 4)}}
                    yield "stall3", ecr, seed, er, 12, {"stall": {r: [1, 2, 3] for r in range(er, er + 5)}}
                    yield "stall3m", ecr, seed, er, 14, {"stall": {r: [1, 2, 3] for r in range(er + 1, er + 7)}, "miss": 10}
                    yield "entrant_first", ecr, seed, er, 12, {"txs": {er: [("rotate", 5, "a5.1")]}}
                    yield "entrant_last", ecr, seed, er, 12, {"txs_last": {er: [("rotate", 5, "a5.1")]}}
                    yield "entrant_late", ecr, seed, er, 12, {"txs": {er + 2: [("rotate", 5, "a5.1")]}}
                    yield "seat_rotation", ecr, seed, er, 12, {"rotations": {er - 1: [(1, "a1.1")]}}
                    yield "seat_rotation_last", ecr, seed, er, 12, {"rotations_last": {er: [(2, "a2.1")]}}
                    yield "record_change", ecr, seed, er, 12, {"txs": {er - 1: [("record", 1, ac.rec_key("k1.1"))]}}
                    yield "silent_miss", ecr, seed, er, 14, {"txs": {er: [("rotate", 5, "a5.1")]}, "miss": 10}
                    yield "norecords", ecr, seed, er, 12, {"records": False}
        for ecr in (1, 2):
            for seed in range(1, 21):
                for er in (3, 4):
                    yield "two_elections", ecr, seed, er, 16, {"registered": 2, "elections2": True}

    fout = open(out, "w")
    nchains = 0
    for fam, ecr, seed, er, rounds, kw in families():
        p = scaled(5, election_check_rounds=ecr)
        kw = dict(kw)
        records = kw.pop("records", True)
        elections = {er: (0, 5)}
        if kw.pop("elections2", False):
            elections = {er: (0, 5), er + 3: (1, 6)}
        try:
            ch = ac.gen_chain(Rng(seed), p, rounds, records=records, elections=elections, **kw)
        except Exception:
            continue
        nchains += 1
        top = ch["vfin"][-1] if "vfin" in ch else ch["fin"][-1]
        trust0 = ac.initial_trust(p, records=records)
        base = "%s|%d|%d|%d|%d" % (fam, ecr, seed, er, rounds)

        def one(key, trust, target):
            try:
                proof = ac.build_proof(ch, trust, target, successor=True)
            except ValueError:
                return None
            w = pc.verify(proof, p, ch["binding"])
            s = w.get("successor")
            fout.write(json.dumps({"k": key, "ok": w["ok"], "reason": w["reason"], "fh": w["finalizing_height"],
                                   "succ": hashlib.sha256(norm(s).encode()).hexdigest() if s else None,
                                   "elec": bool(s and s["election"])}) + "\n")
            return s

        for T in range(1, top + 1):
            s = one("%s|T%d" % (base, T), trust0, T)
            if s is not None:                       # the chained pass: the successor is the next trusted point
                for T2 in range(T + 1, min(T + 7, top) + 1):
                    one("%s|T%d>T%d|chain" % (base, T, T2), s, T2)
        for k in range(3, top, 7):                  # the points the chain holds between: a trust with a real finalizing header
            try:
                tr = ac.trust_at(ch, k, records_from=0) if records else ac.trust_at(ch, k)
            except Exception:
                continue
            for T in range(k + 1, min(k + 9, top) + 1):
                one("%s|k%d|T%d|trust" % (base, k, T), tr, T)
    fout.close()
    print("chains", nchains)


if args.compare:
    sys.exit(compare(*args.compare))
if not args.out:
    ap.error("--out or --compare")
generate(args.ref, args.out)
