"""The moved-election search: a successor proof whose election was recorded above the target and is shown, left out where the
chain recorded it, on the round-opening header of a check round at or below the target.

The chain's own election (recorded at a check-round opener h2 above the target T, its effect at or before the opener R* of the
round that fixes the state at T) is left out at h2 and put on a round-opening header h1 <= T of a check round; the target segment
is shown from height 1. The honest headers go on naming the table without it until the chain's own effect header (a late effect
is not refused), so the proof is accepted. A case is ACCEPTED WRONG when the proof gives a successor whose election differs from
the chain's own state at T: the next honest proof from that successor is refused `election_pending`.

Cadences 1 and 2 (election_check_rounds), seeds 1..39, election rounds 3..6, chains of 9 and 12 rounds, every target below h2
and every qualifying h1. A fixed verifier gives 0 accepted-wrong cases; the number examined must be above 0.

usage: python3 -I moved_search.py [--ref DIR] [--label NAME] [--dump FILE] [--replay FILE]
  --ref DIR      the directory that holds the finality_ref package to judge (default: this directory)
  --dump FILE    write every accepted-wrong case as a verify_proof record (JSON lines) for another verifier to replay
  --replay FILE  judge the proofs of a dumped file instead of searching: each must give a verdict with no successor
                 (the count of proofs that still give one is printed; exit status 1 if any)"""
import argparse
import copy
import json
import os
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--ref", default=os.path.dirname(os.path.abspath(__file__)))
ap.add_argument("--label", default="head")
ap.add_argument("--dump")
ap.add_argument("--replay")
ap.add_argument("--stalls", action="store_true",
                help="chains of 16 rounds in which seats are down over rounds A..B (A up to the election's round, B from one round "
                     "before it to four after): finality stalls and catches up; seeds 1..SEEDS")
ap.add_argument("--seeds", type=int, default=39)
ap.add_argument("--miss", type=int, default=0, help="percent of missed slots")
args = ap.parse_args()
sys.path.insert(0, args.ref)
from finality_ref import authchain as ac, proofchain as pc          # noqa: E402
from finality_ref.params import scaled                              # noqa: E402
from finality_ref.rng import Rng                                    # noqa: E402
from finality_ref.setchange import is_check_round                   # noqa: E402
from finality_ref.vectors_extra import _pdict                       # noqa: E402


def variants(er):
    """(rounds, stall) of the chains of one election round: the plain ones, or with a finality stall that covers the election."""
    if not args.stalls:
        return [(9, None), (12, None)]
    return [(16, {r: list(accts) for r in range(a, b + 1)})
            for a in range(1, er + 1) for b in range(max(a, er - 1), er + 5) for accts in ((2, 3), (1, 2, 3), (0, 2, 3, 4))]


def normal(t):
    t = copy.deepcopy(t)
    t["pending_keys"] = sorted(t["pending_keys"], key=lambda x: (x[1], x[0], x[2]))
    return t


def stuck(ch, p, succ, T):
    """The next honest proof from the successor to some later target: its refusal reason, or None when it verifies."""
    for later in range(T + 6, T, -1):
        if ac.final_height_of(ch, later) is None:
            continue
        try:
            q = ac.build_proof(ch, succ, later)
        except ValueError:
            continue
        w = pc.verify(q, p, ch["binding"])
        return None if w["ok"] else w["reason"]
    return "no-later-target"


def replay(path):
    n = still = 0
    with open(path) as f:
        for line in f:
            rec = json.loads(line)
            inp = rec["input"]
            p = scaled(inp["params"]["seats"], election_check_rounds=inp["params"]["election_check_rounds"])
            w = pc.verify(inp["proof"], p, inp["binding"])
            n += 1
            still += 1 if w.get("successor") is not None else 0
    print(args.label, "replayed", n, "still_give_a_successor", still)
    return 1 if (n == 0 or still) else 0


def search():
    tot = dict(chains=0, targets=0, moved_tried=0, accepted=0, wrong=0, stuck=0, refused={}, sound_successor=0, nosucc=0)
    wrong_cases = []
    by_len = {}                                     # stall length -> [moved cases, accepted with a wrong successor]
    dump = open(args.dump, "w") if args.dump else None
    for ecr in (1, 2):
        p = scaled(5, election_check_rounds=ecr)
        for seed in range(1, args.seeds + 1):
            for er in range(3, 7):
                for rounds, stall in variants(er):
                    try:
                        ch = ac.gen_chain(Rng(seed), p, rounds, records=True, elections={er: (0, 5)}, stall=stall, miss=args.miss)
                    except Exception:
                        continue
                    if not ch["effects"] or er in ch["skipped"]:
                        continue
                    hs = ch["headers"]
                    e_h = [h["height"] for h in hs if any(e["t"] == "elect" for e in h["events"])]
                    if len(e_h) != 1:
                        continue
                    h2 = e_h[0]
                    tot["chains"] += 1
                    trust = ac.initial_trust(p, records=True)
                    for T in range(1, h2):                  # the real election is above the target
                        try:
                            proof = ac.build_proof(ch, trust, T, successor=True)
                        except ValueError:
                            continue
                        tot["targets"] += 1
                        base = pc.verify(proof, p, ch["binding"])
                        if not base["ok"] or base.get("successor") is None:
                            continue
                        last = proof["segments"][-1][-1]["height"]
                        if base["successor"]["election"] is not None:     # the effect must fall at or before R*
                            continue
                        if h2 > last:
                            continue
                        for h1 in range(1, T + 1):
                            hd = hs[h1 - 1]
                            if not (h1 > 1 and hd["round"] > hs[h1 - 2]["round"] and is_check_round(hd["round"], p)):
                                continue
                            q = copy.deepcopy(proof)
                            q["segments"] = [[copy.deepcopy(hs[i - 1]) for i in range(1, last + 1)]]
                            seg = q["segments"][0]
                            ev = [e for e in seg[h2 - 1]["events"] if e["t"] == "elect"][0]
                            seg[h2 - 1]["events"] = [e for e in seg[h2 - 1]["events"] if e is not ev]
                            seg[h1 - 1]["events"] = [dict(ev)] + seg[h1 - 1]["events"]
                            ac.relink(q)
                            tot["moved_tried"] += 1
                            by_len.setdefault(len(stall) if stall else 0, [0, 0])[0] += 1
                            w = pc.verify(q, p, ch["binding"])
                            if not w["ok"]:
                                tot["refused"][w["reason"]] = tot["refused"].get(w["reason"], 0) + 1
                                continue
                            tot["accepted"] += 1
                            s = w.get("successor")
                            if s is None:
                                tot["nosucc"] += 1
                                continue
                            if normal(s) == normal(ac.trust_at(ch, T)):
                                tot["sound_successor"] += 1
                                continue
                            tot["wrong"] += 1
                            by_len[len(stall) if stall else 0][1] += 1
                            st = stuck(ch, p, s, T)
                            tot["stuck"] += st == "election_pending"
                            wrong_cases.append((ecr, seed, er, rounds, T, h1, h2, st) + ((sorted(stall),) if stall else ()))
                            if dump:
                                note = "moved election: cadence %d seed %d election round %d rounds %d target %d h1 %d h2 %d%s" % (
                                    ecr, seed, er, rounds, T, h1, h2, " stall " + json.dumps(stall, sort_keys=True) if stall else "")
                                dump.write(json.dumps({"class": "V-F6", "op": "verify_proof", "note": note,
                                                       "input": {"params": _pdict(p), "binding": ch["binding"], "proof": q},
                                                       "output": w}, sort_keys=True, separators=(",", ":")) + "\n")
    if dump:
        dump.close()
    L = args.label
    print(L, "chains", tot["chains"], "targets_built", tot["targets"], "moved_cases_tried", tot["moved_tried"])
    print(L, "refused_by_reason", sorted(tot["refused"].items()))
    if args.stalls:
        print(L, "by stall length in rounds (moved cases, accepted wrong):", sorted(by_len.items()))
    print(L, "accepted", tot["accepted"], "accepted_no_successor", tot["nosucc"], "accepted_sound_successor", tot["sound_successor"],
          "ACCEPTED_WRONG", tot["wrong"], "of_which_next_honest_proof_refused_election_pending", tot["stuck"])
    for c in wrong_cases[:15]:
        print(L, "wrong case (cadence seed election_round rounds T h1 h2 next):", c)
    p = scaled(5, election_check_rounds=1)
    print(L, "probe in wrong list:", any(c[:6] == (1, 1, 3, 9, 9, 6) for c in wrong_cases))
    return 1 if tot["moved_tried"] == 0 else 0


sys.exit(replay(args.replay) if args.replay else search())
