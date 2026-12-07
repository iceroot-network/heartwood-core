"""Calibration against the Lisk BFT module, with the module's real dependencies.

    python3 calibrate.py chains SET [MODE] [--workers N] [--limit K] [--out DIR]
    python3 calibrate.py figures [RUNS] [DIR]       # best cases and mean lags from both implementations
    python3 calibrate.py figures [RUNS] [DIR] --standby 2 [--allow-dirty]
                                                    # the 101-validator row on rounds of 103 slots, two of them standby slots
    python3 calibrate.py chain-file SET FILE        # write the abstract chains of a set as JSON lines
    python3 calibrate.py sets                       # the sets and their profiles

The tool needs `LISK_DEPS` (a directory installed by `setup-real.sh`). SET is main (the 1,000 chains at
101 validators), extra (harder mixes), iceroot (53 validators) or small (7 to 16 validators). For every
block of every chain the tally of `tools/finality-ref` and the vendored module are compared on: the
finalized height, the highest prevoted height (sticky), the producer's last prevoted and precommitted
heights, and a digest of the vote counts above the finalized height inside the reach.

Exit status of `chains`: 0 when no compared block differs and every refusal by the module is declared (a profile
with `expect_reject`); 2 when a compared block differs; 4 when the module refused a chain of a profile that is not
declared expected to reject, or refused a chain of a declared one other than as declared (a BFTError at a header that
breaks rule 3), or did not refuse a chain of a declared one; 3 when git cannot be read (the record could not name its commit).
"""
import fractions
import hashlib
import json
import multiprocessing
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "finality-ref"))
sys.dont_write_bytecode = True

from finality_ref import chains  # noqa: E402
from finality_ref.params import scaled  # noqa: E402
from finality_ref.rng import Rng  # noqa: E402
from finality_ref.tally import Tally  # noqa: E402

# A profile may carry "expect_reject": the reason the module is expected to refuse its chains. A chain of such a
# profile must be refused by the module (in the modes that keep its header checks on) and a chain of any other
# profile must not be: both ways are a failure of the run (exit status 4). Even in a declared profile only the refusal
# described by LOWBALL_REASON counts as declared (see EXPECTED_ERROR). The key is not a generator parameter.
LOWBALL_REASON = ("headers whose previous forged height lies below the producer's latest block (rule 3 of the reference): "
                  "the module refuses them as contradicting the producer's latest block (areHeadersContradicting, "
                  "finality_manager.js line 194), with a BFTError")
# A declared refusal is accepted only as exactly this: the module's error class (a BFTInvalidAttributeError, the wrong
# prevoted height, is another class) at a header that breaks rule 3. Any other refusal counts as undeclared.
EXPECTED_ERROR = "BFTError: "
CHECKING_MODES = ("lisk_mhp", "as_given")    # the modes in which the module keeps its header checks on

MAIN_PROFILES = [
    ("plain", {}),
    ("offline", {"offline": 20}),
    ("miss", {"miss": 100}),
    ("switch", {"switch": 200}),
    ("byzantine", {"byz": 20}),
    # 8 rounds with the same 45 validators offline (56 of 101 online, below the threshold of 68): the stall is
    # longer than the window, so the highest prevoted height is held by the sticky rule
    ("long stall", {"stall_fixed": [[2, 10, 45]], "rounds": 14}),
]
EXTRA_PROFILES = [
    ("rotating outage", {"stalls": [[2, 7, 40]]}),             # the first version's stall: another 40 offline each round
    ("short fixed stall", {"stall_fixed": [[2, 5, 45]], "rounds": 9}),
    ("switch heavy", {"switch": 600}),
    ("switch + lowball", {"switch": 200, "lowball": 100, "miss": 50, "expect_reject": LOWBALL_REASON}),
    ("lowball", {"lowball": 300, "expect_reject": LOWBALL_REASON}),
    ("byzantine + miss", {"byz": 30, "miss": 150}),
    ("offline 33 + switch", {"offline": 33, "switch": 300}),
    ("two fixed stalls", {"stall_fixed": [[1, 6, 40], [8, 14, 50]], "rounds": 16}),
]
ICEROOT_PROFILES = [
    ("plain", {}),
    ("offline", {"offline": 10}),
    ("miss", {"miss": 100}),
    ("switch", {"switch": 200}),
    ("byzantine", {"byz": 10}),
    ("long stall", {"stall_fixed": [[2, 10, 24]], "rounds": 14}),
]
CHANGE_PROFILES = [
    ("one seat per round", {"change_perm": 1000, "per_round": 1, "miss": 50, "switch": 100}),
    ("up to three per round", {"change_perm": 700, "per_round": 3, "miss": 80, "switch": 150}),
]
# Headers whose max_height_previously_forged lies below the producer's latest block. The module refuses them
# (contradiction); run in mode `unverified` it counts them, as the shadow period of the reference does.
SHADOW_PROFILES = [
    ("below latest block", {"lowball": 100}),
    ("below latest block + switch", {"lowball": 300, "switch": 200}),
]
SMALL_PROFILES = [(n, {"switch": 250, "miss": 80, "byz": max(1, n // 7)}) for n in (7, 10, 13, 16)]

# name: (seats, count, seed base, rounds, profiles)
SETS = {
    "main": (101, 1000, 90000, 7, MAIN_PROFILES),
    "extra": (101, 600, 190000, 7, EXTRA_PROFILES),
    "iceroot": (53, 300, 290000, 7, ICEROOT_PROFILES),
    "small": (None, 160, 390000, 12, SMALL_PROFILES),
    "changes": (101, 120, 490000, 8, CHANGE_PROFILES),
    "shadow": (101, 120, 590000, 7, SHADOW_PROFILES),
}


def gen_with_changes(rng, p, prof):
    """A chain in which seats change at round starts: the leaving validator stops forging, the entering one votes from
    the next height on. Returns the headers and the changes as [headers so far, leaving, entering]."""
    members = list(range(p.seats))
    nxt = p.seats
    t = Tally.anchored(p, 0, members)
    last_own, out, changes = {}, [], []
    for _ in range(prof["rounds"]):
        for _ in range(prof["per_round"]):
            if rng.chance(prof["change_perm"]):
                leaving = members[rng.below(len(members))]
                entering = nxt
                nxt += 1
                members.remove(leaving)
                members.append(entering)
                t.seat_change(leaving, entering, t.tip + 1)
                changes.append([len(out), leaving, entering])
        for v in rng.shuffle(members):
            if rng.chance(prof["miss"]):
                continue
            h = t.tip + 1
            last = last_own.get(v, 0)
            mhpf = last
            if h - 1 > last and rng.chance(prof["switch"]):
                mhpf = last + 1 + rng.below(h - 1 - last)
            mhp = t.expected
            t.apply(h, v, mhpf)
            last_own[v] = h
            out.append((v, mhpf, mhp))
    return out, changes


def gen_fixed_stall(rng, p, prof):
    """Stalls with a fixed offline set: for the rounds [a, b) of each entry the same k validators forge nothing, so
    fewer than the threshold of validators produce and no height gains a prevote quorum. Other validators forge
    in a fresh random order every round, with missed slots and branch switches as the profile says."""
    members = list(range(p.seats))
    t = Tally.anchored(p, 0, members)
    last_own, out = {}, []
    stalls = [(a, b, set(rng.sample(members, k))) for a, b, k in prof["stall_fixed"]]
    for r in range(prof["rounds"]):
        off = set()
        for a, b, who in stalls:
            if a <= r < b:
                off |= who
        for v in rng.shuffle(members):
            if v in off or rng.chance(prof.get("miss", 0)):
                continue
            h = t.tip + 1
            last = last_own.get(v, 0)
            mhpf = last
            if h - 1 > last and rng.chance(prof.get("switch", 0)):
                mhpf = last + 1 + rng.below(h - 1 - last)
            mhp = t.expected
            t.apply(h, v, mhpf)
            last_own[v] = h
            out.append((v, mhpf, mhp))
    return out


def make_chain(setname, i):
    seats, count, base, rounds, profiles = SETS[setname]
    name, prof = profiles[i % len(profiles)]
    if seats is None:           # the small set varies the seat count with the profile
        seats_i, prof = name, dict(prof)
        name = "%d seats" % seats_i
    else:
        seats_i = seats
    p = scaled(seats_i)
    prof = dict(prof)
    prof.setdefault("rounds", rounds)
    reason = prof.pop("expect_reject", None)
    if "change_perm" in prof:
        hs, changes = gen_with_changes(Rng(base + i), p, prof)
        c = {"profile": name, "seats": p.seats, "threshold": p.threshold, "seed": base + i,
             "headers": [list(h) for h in hs], "changes": changes}
    else:
        if "stall_fixed" in prof:
            hs = gen_fixed_stall(Rng(base + i), p, prof)
        else:
            hs = chains.gen_headers(Rng(base + i), p, prof)
        c = {"profile": name, "seats": p.seats, "threshold": p.threshold, "seed": base + i,
             "headers": [list(h) for h in hs]}
    if reason:
        c["expect_reject"] = reason
    return c


def chain_hash(c):
    return hashlib.sha256(json.dumps([c["seats"], c["threshold"], c["headers"], c.get("changes", [])], separators=(",", ":")).encode()).hexdigest()


def ref_side(c, mutations=frozenset()):
    p = scaled(c["seats"])
    reach = p.reach
    t = Tally.anchored(p, 0, range(p.seats), mutations=mutations)
    out = {"fin": [], "mhp": [], "pv": [], "pc": [], "dg": []}
    changes = {}
    for after, leaving, entering in c.get("changes", []):
        changes.setdefault(after, []).append((leaving, entering))
    for i, (v, mhpf, mhp) in enumerate(c["headers"]):
        h = i + 1
        for leaving, entering in changes.get(i, []):
            t.seat_change(leaving, entering, h)
        t.apply(h, v, mhpf, mhp)
        out["fin"].append(t.finalized)
        out["mhp"].append(t.expected)
        out["sticky"] = out.get("sticky", 0) + (1 if t.expected < h - reach else 0)
        s = t.val[v]
        out["pv"].append(s.max_prevoted)
        out["pc"].append(s.max_precommitted)
        lo = max(t.finalized + 1, h - reach)
        parts = ["%d:%d:%d" % (j, t.prevotes.get(j, 0), t.precommits.get(j, 0))
                 for j in sorted(t.prevotes.keys() | t.precommits.keys())
                 if j >= lo and (t.prevotes.get(j, 0) or t.precommits.get(j, 0))]
        out["dg"].append(hashlib.sha256(",".join(parts).encode()).digest()[:8].hex())
    return out


KEYS = ("fin", "mhp", "pv", "pc", "dg")


def breaks_rule3(c, index):
    """True when the header at 0-based `index` names a previous forged height below the producer's latest block
    (the producer's previous header height): the header the module refuses as a contradiction."""
    v, mhpf, _ = c["headers"][index]
    last = 0
    for i in range(index):
        if c["headers"][i][0] == v:
            last = i + 1
    return mhpf < last


def compare_one(c, theirs, mutations=frozenset()):
    ours = ref_side(c, mutations)
    k = len(theirs["fin"])
    row = {"profile": c["profile"], "seed": c["seed"], "seats": c["seats"], "blocks": len(c["headers"]),
           "blocks_with_sticky_prevoted_height": ours["sticky"],
           "generated": len(c["headers"]), "compared": k, "rejected": theirs["rejected"],
           "rejected_at_height": theirs["rejected"]["index"] + 1 if theirs["rejected"] else None,
           "rejected_header_breaks_rule3": breaks_rule3(c, theirs["rejected"]["index"]) if theirs["rejected"] else None,
           "expect_reject": c.get("expect_reject"), "hash": chain_hash(c)[:16],
           "final": theirs["fin"][-1] if k else 0, "diff": {}, "first": {}}
    for key in KEYS:
        d = [i for i in range(k) if ours[key][i] != theirs[key][i]]
        row["diff"][key] = len(d)
        if d:
            i = d[0]
            row["first"][key] = {"height": i + 1, "ref": ours[key][i], "lisk": theirs[key][i]}
    return row


def worker(args):
    setname, idxs, mode, mutations = args
    cs = [make_chain(setname, i) for i in idxs]
    data = "".join(json.dumps({k: c[k] for k in ("seats", "threshold", "headers", "changes") if k in c}, separators=(",", ":")) + "\n" for c in cs)
    r = subprocess.run(["nice", "-n", "10", "node", os.path.join(HERE, "run_chains.js"), mode, "w%d_" % idxs[0]],
                       input=data, capture_output=True, text=True, check=True)
    theirs = [json.loads(x) for x in r.stdout.splitlines()]
    assert len(theirs) == len(cs)
    return [compare_one(c, th, frozenset(mutations)) for c, th in zip(cs, theirs)]


def tool_versions():
    v = {"python": sys.version.split()[0],
         "node": subprocess.run(["node", "--version"], capture_output=True, text=True).stdout.strip()}
    g, clean = tree_state()
    v["tool_commit"] = g + ("" if clean else " (uncommitted changes in the tool directory or the reference)")
    deps = os.environ.get("LISK_DEPS", "")
    try:
        lock = json.load(open(os.path.join(HERE, "real-deps", "package-lock.json")))
        v["lisk_packages"] = {k.split("node_modules/")[-1]: x["version"] for k, x in lock["packages"].items()
                              if k and k.split("node_modules/")[-1].startswith("@liskhq/")}
        sums = {}
        for line in open(os.path.join(HERE, "vendor", "lisk-bft-0.3.4", "SHA256SUMS")):
            h, f = line.split()
            sums[f] = h
        v["vendor_sha256"] = sums
        same = {}
        for f, h in sums.items():
            if f.endswith(".js"):
                with open(os.path.join(deps, "node_modules", "@liskhq", "lisk-bft", "dist-node", f), "rb") as fh:
                    body = b"".join(x for x in fh.read().splitlines(True) if not x.startswith(b"//# sourceMappingURL="))
                same[f] = hashlib.sha256(body).hexdigest() == h
        v["installed_package_equals_vendored"] = same
    except OSError as e:
        v["error"] = str(e)
    return v


def summarise(rows, mode):
    """Per profile: chains, blocks generated and compared, chains rejected by the module (and the heights of the
    rejections), rejections that were not declared and declared rejections that did not happen, and the number
    of differing blocks per compared quantity. `blocks` is the number of compared blocks, as in the first records."""
    summary = {}
    for r in rows:
        s = summary.setdefault(r["profile"], {"chains": 0, "blocks": 0, "blocks_generated": 0, "blocks_compared": 0,
                                              "blocks_not_compared": 0, "rejected_by_lisk": 0, "chains_rejected": 0,
                                              "rejection_height_min": None, "rejection_height_max": None,
                                              "expect_reject": None, "chains_expected_to_reject": 0,
                                              "unexpected_rejections": 0, "expected_rejections_missing": 0,
                                              **{"diff_" + k: 0 for k in KEYS}, **{"chains_with_diff_" + k: 0 for k in KEYS}})
        s["chains"] += 1
        s["blocks"] += r["compared"]
        s["blocks_compared"] += r["compared"]
        s["blocks_generated"] += r["generated"]
        s["blocks_not_compared"] += r["generated"] - r["compared"]
        s["blocks_with_sticky_prevoted_height"] = s.get("blocks_with_sticky_prevoted_height", 0) + r["blocks_with_sticky_prevoted_height"]
        if r["rejected"]:
            h = r["rejected_at_height"]
            s["rejected_by_lisk"] += 1
            s["chains_rejected"] += 1
            s["rejection_height_min"] = h if s["rejection_height_min"] is None else min(s["rejection_height_min"], h)
            s["rejection_height_max"] = h if s["rejection_height_max"] is None else max(s["rejection_height_max"], h)
        expected = bool(r.get("expect_reject")) and mode in CHECKING_MODES
        if expected:
            s["expect_reject"] = r["expect_reject"]
            s["chains_expected_to_reject"] += 1
        # a declared refusal is the module's BFTError at a header that breaks rule 3, nothing else
        as_declared = expected and bool(r["rejected"]) and r["rejected"]["error"].startswith(EXPECTED_ERROR) \
            and bool(r.get("rejected_header_breaks_rule3"))
        if r["rejected"] and not as_declared:
            s["unexpected_rejections"] += 1
        if expected and not r["rejected"]:
            s["expected_rejections_missing"] += 1
        for k in KEYS:
            s["diff_" + k] += r["diff"][k]
            s["chains_with_diff_" + k] += 1 if r["diff"][k] else 0
    return summary


def exit_status(rec):
    """0: agreement on every compared block and every rejection as declared. 2: a compared block differs.
    4: a chain was rejected by the module in a profile not declared expected to reject, or a declared chain was not rejected."""
    if any(rec["total_diff"].values()):
        return 2
    if rec["unexpected_rejections"] or rec["expected_rejections_missing"]:
        return 4
    return 0


def cmd_chains(argv):
    workers, limit, outdir, mutations = 4, None, os.path.join(HERE, "runs"), ()
    pos = []
    it = iter(argv)
    for a in it:
        if a == "--workers":
            workers = int(next(it))
        elif a == "--limit":
            limit = int(next(it))
        elif a == "--out":
            outdir = next(it)
        elif a == "--mutation":
            mutations = (next(it),)
        else:
            pos.append(a)
    setname = pos[0]
    mode = pos[1] if len(pos) > 1 else "lisk_mhp"
    if not tree_state()[0]:
        print("the state of the tree cannot be read (git failed): no record is written")
        return 3
    seats, count, base, rounds, profiles = SETS[setname]
    count = limit or count
    t0 = time.time()
    idxs = list(range(count))
    parts = [idxs[w::workers * 4] for w in range(workers * 4)]
    parts = [p for p in parts if p]
    with multiprocessing.Pool(workers) as pool:
        rows = [r for part in pool.map(worker, [(setname, p, mode, mutations) for p in parts]) for r in part]
    rows.sort(key=lambda r: r["seed"])
    summary = summarise(rows, mode)
    corpus = hashlib.sha256("".join(r["hash"] for r in rows).encode()).hexdigest()
    rec = {"set": setname, "mode": mode, "reference_mutation": list(mutations), "chains": len(rows), "blocks": sum(r["compared"] for r in rows),
           "blocks_generated": sum(r["generated"] for r in rows), "blocks_compared": sum(r["compared"] for r in rows),
           "chains_rejected": sum(1 for r in rows if r["rejected"]),
           "unexpected_rejections": sum(s["unexpected_rejections"] for s in summary.values()),
           "expected_rejections_missing": sum(s["expected_rejections_missing"] for s in summary.values()),
           "seed_base": base, "corpus_sha256_of_chain_hashes": corpus, "seconds": round(time.time() - t0),
           "tools": tool_versions(), "summary": summary,
           "total_diff": {k: sum(r["diff"][k] for r in rows) for k in KEYS},
           "first_differences": [r for r in rows if any(r["diff"].values())][:10]}
    os.makedirs(outdir, exist_ok=True)
    stem = os.path.join(outdir, "calibration-%s-%s%s" % (setname, mode, "-mut-" + mutations[0] if mutations else ""))
    with open(stem + ".json", "w") as f:
        json.dump(rec, f, indent=1, sort_keys=True)
        f.write("\n")
    with open(stem + ".chains.jsonl", "w") as f:
        for r in rows:
            f.write(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n")
    print("set %s, mode %s, %d chains, %d blocks generated, %d compared, %d chains rejected by the module, %ds" % (
        setname, mode, rec["chains"], rec["blocks_generated"], rec["blocks_compared"], rec["chains_rejected"], rec["seconds"]))
    for name, s in summary.items():
        print("%-20s chains %4d generated %7d compared %7d rejected %3d%s | differing blocks: finalized %d prevoted %d own-prevote %d own-precommit %d counts %d" % (
            name, s["chains"], s["blocks_generated"], s["blocks_compared"], s["chains_rejected"],
            " (at height %d to %d)" % (s["rejection_height_min"], s["rejection_height_max"]) if s["chains_rejected"] else "",
            s["diff_fin"], s["diff_mhp"], s["diff_pv"], s["diff_pc"], s["diff_dg"]))
    print("corpus sha256 %s" % corpus)
    code = exit_status(rec)
    for name, s in summary.items():
        if s["unexpected_rejections"]:
            print("FAIL: %d chains of profile '%s' were rejected by the module and the profile is not declared expected to reject, or the refusal is not the declared one (a BFTError at a header that breaks rule 3)" % (s["unexpected_rejections"], name))
        if s["expected_rejections_missing"]:
            print("FAIL: %d chains of profile '%s' are declared expected to reject (%s) and were not rejected" % (s["expected_rejections_missing"], name, s["expect_reject"]))
    return code


def lags(fin, n, rounds):
    """The lag of a block is the number of blocks after it that the chain needs before its height is final."""
    first = {}
    for i, f in enumerate(fin):
        first.setdefault(f, i + 1)

    def lag(h):
        for f in range(h, len(fin) + 1):
            if f in first:
                return first[f] - h
        return None
    firsts = [x for x in (lag(r * n + 1) for r in range(3, rounds - 3)) if x is not None]
    alls = [x for x in (lag(h) for h in range(3 * n, 7 * n)) if x is not None]
    return firsts, alls


def best_case_chain(n):
    last, hs = {}, []
    for h in range(1, 4 * n + 1):
        v = (h - 1) % n
        hs.append([v, last.get(v, 0), 0])
        last[v] = h
    return hs


def lisk_fin(cs, mode="lisk_mhp"):
    data = "".join(json.dumps({k: c[k] for k in ("seats", "threshold", "headers", "standby") if k in c}, separators=(",", ":")) + "\n" for c in cs)
    r = subprocess.run(["nice", "-n", "10", "node", os.path.join(HERE, "run_chains.js"), mode, "f"], input=data,
                       capture_output=True, text=True, check=True)
    return [json.loads(x)["fin"] for x in r.stdout.splitlines()]


def mean_se(xs):
    m = sum(xs) / len(xs)
    var = sum((x - m) ** 2 for x in xs) / (len(xs) - 1)
    return m, (var / len(xs)) ** 0.5


# ---- the round layout of the module: active slots and standby slots ----------------------------------------
# Lisk's rounds have NUM_ACTIVE_DELEGATE_SLOTS + NUM_STANDBY_DELEGATE_SLOTS = 101 + 2 = 103 slots in a uniformly
# random order. The blocks of standby delegates carry no votes: the module counts nothing for them. The tally of
# `tools/finality-ref` knows active validators only, so its chain is placed on the longer timeline.
TARGET_FIRST_BLOCK = 155   # the figure the proposal states, and the tolerance the gate record names
TOLERANCE_PERCENT = 1.0
STANDBY_SEED_BASE = 31000  # the slot order of run i uses Rng(STANDBY_SEED_BASE + i)


def standby_layout(rng, n, standby, rounds):
    """The slot kinds of `rounds` rounds: 0 for an active slot, j (1..standby) for the j-th standby slot of the round.
    Each round is a fresh uniform shuffle of its n + standby slots."""
    kinds = []
    for _ in range(rounds):
        kinds += rng.shuffle([0] * n + list(range(1, standby + 1)))
    return kinds


def place_on_timeline(headers, n, kinds):
    """Active headers (producer, last forged active height, stamped value) placed on the slots of `kinds`.
    Returns (timeline headers, pos) with pos[k] the slot of the k-th active block (pos[0] = 0). A standby slot gets
    the producer id n + j - 1 and, as the rule requires, the slot of that producer's previous block."""
    if sum(1 for kind in kinds if kind == 0) != len(headers):
        raise ValueError("the layout has %d active slots for %d active headers" % (sum(1 for kind in kinds if kind == 0), len(headers)))
    pos = [0]
    last = {}
    out = []
    k = 0
    for s, kind in enumerate(kinds, 1):
        if kind == 0:
            v, mhpf, _ = headers[k]
            k += 1
            pos.append(s)
            out.append([v, pos[mhpf], 0])
            last[v] = s
        else:
            v = n + kind - 1
            out.append([v, last.get(v, 0), 0])
            last[v] = s
    return out, pos


def ref_on_timeline(fin_active, pos, kinds):
    """The reference's finalized height after each slot. A standby slot changes nothing; an active height that is
    final is the height of its slot; a standby height is final when the next active height after it is."""
    out = []
    k = 0
    cur = 0
    for kind in kinds:
        if kind == 0:
            cur = pos[fin_active[k]]
            k += 1
        out.append(cur)
    return out


def lag_at(fin, h):
    """Blocks after height h that the chain needs before a height of at least h is final (None: not within the chain)."""
    for i, f in enumerate(fin):
        if f >= h:
            return i + 1 - h
    return None


def standby_lags(fin, kinds, rnd, rounds):
    """(first slot of a round, first active slot of a round, every slot) for rounds 3 to rounds-4, as lags()."""
    firsts, first_active, alls = [], [], []
    for r in range(3, rounds - 3):
        h = r * rnd + 1
        x = lag_at(fin, h)
        if x is not None:
            firsts.append(x)
        ha = next(r * rnd + j + 1 for j in range(rnd) if kinds[r * rnd + j] == 0)
        x = lag_at(fin, ha)
        if x is not None:
            first_active.append(x)
    for h in range(3 * rnd, 7 * rnd):
        x = lag_at(fin, h)
        if x is not None:
            alls.append(x)
    return firsts, first_active, alls


def lip_expected_lag(active, standby, threshold):
    """The expected number of blocks added after the first block of a round until it is final, as the appendix of
    the proposal computes it: the first block A of a round of active + standby slots in uniform random order; the
    threshold - 1 blocks of active delegates after it give the prevotes; the last active - threshold active blocks of
    the round precommit; the remaining need = threshold - (active - threshold) precommits come from distinct active
    delegates outside M (those last active blocks and the standby delegates) in the next round. With total slots
    t and t - |M| delegates outside M, the sum over k, the blocks from M that come first, is the expected position of
    the need-th outside delegate. Returns (exact sum as a Fraction, closed form as a Fraction)."""
    t = active + standby
    late = active - threshold
    need = threshold - late
    m = late + standby
    outside = t - m
    total = fractions.Fraction(0)
    for k in range(0, m + 1):
        ways = _choose(need - 1 + k, k)
        for i in range(need):
            ways *= outside - i
        for i in range(k):
            ways *= m - i
        denom = 1
        for i in range(k + need):
            denom *= t - i
        total += (k + need) * fractions.Fraction(ways, denom)
    return (t - 1) + total, (t - 1) + fractions.Fraction(need * (t + 1), outside + 1)


def _choose(a, b):
    r = 1
    for i in range(b):
        r = r * (a - i) // (i + 1)
    return r


# The directories whose files decide the figures: this tool (harness, module adapter, vendored module) and the
# reference (chain generator, random source, scaling, tally). A record names its tree clean only if both are.
TREE_PATHS = (".", "../finality-ref")


def tree_state():
    """(commit, clean) of the tool directory and the reference it draws its chains and its tally from.
    When git fails (outside a repository, no git) the answer is ("", False) and a message goes to stderr: a tree
    whose state cannot be read is never clean, and a record cannot name its commit."""
    try:
        a = subprocess.run(["git", "-C", HERE, "rev-parse", "HEAD"], capture_output=True, text=True)
        b = subprocess.run(["git", "-C", HERE, "status", "--porcelain", "--", *TREE_PATHS], capture_output=True, text=True)
    except OSError as e:
        print("git could not be run: %s; the state of the tree is unknown" % e, file=sys.stderr)
        return "", False
    if a.returncode != 0 or b.returncode != 0 or not a.stdout.strip():
        print("git failed (rev-parse %s, status %s): %s; the state of the tree is unknown" % (
            a.returncode, b.returncode, (a.stderr + b.stderr).strip()), file=sys.stderr)
        return "", False
    return a.stdout.strip(), not b.stdout.strip()


def within_band(mean, target, percent):
    """True when mean is within percent of target, both edges inclusive, decided in exact decimal arithmetic.

    The mean is read as the shortest decimal that names the float, so the stated edges (153.45 and 156.55 for
    155 and 1 percent) count as inside; a float subtraction would put both just outside."""
    return abs(fractions.Fraction(repr(float(mean))) - target) * 100 <= target * fractions.Fraction(repr(float(percent)))


def stat_row(xs):
    m, se = mean_se(xs)
    return {"mean": round(m, 2), "std_error": round(se, 2), "samples": len(xs), "min": min(xs), "max": max(xs),
            "difference_from_155_percent": round(100.0 * (m - TARGET_FIRST_BLOCK) / TARGET_FIRST_BLOCK, 2),
            "within_tolerance": within_band(m, TARGET_FIRST_BLOCK, TOLERANCE_PERCENT)}


def cmd_figures_standby(runs, outdir, standby, allow_dirty):
    """The 101-validator figures on rounds of 101 + standby slots, from both implementations, on the seeds of the plain run."""
    commit, clean = tree_state()
    if not commit:
        print("the state of the tree cannot be read (git failed): no record is written")
        return 3
    if not clean and not allow_dirty:
        print("the tool directory or the reference has uncommitted changes: commit first, then run (or pass --allow-dirty; the record then says so)")
        return 3
    n, rounds = 101, 10
    p = scaled(n)
    rnd = n + standby
    cs, kinds_all, poss = [], [], []
    for i in range(runs):
        hs = [list(h) for h in chains.gen_headers(Rng(7000 + i), p, {"rounds": rounds})]
        kinds = standby_layout(Rng(STANDBY_SEED_BASE + i), n, standby, rounds)
        tl, pos = place_on_timeline(hs, n, kinds)
        cs.append({"seats": rnd, "threshold": p.threshold, "standby": standby, "seed": 7000 + i, "headers": tl,
                   "active": {"seats": n, "threshold": p.threshold, "headers": hs}})
        kinds_all.append(kinds)
        poss.append(pos)
    lf = lisk_fin(cs)
    series = {"ref": ([], [], []), "lisk": ([], [], [])}
    same_timeline = 0
    differing_slots = 0
    for c, th, kinds, pos in zip(cs, lf, kinds_all, poss):
        ours = ref_on_timeline(ref_side(c["active"])["fin"], pos, kinds)
        if ours == th:
            same_timeline += 1
        differing_slots += sum(1 for a, b in zip(ours, th) if a != b)
        for name, fin in (("ref", ours), ("lisk", th)):
            for acc, xs in zip(series[name], standby_lags(fin, kinds, rnd, rounds)):
                acc += xs
    exact, closed = lip_expected_lag(n, standby, p.threshold)
    rec = {"runs": runs, "seats_active": n, "standby_slots": standby, "slots_per_round": rnd, "threshold": p.threshold,
           "rounds_per_run": rounds, "target": TARGET_FIRST_BLOCK, "tolerance_percent": TOLERANCE_PERCENT,
           "seeds": "active order: Rng(7000 + i); slot order: Rng(%d + i); i below %d" % (STANDBY_SEED_BASE, runs),
           "tools": tool_versions(), "tool_commit_id": commit, "tree_clean": clean,
           "reading": "rounds of %d slots in a fresh uniform random order, %d of them standby slots whose blocks carry no votes "
                      "(the module run with %d validators that are not consensus participants); the reference's active-only tally "
                      "placed on that timeline, a standby height final when the next active height is" % (rnd, standby, standby),
           "identical_finalized_sequences_on_all_runs": same_timeline == runs, "runs_with_identical_sequences": same_timeline,
           "slots_where_sequences_differ": differing_slots,
           "proposal_expected_lag": {"exact_sum": float(exact), "closed_form": float(closed), "same": exact == closed},
           "rows": {}}
    for name, label in (("ref", "reference"), ("lisk", "module")):
        a, b, c = series[name]
        rec["rows"][label] = {"first_block_of_round": stat_row(a), "first_active_block_of_round": stat_row(b), "all_blocks": stat_row(c)}
        print("%s: first block of a round %.2f +- %.2f (%+.2f %% from 155) | first active block %.2f | all blocks %.2f" % (
            label, rec["rows"][label]["first_block_of_round"]["mean"], rec["rows"][label]["first_block_of_round"]["std_error"],
            rec["rows"][label]["first_block_of_round"]["difference_from_155_percent"],
            rec["rows"][label]["first_active_block_of_round"]["mean"], rec["rows"][label]["all_blocks"]["mean"]))
    print("identical finalized sequences on %d of %d runs; proposal's own expectation %.2f; tree clean %s at %s" % (
        same_timeline, runs, float(closed), clean, commit[:8]))
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "figures-standby.json"), "w") as f:
        json.dump(rec, f, indent=1, sort_keys=True)
        f.write("\n")
    return 0


def cmd_figures(argv):
    """The figures: 135 and about 155 (LIP-0014) at 101 validators, 71 (the same best case) at 53, from both implementations."""
    allow_dirty = "--allow-dirty" in argv
    argv = [a for a in argv if a != "--allow-dirty"]
    standby = 0
    if "--standby" in argv:
        i = argv.index("--standby")
        standby = int(argv[i + 1])
        argv = argv[:i] + argv[i + 2:]
    runs = int(argv[0]) if argv else 240
    outdir = argv[1] if len(argv) > 1 else os.path.join(HERE, "runs")
    if standby:
        return cmd_figures_standby(runs, outdir, standby, allow_dirty)
    rec = {"runs_per_figure": runs, "tools": tool_versions(), "rows": []}
    for n, label in ((101, "101 validators, threshold 68"), (53, "53 validators, threshold 36")):
        p = scaled(n)
        bc = {"seats": n, "threshold": p.threshold, "label": label}
        chain = {"seats": n, "threshold": p.threshold, "headers": best_case_chain(n)}
        ours = ref_side(chain)["fin"]
        theirs = lisk_fin([chain])[0]
        first = lambda fin: next(i + 1 for i, f in enumerate(fin) if f >= 1) - 1
        bc.update({"best_case_ref": first(ours), "best_case_lisk": first(theirs), "same_finalized_sequence": ours == theirs})
        cs = []
        rounds = 10
        for i in range(runs):
            cs.append({"seats": n, "threshold": p.threshold, "seed": 7000 + i,
                       "headers": [list(h) for h in chains.gen_headers(Rng(7000 + i), p, {"rounds": rounds})]})
        lf = lisk_fin(cs)
        f_ref, a_ref, f_lisk, a_lisk = [], [], [], []
        same = True
        for c, th in zip(cs, lf):
            ours = ref_side(c)["fin"]
            same = same and ours == th
            x, y = lags(ours, n, rounds)
            f_ref += x
            a_ref += y
            x, y = lags(th, n, rounds)
            f_lisk += x
            a_lisk += y
        bc["identical_finalized_sequences_on_all_runs"] = same
        for name, xs in (("first_block_of_round_ref", f_ref), ("all_blocks_ref", a_ref),
                         ("first_block_of_round_lisk", f_lisk), ("all_blocks_lisk", a_lisk)):
            m, se = mean_se(xs)
            bc[name] = {"mean": round(m, 2), "std_error": round(se, 2), "samples": len(xs), "min": min(xs), "max": max(xs)}
        rec["rows"].append(bc)
        print("%s: best case ref %d lisk %d | first block of a round: ref %.1f +- %.1f, lisk %.1f | all blocks: ref %.1f, lisk %.1f | identical %s (%d runs)" % (
            label, bc["best_case_ref"], bc["best_case_lisk"], bc["first_block_of_round_ref"]["mean"], bc["first_block_of_round_ref"]["std_error"],
            bc["first_block_of_round_lisk"]["mean"], bc["all_blocks_ref"]["mean"], bc["all_blocks_lisk"]["mean"], same, runs))
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "figures.json"), "w") as f:
        json.dump(rec, f, indent=1, sort_keys=True)
        f.write("\n")
    return 0


def cmd_chain_file(argv):
    setname, path = argv[0], argv[1]
    seats, count, base, rounds, profiles = SETS[setname]
    with open(path, "w") as f:
        for i in range(count):
            c = make_chain(setname, i)
            f.write(json.dumps(c, separators=(",", ":")) + "\n")
    print("wrote %d chains of set %s to %s" % (count, setname, path))
    return 0


def main(argv):
    if not argv or argv[0] not in ("chains", "chain-file", "sets", "figures"):
        print(__doc__)
        return 1
    if argv[0] == "sets":
        for k, (seats, count, base, rounds, profiles) in SETS.items():
            print(k, seats, count, base, rounds, [p[0] for p in profiles])
        return 0
    return {"chains": cmd_chains, "chain-file": cmd_chain_file, "figures": cmd_figures}[argv[0]](argv[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
