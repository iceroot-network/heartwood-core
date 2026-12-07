"""Abstract chains: a stream of (producer, max_height_previously_forged, max_height_prevoted)
along one chain, produced by random schedules, and the replay that records what the tally says.

Profile keys (all optional): rounds, offline (count offline all the time), miss (permille of
missed slots), switch (permille of honest blocks whose previous forged height comes from another
branch), byz (number of Byzantine producers), lowball (permille of blocks that break the
latest-block bound, only meaningful for shadow chains), bad_mhp (permille of blocks with a wrong
max_height_prevoted), stalls (list of [from_round, to_round, extra_offline]).
"""
from typing import Dict, List, Tuple

from .params import Params
from .rng import Rng
from .tally import Tally


def gen_headers(rng: Rng, p: Params, profile: Dict) -> List[Tuple[int, int, int]]:
    n = p.seats
    members = list(range(n))
    rounds = profile.get("rounds", 6)
    byz = set(rng.sample(members, profile.get("byz", 0)))
    offline_base = set(rng.sample(members, profile.get("offline", 0)))
    miss = profile.get("miss", 0)
    switch = profile.get("switch", 0)
    lowball = profile.get("lowball", 0)
    bad_mhp = profile.get("bad_mhp", 0)
    stalls = profile.get("stalls", [])
    t = Tally.anchored(p, 0, members)
    last_own: Dict[int, int] = {}
    out: List[Tuple[int, int, int]] = []
    for r in range(rounds):
        extra = set()
        for a, b, k in stalls:
            if a <= r < b:
                extra |= set(rng.sample([m for m in members if m not in offline_base], k))
        order = rng.shuffle(members)
        for v in order:
            if v in offline_base or v in extra or rng.chance(miss):
                continue
            h = t.tip + 1
            last = last_own.get(v, 0)
            if v in byz and not rng.chance(150):
                mhpf = last + rng.below(h - last) if h - last > 0 else last
            else:
                mhpf = last
                if h - 1 > last and rng.chance(switch):
                    mhpf = last + 1 + rng.below(h - 1 - last)
            if last > 0 and rng.chance(lowball):
                mhpf = rng.below(last)
            mhp = t.expected + 1 if rng.chance(bad_mhp) else t.expected
            t.apply(h, v, mhpf)
            last_own[v] = h
            out.append((v, mhpf, mhp))
    return out


def replay(p: Params, headers: List[Tuple[int, int, int]], anchor: int = 0,
           members=None, digest_at=(), window_at=()) -> Dict:
    """Run the tally over `headers`; return per-step finalized heights, expected heights, the
    indexes whose max_height_prevoted was not the expected value, and digests."""
    t = Tally.anchored(p, anchor, range(p.seats) if members is None else members)
    fin, exp, bad, dig, win = [], [], [], {}, {}
    digest_at, window_at = set(digest_at), set(window_at)
    if -1 in digest_at:
        dig["-1"] = t.digest()[:8].hex()
    for i, (v, mhpf, mhp) in enumerate(headers):
        if mhp != t.expected:
            bad.append(i)
        t.apply(t.tip + 1, v, mhpf)
        fin.append(t.finalized)
        exp.append(t.expected)
        if i in digest_at:
            dig[str(i)] = t.digest()[:8].hex()
        if i in window_at:
            w = t.window()
            win[str(i)] = {"prevotes": [[j, c] for j, c in w["prevotes"].items()],
                           "precommits": [[j, c] for j, c in w["precommits"].items()]}
    return {"finalized": fin, "expected": exp, "mhp_invalid": bad, "digests": dig, "windows": win}


def revert_run(p: Params, headers, reverts, anchor: int = 0, members=None) -> List[list]:
    """Apply the headers; after header `at` revert the last `k` of them, record the digest, apply them
    again and record the digest. Returns [[at, k, digest after the revert, digest after the reapply]].
    The first digest must equal the forward digest at `at - k` and the second the one at `at`."""
    t = Tally.anchored(p, anchor, range(p.seats) if members is None else members)
    plan: Dict[int, List[int]] = {}
    for at, k in reverts:
        plan.setdefault(at, []).append(k)
    out, undos = [], []
    last = max(plan) if plan else -1
    for i, (v, mhpf, _) in enumerate(headers):
        if i > last:
            break
        undos.append(t.apply(t.tip + 1, v, mhpf))
        for k in plan.get(i, []):
            for _ in range(k):
                t.revert(undos.pop())
            after_revert = t.digest()[:8].hex()
            for j in range(i - k + 1, i + 1):
                v2, m2, _ = headers[j]
                undos.append(t.apply(t.tip + 1, v2, m2))
            out.append([i, k, after_revert, t.digest()[:8].hex()])
    return out


def check_revert_plan(p: Params, headers, reverts, anchor=0, members=None) -> bool:
    """Apply, revert and re-apply as the plan says; every digest must match the forward run."""
    t = Tally.anchored(p, anchor, range(p.seats) if members is None else members)
    fwd = {-1: t.digest()}
    undos = []
    for i, (v, mhpf, _) in enumerate(headers):
        undos.append(t.apply(t.tip + 1, v, mhpf))
        fwd[i] = t.digest()
    # replay with reverts at the listed points
    t = Tally.anchored(p, anchor, range(p.seats) if members is None else members)
    undos = []
    plan = {}
    for i, k in reverts:
        plan.setdefault(i, []).append(k)
    for i, (v, mhpf, _) in enumerate(headers):
        undos.append(t.apply(t.tip + 1, v, mhpf))
        for k in plan.get(i, []):
            back = []
            for _ in range(k):
                back.append(undos.pop())
                t.revert(back[-1])
            if t.digest() != fwd[i - k]:
                return False
            for j in range(i - k + 1, i + 1):
                v2, m2, _ = headers[j]
                undos.append(t.apply(t.tip + 1, v2, m2))
            if t.digest() != fwd[i]:
                return False
    return True
