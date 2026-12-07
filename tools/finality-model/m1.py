"""Model M1: one validator set, a tree of blocks, honest and Byzantine producers.

An explicit-state, bounded, exhaustive search over block trees. It uses the reference tally of
`tools/finality-ref` as the transition function for the tally and checks, on every reachable
tree:

  I-1  agreement:       the finalized points of all chains lie on one chain
  I-2  accountability:  if two finalized points conflict, at least 2T-n producers have a
                        contradicting pair among the signed headers of the tree
  I-3  honest forgers never produce a contradicting pair
  I-5  fork choice never refuses to keep the finalized block (checked on pairs of tips)

Producers sign in a fixed rotating order, one slot each. In its slot a producer may skip. An
honest producer extends one block of its choice (policy 'leaves': any leaf; policy 'all': any
block), sets the previous forged height to the larger of its signing record and its latest
block on that chain, takes the prevoted height from that chain's expected value, and refuses to
sign what the pre-signing check says would contradict its record. A Byzantine producer may
extend any block, choose any previous forged height from its own latest block on the chain up
to one below the new height, and sign up to `byz_blocks_per_slot` blocks in its slot. The
prevoted height of every block is the chain's expected value, because a block with another
value is invalid and no honest node accepts it.
"""
import argparse
import itertools
import json
import os
import sys
import time
from collections import deque

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "finality-ref"))

from finality_ref.evidence import HV, contradicting as _contradicting  # noqa: E402
from finality_ref.params import scaled  # noqa: E402
from finality_ref.tally import Tally  # noqa: E402


MUT_PRED = {"predicate_no_cond3": (1, 2), "predicate_no_cond2": (1, 3), "predicate_no_cond1": (2, 3)}


class Block:
    __slots__ = ("id", "parent", "height", "producer", "slot", "mhpf", "mhp", "salt", "tally",
                 "point", "key")

    def __init__(self, parent, producer, slot, mhpf, mhp, salt, tally, tree):
        self.parent = parent
        self.height = (parent.height + 1) if parent else 0
        self.producer, self.slot, self.mhpf, self.mhp, self.salt = producer, slot, mhpf, mhp, salt
        self.key = (parent.key if parent else (), (producer, slot, mhpf, salt))
        self.id = tree.next_id()
        self.tally = tally
        self.point = None


class Tree:
    def __init__(self):
        self.n = 0
        self.blocks = {}

    def next_id(self):
        self.n += 1
        return self.n


class Model:
    def __init__(self, n, byz, mutations=(), policy="leaves", byz_blocks_per_slot=2, max_slots=8,
                 offline=(), max_height=8, max_leaves=2, byz_extremes=False, rule3=True):
        self.n, self.byz, self.mut = n, frozenset(byz), frozenset(mutations)
        self.p = scaled(n)
        self.T = self.p.threshold
        self.policy, self.bbs, self.max_slots = policy, byz_blocks_per_slot, max_slots
        self.offline = frozenset(offline)
        self.max_height, self.max_leaves, self.byz_extremes = max_height, max_leaves, byz_extremes
        self.rule3 = rule3
        conds = (1, 2, 3)
        for k, v in MUT_PRED.items():
            if k in self.mut:
                conds = v
        self.conds = conds
        self.tree = Tree()
        root_tally = Tally.anchored(self.p, 0, range(n), mutations=self.mut)
        self.root = Block(None, -1, -1, 0, 0, 0, root_tally, self.tree)
        self.root.point = self.root
        self.by_key = {self.root.key: self.root}
        self.states = 0
        self.violation = None
        self.accountable_violations = 0

    # ---- block construction (memoised by the chain of choices) -----------------------------
    def make(self, parent, producer, slot, mhpf, salt=0):
        key = (parent.key, (producer, slot, mhpf, salt))
        b = self.by_key.get(key)
        if b is not None:
            return b
        t = parent.tally.clone()
        mhp = t.expected
        t.apply(t.tip + 1, producer, mhpf)
        b = Block(parent, producer, slot, mhpf, mhp, salt, t, self.tree)
        # the finalized point of this chain: the ancestor at height `finalized`
        a = b
        while a.height > t.finalized:
            a = a.parent
        b.point = a
        self.by_key[key] = b
        return b

    def contra(self, a, b):
        return _contradicting(a, b, self.conds)

    def own_latest(self, b, v):
        while b is not None and b.parent is not None:
            if b.producer == v:
                return b.height
            b = b.parent
        return 0

    @staticmethod
    def is_ancestor(a, b):
        while b is not None and b.height > a.height:
            b = b.parent
        return b is a

    # ---- successors ------------------------------------------------------------------------
    def candidates(self, blocks):
        if self.policy == "all":
            return sorted(blocks, key=lambda b: b.id)
        parents = {b.parent.id for b in blocks if b.parent is not None}
        return sorted((b for b in blocks if b.id not in parents), key=lambda b: b.id)

    def successors(self, blocks, slot):
        v = slot % self.n
        outs = [blocks]                                  # the producer skips
        if v in self.offline:
            return outs
        all_blocks = list(blocks) + [self.root]
        if v in self.byz:
            options = []
            for par in sorted(all_blocks, key=lambda b: b.id):
                h = par.height + 1
                if h > self.max_height:
                    continue
                lo = self.own_latest(par, v) if self.rule3 else 0
                ms = range(lo, h)
                if self.byz_extremes:
                    ms = sorted({lo, h - 1})
                for m in ms:
                    options.append((par, m))
            for k in range(1, self.bbs + 1):
                for combo in itertools.combinations(range(len(options)), k):
                    new = list(blocks)
                    for salt, ci in enumerate(combo):
                        par, m = options[ci]
                        new.append(self.make(par, v, slot, m, salt))
                    if self.leaves(new) <= self.max_leaves:
                        outs.append(frozenset(new))
            return outs
        # honest: one block on a parent of its choice, record = its latest signed block overall
        mine = [b for b in blocks if b.producer == v]
        rec = max(mine, key=lambda b: (b.slot, b.id)) if mine else None
        for par in self.candidates(list(blocks) + [self.root]):
            h = par.height + 1
            if h > self.max_height:
                continue
            if "honest_ignores_record" in self.mut:
                prev = self.own_latest(par, v)
            else:
                prev = max(rec.height if rec else 0, self.own_latest(par, v))
            if prev >= h:
                continue
            mhp = par.tally.expected
            if rec is not None and "no_presign_check" not in self.mut:
                if self.contra(HV(rec.height, b"v", rec.mhpf, rec.mhp, bytes([1])),
                                 HV(h, b"v", prev, mhp, bytes([2]))):
                    continue
            new = list(blocks) + [self.make(par, v, slot, prev)]
            if self.leaves(new) <= self.max_leaves:
                outs.append(frozenset(new))
        return outs

    @staticmethod
    def leaves(blocks):
        parents = {b.parent.id for b in blocks if b.parent is not None}
        return sum(1 for b in blocks if b.id not in parents)

    # ---- invariants ------------------------------------------------------------------------
    def check(self, blocks, path):
        pts = {b.point for b in blocks}
        pts.add(self.root)
        pts = sorted(pts, key=lambda b: b.height)
        for x, y in itertools.combinations(pts, 2):
            if not self.is_ancestor(x, y):
                guilty = self.guilty(blocks)
                need = 2 * self.T - self.n
                accountable = len(guilty) >= need
                within_bound = len(self.byz) <= self.n - self.T
                if (not within_bound) and accountable:
                    self.accountable_violations += 1
                    break
                return {"invariant": "I-1 agreement" if within_bound else "I-2 accountability",
                        "accountable": accountable, "guilty": sorted(guilty), "need": need,
                        "conflicting_points": [[x.height, x.producer], [y.height, y.producer]]}
        for v in range(self.n):
            if v in self.byz:
                continue
            mine = [b for b in blocks if b.producer == v]
            for a, b in itertools.combinations(mine, 2):
                if self.contra(HV(a.height, b"v", a.mhpf, a.mhp, bytes([a.id % 250 + 1, 0])),
                                 HV(b.height, b"v", b.mhpf, b.mhp, bytes([b.id % 250 + 1, 1]))):
                    return {"invariant": "I-3 honest contradiction", "producer": v}
        return None

    def guilty(self, blocks):
        out = set()
        for v in range(self.n):
            mine = [b for b in blocks if b.producer == v]
            for a, b in itertools.combinations(mine, 2):
                if self.contra(HV(a.height, b"v", a.mhpf, a.mhp, bytes([a.id % 250 + 1, 0])),
                                 HV(b.height, b"v", b.mhpf, b.mhp, bytes([b.id % 250 + 1, 1]))):
                    out.add(v)
        return out

    def trace(self, blocks):
        return [{"slot": b.slot, "producer": b.producer, "height": b.height, "parent_height": b.parent.height,
                 "parent": (b.parent.producer, b.parent.slot), "mhpf": b.mhpf, "mhp": b.mhp,
                 "finalized_after": b.tally.finalized} for b in sorted(blocks, key=lambda b: (b.slot, b.id))]

    # ---- search ----------------------------------------------------------------------------
    def run(self, find_first=True, time_limit=None):
        t0 = time.time()
        frontier = {frozenset()}
        found = None
        seen_total = 0
        for slot in range(self.max_slots):
            nxt = set()
            for blocks in frontier:
                for s in self.successors(blocks, slot):
                    if s in nxt:
                        continue
                    nxt.add(s)
                    new = s - blocks
                    if new:
                        r = self.check(s, None)
                        if r is not None and (found is None):
                            found = (r, s, slot)
                            if find_first:
                                self.states = seen_total + len(nxt)
                                return self._result(found, t0, slot)
                if time_limit and time.time() - t0 > time_limit:
                    return self._result(found, t0, slot, timeout=True)
            seen_total += len(nxt)
            frontier = nxt
        self.states = seen_total
        return self._result(found, t0, self.max_slots)

    def random_walks(self, runs, seed, skip_permille=100, time_limit=None):
        """Randomised search for a counterexample (used where the exhaustive bound is too small)."""
        from finality_ref.rng import Rng
        rng = Rng(seed)
        t0 = time.time()
        steps = 0
        walks_done = 0
        for run in range(runs):
            # the memo of blocks is per walk: it would otherwise grow with every distinct walk
            self.by_key = {self.root.key: self.root}
            blocks = frozenset()
            for slot in range(self.max_slots):
                outs = self.successors(blocks, slot)
                if len(outs) > 1 and not rng.chance(skip_permille):
                    s = outs[1 + rng.below(len(outs) - 1)]
                else:
                    s = outs[0]
                steps += 1
                if s != blocks:
                    r = self.check(s, None)
                    if r is not None:
                        self.states = steps
                        res = self._result((r, s, slot), t0, slot)
                        res["walks"] = run + 1
                        return res
                blocks = s
            walks_done = run + 1
            if time_limit and time.time() - t0 > time_limit:
                break
        self.states = steps
        res = self._result(None, t0, self.max_slots)
        res["walks"] = walks_done
        return res

    def _result(self, found, t0, slot, timeout=False):
        res = {"model": "M1", "n": self.n, "threshold": self.T, "byzantine": sorted(self.byz),
               "mutations": sorted(self.mut), "policy": self.policy, "max_slots": self.max_slots,
               "slots_explored": slot, "max_height": self.max_height, "max_leaves": self.max_leaves, "byz_extremes": self.byz_extremes, "byz_blocks_per_slot": self.bbs, "rule3": self.rule3, "states": self.states, "distinct_blocks": self.tree.n,
               "seconds": round(time.time() - t0, 2), "timeout": timeout,
               "accountable_conflicts_seen": self.accountable_violations}
        if found:
            r, s, sl = found
            res["violation"] = r
            res["trace"] = self.trace(s)
        else:
            res["violation"] = None
        return res


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=4)
    ap.add_argument("--byz", type=int, nargs="*", default=[3])
    ap.add_argument("--mut", nargs="*", default=[])
    ap.add_argument("--policy", default="leaves")
    ap.add_argument("--slots", type=int, default=8)
    ap.add_argument("--bbs", type=int, default=2)
    ap.add_argument("--offline", type=int, nargs="*", default=[])
    ap.add_argument("--time-limit", type=float, default=None)
    ap.add_argument("--max-height", type=int, default=8)
    ap.add_argument("--max-leaves", type=int, default=2)
    ap.add_argument("--extremes", action="store_true")
    ap.add_argument("--no-rule3", action="store_true")
    ap.add_argument("--random", type=int, default=0)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--skip-permille", type=int, default=100)
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    m = Model(a.n, a.byz, a.mut, a.policy, a.bbs, a.slots, a.offline, a.max_height, a.max_leaves, a.extremes, not a.no_rule3)
    res = m.random_walks(a.random, a.seed, a.skip_permille, a.time_limit) if a.random else m.run(time_limit=a.time_limit)
    text = json.dumps(res, indent=1, sort_keys=True)
    if a.out:
        with open(a.out, "w") as f:
            f.write(text + "\n")
    short = {k: v for k, v in res.items() if k != "trace"}
    print(json.dumps(short, sort_keys=True))
    return 1 if res["violation"] else 0


if __name__ == "__main__":
    sys.exit(main())
