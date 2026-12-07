"""The implied-vote tally: prevotes, precommits, finality and the expected prevoted height.

A validator is an integer id here (an account in the node). Heights are u32. The tally reads
only (height, producer, max_height_previously_forged) of each header; the header's own
max_height_prevoted is checked against `expected_mhp` by the validity rule, not counted.

Two switches exist for the model checker's mutation runs and are never used by the vectors:
`mutations`, a set of names listed in MUTATIONS.
"""
import hashlib
import struct
from dataclasses import dataclass
from typing import Dict, FrozenSet, Iterable, List, Optional, Tuple

from .params import Overflow, Params, U32_MAX

MUTATIONS = (
    "threshold_floor",            # use floor(2n/3) instead of floor(2n/3)+1
    "precommit_after_prevote",    # count a header's precommits after its own prevotes
    "no_own_prevote_floor",       # precommits are not limited to heights the validator prevoted here
    "no_mhpf_lower_bound",        # prevotes ignore max_height_previously_forged
    "no_ownlatest_floor",         # drop the ownLatest+1 and maxPrevoted+1 prevote floors
    "expected_mhp_not_sticky",    # expected MHP recomputed from the window only
    "reach_two_rounds",           # reach of two rounds instead of three
    "precommit_end_at_mhp",       # precommit range ends at the header's own MHP (needs `mhp`)
)


class TallyError(Exception):
    pass


class TallyOverflow(TallyError, Overflow):
    """A height that would not fit in an unsigned 32-bit value."""


@dataclass
class VState:
    seat_start: int
    max_prevoted: int = 0
    max_precommitted: int = 0
    last_own: int = 0
    own_blocks: List[Tuple[int, int]] = None

    def __post_init__(self):
        if self.own_blocks is None:
            self.own_blocks = []

    def copy(self) -> "VState":
        return VState(self.seat_start, self.max_prevoted, self.max_precommitted, self.last_own,
                      list(self.own_blocks))


@dataclass
class Applied:
    """Undo record of one apply or one seat change."""
    kind: str
    tip_before: int
    tip_after: int
    finalized: int
    expected: int
    counts: Dict[int, Tuple[Optional[int], Optional[int]]]
    validator: Optional[int] = None
    vstate: Optional[VState] = None
    removed: Optional[Dict[int, Optional[VState]]] = None
    pruned_lists: Optional[Dict[int, List[Tuple[int, int]]]] = None


def precommit_floor(own_blocks, mhpf: int, finalized: int, lo_reach: int) -> int:
    """The own-prevote floor: walk back through the validator's own blocks on this chain, each
    block naming the previous one in its max_height_previously_forged, while the walk stays
    above the finalized height and inside the reach. The first precommit height is one above
    the point where the walk stops."""
    own = dict(own_blocks)
    n = mhpf
    while n > finalized and n >= lo_reach and n in own:
        n = own[n]
    return n + 1


class Tally:
    def __init__(self, params: Params, anchor: int, members: Iterable[int],
                 mutations: FrozenSet[str] = frozenset()):
        self.p = params
        self.mut = frozenset(mutations)
        if not 0 <= anchor < U32_MAX:       # the first seat height anchor + 1 must fit as well
            raise TallyOverflow("anchor %d leaves no height above it" % anchor)
        self.anchor = anchor
        self.finalized = anchor
        self.expected = anchor
        self.tip = anchor
        self.prevotes: Dict[int, int] = {}
        self.precommits: Dict[int, int] = {}
        self.val: Dict[int, VState] = {m: VState(seat_start=anchor + 1) for m in members}
        if len(self.val) != len(list(self.val)):
            raise TallyError("duplicate member")

    @classmethod
    def anchored(cls, params: Params, anchor: int, members: Iterable[int], tip: Optional[int] = None,
                 **kw) -> "Tally":
        """A tally with an anchor block that is final by rule. `tip` is the chain tip when it is
        above the anchor (a recovery anchors below the transition parent); heights between the
        anchor and the tip hold no votes yet and receive them from later headers as usual."""
        members = list(members)
        if len(set(members)) != len(members):
            raise TallyError("duplicate member")
        t = cls(params, anchor, members, **kw)
        if tip is not None:
            if tip < anchor:
                raise TallyError("tip below the anchor")
            t.tip = tip
        return t

    # ---- parameters under mutation -------------------------------------------------------
    def _t(self) -> int:
        t = self.p.threshold
        if "threshold_floor" in self.mut:
            t = (2 * self.p.seats) // 3
        return t

    def _w(self) -> int:
        if "reach_two_rounds" in self.mut:
            return 2 * self.p.round_slots - 1
        return self.p.reach

    # ---- reads ----------------------------------------------------------------------------
    def finalized_height(self) -> int:
        return self.finalized

    def expected_max_height_prevoted(self) -> int:
        return self.expected

    def check_mhp(self, mhp: int) -> bool:
        return mhp == self.expected

    # ---- apply ----------------------------------------------------------------------------
    def apply(self, height: int, producer: int, mhpf: int, mhp: Optional[int] = None) -> Applied:
        W, T = self._w(), self._t()
        if height > U32_MAX:
            raise TallyOverflow("height overflows u32")
        if height != self.tip + 1:
            raise TallyError("non-contiguous height")
        if mhpf < 0 or mhpf >= height:
            raise TallyError("max_height_previously_forged must be below the height")
        v = self.val.get(producer)
        if v is None:
            raise TallyError("producer not seated")
        h = height
        lo_reach = max(0, h - W)
        touched: Dict[int, Tuple[Optional[int], Optional[int]]] = {}

        def touch(j):
            if j not in touched:
                touched[j] = (self.prevotes.get(j), self.precommits.get(j))

        undo = Applied("apply", self.tip, h, self.finalized, self.expected, touched,
                       validator=producer, vstate=v.copy())

        # 1. The own-prevote floor.
        if "no_own_prevote_floor" in self.mut:
            floor = 0
        else:
            floor = precommit_floor(v.own_blocks, mhpf, self.finalized, lo_reach)

        def do_precommits():
            lo = max(v.max_precommitted + 1, floor, lo_reach, v.seat_start, self.finalized + 1)
            last = None
            end = h
            if "precommit_end_at_mhp" in self.mut and mhp is not None:
                end = min(h, mhp + 1)
            for j in range(lo, end):
                if self.prevotes.get(j, 0) >= T:
                    touch(j)
                    self.precommits[j] = self.precommits.get(j, 0) + 1
                    last = j
            if last is not None:
                v.max_precommitted = last

        def do_prevotes():
            lo = max(lo_reach, v.seat_start, self.finalized + 1)
            if "no_mhpf_lower_bound" not in self.mut:
                lo = max(lo, mhpf + 1)
            if "no_ownlatest_floor" not in self.mut:
                lo = max(lo, v.last_own + 1, v.max_prevoted + 1)
            updated = []
            for j in range(lo, h + 1):
                touch(j)
                self.prevotes[j] = self.prevotes.get(j, 0) + 1
                updated.append(j)
            v.max_prevoted = h
            v.last_own = h
            v.own_blocks.append((h, mhpf))
            return updated

        # 2 and 3. Precommits first, prevotes second (or the reverse under mutation).
        if "precommit_after_prevote" in self.mut:
            updated = do_prevotes()
            do_precommits()
        else:
            do_precommits()
            updated = do_prevotes()
        self.tip = h

        # 4. Finality.
        newly = [j for j in touched if self.precommits.get(j, 0) >= T and j > self.finalized]
        if newly:
            self.finalized = max(self.finalized, max(newly))

        # 5. Expected max height prevoted, sticky.
        if "expected_mhp_not_sticky" in self.mut:
            cand = [j for j, c in self.prevotes.items() if c >= T and j >= lo_reach]
            self.expected = max(cand) if cand else self.anchor
        else:
            cand = [j for j in updated if self.prevotes.get(j, 0) >= T]
            if cand:
                self.expected = max(self.expected, max(cand))

        # Prune: counts and own blocks outside (finalized, tip] and the reach.
        for j in list(self.prevotes.keys() | self.precommits.keys()):
            if j <= self.finalized or j < lo_reach:
                touch(j)
                self.prevotes.pop(j, None)
                self.precommits.pop(j, None)
        pruned = {}
        for k, s_ in self.val.items():
            if not s_.own_blocks:
                continue
            keep = [(bh, bm) for bh, bm in s_.own_blocks if bh > self.finalized and bh >= lo_reach]
            if len(keep) != len(s_.own_blocks):
                if k != producer:
                    pruned[k] = s_.own_blocks
                s_.own_blocks = keep
        undo.pruned_lists = pruned
        return undo

    # ---- revert ---------------------------------------------------------------------------
    def revert(self, u: Applied) -> None:
        if u.tip_after != self.tip:
            raise TallyError("revert out of order")
        if u.kind == "apply":
            for j, (pv, pc) in u.counts.items():
                for d, old in ((self.prevotes, pv), (self.precommits, pc)):
                    if old is None:
                        d.pop(j, None)
                    else:
                        d[j] = old
            for k, lst in (u.pruned_lists or {}).items():
                self.val[k].own_blocks = lst
            self.val[u.validator] = u.vstate
        else:
            for k, old in u.removed.items():
                if old is None:
                    self.val.pop(k, None)
                else:
                    self.val[k] = old
        self.tip, self.finalized, self.expected = u.tip_before, u.finalized, u.expected

    def pass_over(self, height: int, producer: int, mhpf: int) -> None:
        """The header at the next height is passed over with no votes (a proof's header whose producer signs under a key
        update the verifier does not yet hold as the chain's, specification section 15): only the tip moves. The checks of
        `apply` stand: a contiguous height, a previous forged height below it, a seated producer."""
        if not height <= U32_MAX:
            raise TallyOverflow("height overflows u32")
        if height != self.tip + 1:
            raise TallyError("non-contiguous height")
        if not 0 <= mhpf < height:
            raise TallyError("max_height_previously_forged must be below the height")
        if producer not in self.val:
            raise TallyError("producer not seated")
        self.tip = height

    # ---- set change -----------------------------------------------------------------------
    def seat_change(self, leaving: int, entering: int, first_height: int) -> Applied:
        """Replace one member at a round start. The entering member votes from `first_height`."""
        if leaving not in self.val or entering in self.val:
            raise TallyError("bad seat change")
        if not 0 < first_height <= U32_MAX:
            raise TallyOverflow("first height overflows u32")
        removed = {leaving: self.val[leaving], entering: None}
        u = Applied("seat", self.tip, self.tip, self.finalized, self.expected, {}, removed=removed)
        del self.val[leaving]
        self.val[entering] = VState(seat_start=first_height)
        return u

    # ---- digest ---------------------------------------------------------------------------
    def digest(self) -> bytes:
        b = bytearray(b"FRTALLY1")
        b += struct.pack("<IIII", self.anchor, self.finalized, self.expected, self.tip)
        js = sorted(j for j in self.prevotes.keys() | self.precommits.keys()
                    if self.prevotes.get(j, 0) or self.precommits.get(j, 0))
        b += struct.pack("<I", len(js))
        for j in js:
            b += struct.pack("<III", j, self.prevotes.get(j, 0), self.precommits.get(j, 0))
        ids = sorted(self.val)
        b += struct.pack("<I", len(ids))
        for i in ids:
            s = self.val[i]
            b += struct.pack("<IIIIII", i, s.max_prevoted, s.max_precommitted, s.seat_start,
                             s.last_own, len(s.own_blocks))
            for bh, bm in s.own_blocks:
                b += struct.pack("<II", bh, bm)
        return hashlib.sha256(bytes(b)).digest()

    def window(self) -> Dict[str, Dict[int, int]]:
        return {"prevotes": {j: c for j, c in sorted(self.prevotes.items()) if c},
                "precommits": {j: c for j, c in sorted(self.precommits.items()) if c}}

    def clone(self) -> "Tally":
        t = Tally(self.p, self.anchor, [], self.mut)
        t.finalized, t.expected, t.tip = self.finalized, self.expected, self.tip
        t.prevotes, t.precommits = dict(self.prevotes), dict(self.precommits)
        t.val = {k: s.copy() for k, s in self.val.items()}
        return t
