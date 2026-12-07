"""The tally in the consensus state digest and in the undo record of a block (docs/spec/state.md:
"The finality section" and "The undo record of a block: the tally part").

The byte layouts follow docs/spec/state.md (the finality section, the tally part of the undo record and of the chain record).

The vectors' validator is a small integer (docs/finality.md 6.1). Here it becomes a 32-byte account
through `account_of`; the default, `account_of_id`, writes the integer big-endian into the last four
bytes and leaves the others zero, so that the byte order of the accounts is the order of the integers.

* `tally_record(t)`: the canonical bytes of a tally; `tally_digest(t)`: their tagged hash, the payload of
  the ninth section `finality` of CSD-2.
* `height_digest(height, eight, finality)`: CSD-2's height digest from the eight section hashes, and the
  ninth from the finality payload when the height is at or above the lift (`finality` is None below it
  and on a chain without the key: the digest is then the one of the eight sections, byte for byte).
* `block_undo(ops)`: the tally part of a block's undo record from the reference's per-operation undo
  records (the seat changes of a round start, then the header); `encode_undo`, `decode_undo`;
  `revert_block` takes a block back through the decoded part.
"""
import struct
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .hashing import th
from .params import Params, U32_MAX
from .tally import Applied, Tally, VState

TAG_TALLY = b"heartwood/finality-tally/v1"
TAG_CSD_SECTION = b"heartwood/csd2/section/v1"
TAG_CSD_HEIGHT = b"heartwood/csd2/height/v1"
TAG_CSD_CHAIN = b"heartwood/csd2/chain/v1"
SECTION_NAMES = ("blocks", "supply", "rounds", "missed", "accounts", "validators", "key_index", "names")
FINALITY = "finality"
UNDO_FORM = 1


class UndoMalformed(ValueError):
    """A stored tally part that a reader refuses (state.md, the reader's checks)."""


def account_of_id(i: int) -> bytes:
    if not 0 <= i <= U32_MAX:
        raise ValueError("id %d is not a u32" % i)
    return bytes(28) + struct.pack(">I", i)


def id_of_account(a: bytes) -> int:
    if len(a) != 32 or any(a[:28]):
        raise ValueError("not an account of the vector convention")
    return struct.unpack(">I", a[28:])[0]


def _u32(x: int) -> bytes:
    if not 0 <= x <= U32_MAX:
        raise ValueError("%d is not a u32" % x)
    return struct.pack("<I", x)


def _accounts(t: Tally, account_of: Callable[[int], bytes]) -> List[Tuple[bytes, VState]]:
    rows = sorted((account_of(i), s) for i, s in t.val.items())
    if any(a == b for (a, _), (b, _) in zip(rows, rows[1:])):
        raise ValueError("two validators share an account")
    return rows


def _own(blocks: Sequence[Tuple[int, int]]) -> bytes:
    return _u32(len(blocks)) + b"".join(_u32(bh) + _u32(bm) for bh, bm in blocks)


def _votes(s: VState) -> bytes:
    return _u32(s.max_prevoted) + _u32(s.max_precommitted) + _u32(s.seat_start) + _u32(s.last_own) + _own(s.own_blocks)


# ---- the finality section ------------------------------------------------------------------------

def tally_record(t: Tally, account_of: Callable[[int], bytes] = account_of_id) -> bytes:
    """anchor, finalized, expected, tip; the heights with a count; the seated validators by account."""
    b = bytearray(_u32(t.anchor) + _u32(t.finalized) + _u32(t.expected) + _u32(t.tip))
    js = sorted(j for j in t.prevotes.keys() | t.precommits.keys()
                if t.prevotes.get(j, 0) or t.precommits.get(j, 0))
    b += _u32(len(js))
    for j in js:
        b += _u32(j) + _u32(t.prevotes.get(j, 0)) + _u32(t.precommits.get(j, 0))
    rows = _accounts(t, account_of)
    b += _u32(len(rows))
    for a, s in rows:
        b += a + _votes(s)
    return bytes(b)


def tally_digest(t: Tally, account_of: Callable[[int], bytes] = account_of_id) -> bytes:
    """The finality section's payload: TH("heartwood/finality-tally/v1", tally record)."""
    return th(TAG_TALLY, tally_record(t, account_of))


def section_hash(name: str, payload: bytes) -> bytes:
    nb = name.encode("ascii")
    return th(TAG_CSD_SECTION, bytes([len(nb)]) + nb + payload)


def height_digest(height: int, eight: Sequence[bytes], finality: Optional[bytes] = None) -> bytes:
    """CSD-2's height digest. `eight` are the hashes of the eight sections in their order; `finality`
    is the finality section's payload from the lift on and None before it (and on every height of a
    chain without the key), where the digest is the eight-section one."""
    if len(eight) != 8 or any(len(h) != 32 for h in eight):
        raise ValueError("eight 32-byte section hashes")
    hashes = list(eight)
    if finality is not None:
        if len(finality) != 32:
            raise ValueError("the finality payload is 32 bytes")
        hashes.append(section_hash(FINALITY, finality))
    return th(TAG_CSD_HEIGHT, _u32(height) + b"".join(hashes))


def chain_digest(prev: bytes, height_digest_: bytes) -> bytes:
    return th(TAG_CSD_CHAIN, prev + height_digest_)


def lift_height(fields_from_entry_height: Optional[int]) -> Optional[int]:
    """The lift: the first block above the genesis block under the key's entry (state.md). None for a
    chain without the key. The key is accepted only in the entry at height 1 (the configuration loader
    refuses it in any other entry), so the lift is height 2; any other entry is refused here too rather
    than given a lift the specification does not define."""
    if fields_from_entry_height is None:
        return None
    if fields_from_entry_height != 1:
        raise ValueError("finality.fieldsFrom is accepted only in the entry at height 1")
    return fields_from_entry_height + 1


def written(height: int, lift: Optional[int]) -> bool:
    """Whether the finality section and the tally part of the undo record exist at `height`."""
    return lift is not None and height >= lift


# ---- the tally part of a block's undo record --------------------------------------------------------

@dataclass
class BlockUndo:
    """What reverting one block takes back from the tally, with accounts (state.md)."""
    finalized: int
    expected: int
    leaving: List[Tuple[bytes, VState]] = field(default_factory=list)
    entering: List[bytes] = field(default_factory=list)
    counts: List[Tuple[int, Optional[Tuple[int, int]]]] = field(default_factory=list)
    producer: bytes = bytes(32)
    before: VState = None
    pruned: List[Tuple[bytes, List[Tuple[int, int]]]] = field(default_factory=list)


def block_undo(ops: Sequence[Applied], account_of: Callable[[int], bytes] = account_of_id) -> BlockUndo:
    """The tally part of one block from the reference's undo records of the block's operations, in the
    order they were made: any seat changes of the block's round start, then the header."""
    if not ops or ops[-1].kind != "apply" or any(o.kind != "seat" for o in ops[:-1]):
        raise ValueError("a block is zero or more seat changes, then one header")
    head = ops[-1]
    if any((o.tip_before, o.finalized, o.expected) != (head.tip_before, head.finalized, head.expected)
           for o in ops[:-1]):
        raise ValueError("a seat change leaves the tip and the scalars as they were")
    leaving: Dict[int, VState] = {}
    entering: List[int] = []
    for o in ops[:-1]:
        for k, old in o.removed.items():
            if old is None:
                entering.append(k)
            else:
                leaving[k] = old
    if set(leaving) & set(entering) or len(set(entering)) != len(entering):
        raise ValueError("an account both leaves and enters in one round start")
    counts = []
    for j in sorted(head.counts):
        pv, pc = head.counts[j]
        if pv is None and pc is None:
            counts.append((j, None))
        elif pv is None or pv == 0:
            raise ValueError("a height with precommits and no prevotes")
        else:
            counts.append((j, (pv, pc or 0)))
    return BlockUndo(
        finalized=head.finalized, expected=head.expected,
        leaving=sorted((account_of(k), s) for k, s in leaving.items()),
        entering=sorted(account_of(k) for k in entering),
        counts=counts, producer=account_of(head.validator), before=head.vstate,
        pruned=sorted((account_of(k), list(lst)) for k, lst in (head.pruned_lists or {}).items()))


def encode_undo(u: BlockUndo) -> bytes:
    b = bytearray([UNDO_FORM]) + _u32(u.finalized) + _u32(u.expected)
    b += _u32(len(u.leaving))
    for a, s in u.leaving:
        b += a + _votes(s)
    for a in u.entering:
        b += a
    b += _u32(len(u.counts))
    for j, c in u.counts:
        b += _u32(j) + (b"\x00" if c is None else b"\x01" + _u32(c[0]) + _u32(c[1]))
    b += u.producer + _votes(u.before)
    b += _u32(len(u.pruned))
    for a, lst in u.pruned:
        b += a + _own(lst)
    return bytes(b)


def size_bound(seats: int, reach: int) -> int:
    """The largest tally part (state.md): 107 + 21 W + 84 N bytes."""
    return 107 + 21 * reach + 84 * seats


def max_pruned(seats: int, s: int) -> int:
    """The most pruned lists a reader admits in a part with `s` seat changes (state.md, the reader's
    checks): a pruned list belongs to a seat that stayed and is not the producer."""
    return min(seats - s, seats - 1)


def largest_admitted(seats: int, reach: int) -> int:
    """The largest part that passes the reader's checks: every term at the limit the checks admit
    (all heights present). The stated bound holds only if this equals `size_bound`."""
    c, k = reach + 2, reach + 1
    return max(73 + 84 * s + 36 * max_pruned(seats, s) + 13 * c + 8 * k for s in range(seats + 1))


class _Cursor:
    def __init__(self, b: bytes):
        self.b, self.i = b, 0

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.b):
            raise UndoMalformed("the part is cut")
        out = self.b[self.i:self.i + n]
        self.i += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]


def _ascending(xs, what: str) -> None:
    if any(a >= b for a, b in zip(xs, xs[1:])):
        raise UndoMalformed("%s are not in strictly ascending order" % what)


def decode_undo(data: bytes, height: int, p: Params) -> BlockUndo:
    """Read the tally part of the record of the block at `height`, with the reader's checks."""
    if not 2 <= height <= U32_MAX:
        raise UndoMalformed("a block above the genesis block has the part")
    n_max, w = p.seats, p.reach
    c = _Cursor(data)
    own_total = 0
    lo_h = max(1, height - 1 - w)

    def own() -> List[Tuple[int, int]]:
        nonlocal own_total
        k = c.u32()
        if k > w + 1:
            raise UndoMalformed("an own-block list longer than W + 1")
        lst = [(c.u32(), c.u32()) for _ in range(k)]
        _ascending([bh for bh, _ in lst], "own blocks")
        if any(bm >= bh for bh, bm in lst):
            raise UndoMalformed("an own block whose previous forged height is not below its height")
        if any(not (bh > u.finalized and lo_h <= bh <= height - 1) for bh, _ in lst):
            raise UndoMalformed("an own block outside the tally before the block")
        own_total += k
        return lst

    def votes() -> VState:
        mp, mc, ss, lo = c.u32(), c.u32(), c.u32(), c.u32()
        return VState(seat_start=ss, max_prevoted=mp, max_precommitted=mc, last_own=lo, own_blocks=own())

    if c.u8() != UNDO_FORM:
        raise UndoMalformed("an unknown form of the part")
    u = BlockUndo(finalized=c.u32(), expected=c.u32())
    if u.finalized >= height:
        raise UndoMalformed("a finalized height not below the block's")
    if u.expected >= height:
        raise UndoMalformed("an expected prevoted height not below the block's")
    s = c.u32()
    if s > n_max:
        raise UndoMalformed("more seat changes than seats")
    u.leaving = [(c.take(32), votes()) for _ in range(s)]
    u.entering = [c.take(32) for _ in range(s)]
    _ascending([a for a, _ in u.leaving], "leaving accounts")
    _ascending(u.entering, "entering accounts")
    if set(a for a, _ in u.leaving) & set(u.entering):
        raise UndoMalformed("an account both leaves and enters")
    nc = c.u32()
    if nc > w + 2:
        raise UndoMalformed("more than W + 2 heights")
    for _ in range(nc):
        j = c.u32()
        flag = c.u8()
        if flag == 0:
            u.counts.append((j, None))
        elif flag == 1:
            pv, pc = c.u32(), c.u32()
            if pv == 0:
                raise UndoMalformed("a height present with no prevotes")
            u.counts.append((j, (pv, pc)))
        else:
            raise UndoMalformed("a presence byte other than 0 or 1")
        if not (j > u.finalized and lo_h <= j <= height):
            raise UndoMalformed("a height outside the block's window")
    _ascending([j for j, _ in u.counts], "heights")
    u.producer = c.take(32)
    leaving = {a for a, _ in u.leaving}
    if u.producer in leaving:
        raise UndoMalformed("the producer among the leaving accounts")
    u.before = votes()
    np_ = c.u32()
    if np_ > max_pruned(n_max, s):
        raise UndoMalformed("more pruned lists than seats that stayed, less the producer")
    u.pruned = [(c.take(32), own()) for _ in range(np_)]
    _ascending([a for a, _ in u.pruned], "pruned accounts")
    pruned = {a for a, _ in u.pruned}
    if u.producer in pruned:
        raise UndoMalformed("the producer among the pruned lists")
    if pruned & (leaving | set(u.entering)):
        raise UndoMalformed("a pruned list of an account that left or entered")
    if own_total > w + 1:
        raise UndoMalformed("more than W + 1 own blocks in the part")
    if c.i != len(data):
        raise UndoMalformed("bytes left over")
    return u


def revert_block(t: Tally, u: BlockUndo, height: int,
                 id_of: Callable[[bytes], int] = id_of_account) -> None:
    """Take the block at `height` back from `t` through its decoded tally part (state.md, the five steps)."""
    if t.tip != height:
        raise ValueError("the tally's tip is not the block")
    for j, cnt in u.counts:
        if cnt is None:
            t.prevotes.pop(j, None)
            t.precommits.pop(j, None)
        else:
            t.prevotes[j] = cnt[0]
            if cnt[1]:
                t.precommits[j] = cnt[1]
            else:
                t.precommits.pop(j, None)
    for a, lst in u.pruned:
        t.val[id_of(a)].own_blocks = list(lst)
    t.val[id_of(u.producer)] = u.before.copy()
    for a in u.entering:
        del t.val[id_of(a)]
    for a, s in u.leaving:
        t.val[id_of(a)] = s.copy()
    t.tip, t.finalized, t.expected = height - 1, u.finalized, u.expected
