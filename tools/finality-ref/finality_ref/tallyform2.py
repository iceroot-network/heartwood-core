"""The tally part of form 2 of a block's undo record: the undo of a recovery record's re-anchor (docs/spec/state.md,
the tally part, as ruled for the recovery record of docs/finality.md section 14.2).

    tally part (form 2) = u8 form (2) ‖ tally record ‖ <the members of form 1 after its form byte>

A block whose round start applied one or more recovery records writes form 2: the tally record is the tally after
the parent block, before the first re-anchor; the members of form 1 describe the header against the tally after
the last re-anchor. Its rules:

* the seat changes `s` are 0 (a re-anchor sets every member afresh, so the header derives none);
* the tally record is read with the checks of the chain record's tally part, at tip `h - 1`;
* the form-1 `finalized` and `expected` are equal (the anchor of the last applied record), at or above the tally
  record's `finalized` (the record was not void) and at most `h - 1` (the anchor is an ancestor of the parent);
* the finalized height before the block is the tally record's (`finalized_before`);
* a reader refuses form 2 at a block that opens no round, on a chain whose milestone values never set
  `finality.rulesFrom`, and with a tally record whose tip is not `h - 1`;
* revert: the steps of form 1 (the tally is then the re-anchored tally at tip `h - 1`), then the tally becomes the
  tally record.

Every other block writes form 1, byte for byte as `statedigest.encode_undo`.
"""
import struct
from dataclasses import dataclass
from typing import Callable, Optional, Tuple

from .params import Params
from .statedigest import (BlockUndo, UndoMalformed, decode_undo, encode_undo, id_of_account, revert_block,
                          size_bound, tally_record)
from .tally import Tally, VState

FORM_REANCHOR = 2


@dataclass
class Part:
    """A decoded tally part: its form, the tally before the re-anchor (form 2 only) and the members of form 1."""
    form: int
    before: Optional[Tally]
    undo: BlockUndo


def record_size_bound(seats: int, reach: int) -> int:
    """The largest tally record (the chain record's tally part without its form byte): 56 + 20 W + 52 N."""
    return 56 + 20 * reach + 52 * seats


def form2_size_bound(seats: int, reach: int) -> int:
    """1 + tally record + (form-1 part - 1)."""
    return 1 + record_size_bound(seats, reach) + size_bound(seats, reach) - 1


def encode_form2(before: Tally, u: BlockUndo) -> bytes:
    """The form-2 part of a block whose round start re-anchored `before` (the tally after the parent)."""
    if u.leaving or u.entering:
        raise ValueError("a part of form 2 holds no seat change")
    return bytes([FORM_REANCHOR]) + tally_record(before) + encode_undo(u)[1:]


def encode_part(part: Part) -> bytes:
    return encode_undo(part.undo) if part.before is None else encode_form2(part.before, part.undo)


class _Cursor:
    def __init__(self, b: bytes):
        self.b, self.i = b, 0

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.b):
            raise UndoMalformed("the part is cut")
        out = self.b[self.i:self.i + n]
        self.i += n
        return out

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]


def read_tally_record(data: bytes, tip: int, p: Params,
                      id_of: Callable[[bytes], int] = id_of_account) -> Tuple[Tally, bytes]:
    """Read a tally record at the head of `data` with the checks of the chain record's tally part (state.md) for a
    tip at `tip`; answers the tally and the bytes after the record."""
    c = _Cursor(data)
    anchor, finalized, expected, t_tip = c.u32(), c.u32(), c.u32(), c.u32()
    if anchor > finalized or finalized > t_tip:
        raise UndoMalformed("anchor, finalized and tip out of order")
    if t_tip != tip:
        raise UndoMalformed("a tally record whose tip is not the expected one")
    lo = max(1, tip - p.reach)
    counts = []
    for _ in range(c.u32()):
        j, pv, pc = c.u32(), c.u32(), c.u32()
        if not (lo <= j <= tip and j > finalized):
            raise UndoMalformed("a height outside the window")
        if (pv == 0 and pc == 0) or pv > p.seats or pc > p.seats:
            raise UndoMalformed("a count of 0 for both or above N")
        counts.append((j, pv, pc))
    if any(a[0] >= b[0] for a, b in zip(counts, counts[1:])):
        raise UndoMalformed("heights are not in strictly ascending order")
    n = c.u32()
    if n > p.seats:
        raise UndoMalformed("more than N validators")
    rows = []
    own_total = 0
    for _ in range(n):
        a = c.take(32)
        mp, mc, ss, lo_own = c.u32(), c.u32(), c.u32(), c.u32()
        k = c.u32()
        own = [(c.u32(), c.u32()) for _ in range(k)]
        if any(x[0] >= y[0] for x, y in zip(own, own[1:])):
            raise UndoMalformed("own blocks are not in strictly ascending order")
        if any(not (lo <= bh <= tip and bh > finalized) or bm >= bh for bh, bm in own):
            raise UndoMalformed("an own block outside the window or with an mhpf not below its height")
        own_total += k
        rows.append((a, VState(seat_start=ss, max_prevoted=mp, max_precommitted=mc, last_own=lo_own,
                               own_blocks=own)))
    if any(x[0] >= y[0] for x, y in zip(rows, rows[1:])):
        raise UndoMalformed("accounts are not in strictly ascending order")
    if own_total > p.reach + 1:
        raise UndoMalformed("more than W + 1 own blocks")
    t = Tally.anchored(p, anchor, [])
    t.finalized, t.expected, t.tip = finalized, expected, t_tip
    t.prevotes = {j: pv for j, pv, _ in counts if pv}
    t.precommits = {j: pc for j, _, pc in counts if pc}
    t.val = {id_of(a): s for a, s in rows}
    return t, data[c.i:]


def decode_part(data: bytes, height: int, p: Params, *, opened_round: bool, rules_from: bool) -> Part:
    """Read the tally part of the undo record of the block at `height`, in either form, with the reader's checks."""
    if not data:
        raise UndoMalformed("the part is cut")
    if data[0] == 1:
        return Part(1, None, decode_undo(data, height, p))
    if data[0] != FORM_REANCHOR:
        raise UndoMalformed("an unknown form of the part")
    if not rules_from:
        raise UndoMalformed("form 2 on a chain that does not enforce finality")
    if not opened_round:
        raise UndoMalformed("form 2 at a block that opens no round")
    before, rest = read_tally_record(data[1:], height - 1, p)
    u = decode_undo(b"\x01" + rest, height, p)
    if u.leaving or u.entering:
        raise UndoMalformed("a seat change in a part of form 2")
    if not (u.finalized == u.expected and before.finalized <= u.finalized <= height - 1):
        raise UndoMalformed("the heights before the header are not those of a re-anchor")
    return Part(FORM_REANCHOR, before, u)


def finalized_before(part: Part) -> int:
    """The finalized height before the block: the parent's (the tally record's) at a block of form 2."""
    return part.undo.finalized if part.before is None else part.before.finalized


def revert(t: Tally, part: Part, height: int) -> None:
    """Take the block at `height` back from `t`: the five steps of form 1, then, at form 2, the tally record."""
    revert_block(t, part.undo, height)
    if part.before is not None:
        b = part.before
        t.anchor, t.finalized, t.expected, t.tip = b.anchor, b.finalized, b.expected, b.tip
        t.prevotes, t.precommits = dict(b.prevotes), dict(b.precommits)
        t.val = {k: s.copy() for k, s in b.val.items()}
