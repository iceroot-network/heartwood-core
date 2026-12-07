"""The finality-rules section of CSD-2 and the rules parts of a block's undo record and of the tip's chain record
(docs/spec/state.md: "The finality-rules section", "The undo record of a block: the rules part", "The chain record
of the tip: the rules part").

The rules state is held as plain values: accounts, key ids and block ids are 32-byte strings, never keys or
signatures. Integers are little-endian.

* `RulesState`: the set sequence and the pending change, the stall record (the round and the height of the last
  advance of the finalized height), the penalty records, the recorded pairs and the key history of every
  registered validator.
* `rules_record`, `decode_rules_record`: the canonical bytes of the record and their reader with its checks;
  `rules_payload`: TH("heartwood/finality-rules/v1", record), the payload of the tenth section.
* `height_digest_rules`: CSD-2's height digest with the ninth and the tenth section; `rules_lift` and `written`:
  where the section and the two parts exist.
* `encode_chain_part`, `decode_chain_part`: the rules part of the chain record (set change and stall only).
* `apply_block`, `encode_undo_part`, `decode_undo_part`, `revert_block`: the rules part of a block's undo record.
"""
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .hashing import th
from .params import Params, U32_MAX
from .setchange import jail_end_round, withheld_until_round
from .statedigest import TAG_CSD_HEIGHT, FINALITY, section_hash, UndoMalformed

TAG_RULES = b"heartwood/finality-rules/v1"
RULES = "finality-rules"
PART_FORM = 1
LIFT = 2

Pending = Tuple[int, bytes, bytes]                 # (election height, leaving account, entering account)
Penalty = Tuple[int, int, int, int]                # (jail_end, withheld_until, evidence_height, last_round)
Entry = Tuple[bytes, int, int]                     # (key id, first round, last round)


class RulesMalformed(UndoMalformed):
    """A rules record or a stored rules part that a reader refuses."""


class RevertRefused(ValueError):
    """A revert whose undo part does not fit the state; the state is left as it was."""


def _u32(x: int) -> bytes:
    if not 0 <= x <= U32_MAX:
        raise ValueError("%d is not a u32" % x)
    return struct.pack("<I", x)


def _b32(x: bytes) -> bytes:
    if len(x) != 32:
        raise ValueError("a 32-byte value")
    return x


@dataclass
class RulesState:
    sequence: int = 0
    pending: Optional[Pending] = None
    stall: Tuple[int, int] = (1, 1)
    penalties: Dict[bytes, Penalty] = field(default_factory=dict)
    pairs: Set[Tuple[bytes, bytes, bytes]] = field(default_factory=set)
    history: Dict[bytes, Tuple[int, List[Entry]]] = field(default_factory=dict)

    @classmethod
    def at_lift(cls, validators: Sequence[bytes]) -> "RulesState":
        """The rules state after the genesis block: sequence 0, nothing pending, the anchor's stall record (1, 1),
        no penalty and every genesis validator's history with its current key since round 1."""
        return cls(history={_b32(v): (1, []) for v in validators})

    def copy(self) -> "RulesState":
        return RulesState(self.sequence, self.pending, self.stall, dict(self.penalties), set(self.pairs),
                          {a: (s, list(e)) for a, (s, e) in self.history.items()})


# ---- the rules record --------------------------------------------------------------------------------

def _pending(p: Optional[Pending]) -> bytes:
    if p is None:
        return b"\x00"
    e, leaving, entering = p
    return b"\x01" + _u32(e) + _b32(leaving) + _b32(entering)


def _set_change(sequence: int, pending: Optional[Pending]) -> bytes:
    return _u32(sequence) + _pending(pending)


def _stall(stall: Tuple[int, int]) -> bytes:
    return _u32(stall[0]) + _u32(stall[1])


def _penalty(rec: Penalty) -> bytes:
    return b"".join(_u32(x) for x in rec)


def rules_record(s: RulesState) -> bytes:
    """set-change part ‖ stall part ‖ penalty part ‖ pair part ‖ key-history part."""
    b = bytearray(_set_change(s.sequence, s.pending) + _stall(s.stall))
    b += _u32(len(s.penalties))
    for a in sorted(s.penalties):
        b += _b32(a) + _penalty(s.penalties[a])
    pairs = sorted(s.pairs)
    b += _u32(len(pairs))
    for a, x, y in pairs:
        b += _b32(a) + _b32(x) + _b32(y)
    b += _u32(len(s.history))
    for a in sorted(s.history):
        since, entries = s.history[a]
        b += _b32(a) + _u32(since) + _u32(len(entries))
        for kid, first, last in entries:
            b += _b32(kid) + _u32(first) + _u32(last)
    return bytes(b)


def rules_payload(s: RulesState) -> bytes:
    """The payload of the tenth section: TH("heartwood/finality-rules/v1", rules record)."""
    return th(TAG_RULES, rules_record(s))


def rules_section_hash(s: RulesState) -> bytes:
    return section_hash(RULES, rules_payload(s))


class _Cursor:
    def __init__(self, b: bytes):
        self.b, self.i = b, 0

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.b):
            raise RulesMalformed("the record is cut")
        out = self.b[self.i:self.i + n]
        self.i += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def end(self) -> None:
        if self.i != len(self.b):
            raise RulesMalformed("bytes left over")


def _ascending(xs, what: str) -> None:
    if any(a >= b for a, b in zip(xs, xs[1:])):
        raise RulesMalformed("%s are not in strictly ascending order" % what)


def _read_pending(c: _Cursor) -> Optional[Pending]:
    flag = c.u8()
    if flag == 0:
        return None
    if flag != 1:
        raise RulesMalformed("a pending flag other than 0 or 1")
    e, leaving, entering = c.u32(), c.take(32), c.take(32)
    if e < LIFT:
        raise RulesMalformed("an election height below 2")
    if leaving == entering:
        raise RulesMalformed("a pending change whose leaving and entering accounts are one")
    return (e, leaving, entering)


def _read_penalty(c: _Cursor, p: Params) -> Penalty:
    rec = (c.u32(), c.u32(), c.u32(), c.u32())
    jail_end, withheld_until, evidence_height, last_round = rec
    if jail_end != jail_end_round(last_round, p) or withheld_until != withheld_until_round(last_round, p):
        raise RulesMalformed("a penalty whose bounds are not those of its round")
    if evidence_height < LIFT:
        raise RulesMalformed("an evidence height below 2")
    return rec


def decode_rules_record(data: bytes, p: Params) -> RulesState:
    """Read a rules record with the reader's checks (`p` gives C, J and R of the first entry)."""
    c = _Cursor(data)
    s = RulesState(sequence=c.u32(), pending=_read_pending(c), stall=(c.u32(), c.u32()))
    if s.stall[1] < 1:
        raise RulesMalformed("a last advance height below 1")
    n = c.u32()
    rows = [(c.take(32), _read_penalty(c, p)) for _ in range(n)]
    _ascending([a for a, _ in rows], "accused accounts")
    s.penalties = dict(rows)
    q = c.u32()
    pairs = [(c.take(32), c.take(32), c.take(32)) for _ in range(q)]
    _ascending(pairs, "pairs")
    if any(x == y for _, x, y in pairs):
        raise RulesMalformed("a pair of one block id")
    if {a for a, _, _ in pairs} != set(s.penalties):
        raise RulesMalformed("a pair without its record, or a record without a pair")
    s.pairs = set(pairs)
    v = c.u32()
    accounts = []
    for _ in range(v):
        a, since, k = c.take(32), c.u32(), c.u32()
        entries = [(c.take(32), c.u32(), c.u32()) for _ in range(k)]
        _check_history(since, entries)
        accounts.append(a)
        s.history[a] = (since, entries)
    _ascending(accounts, "history accounts")
    c.end()
    return s


def _check_history(since: int, entries: List[Entry]) -> None:
    if since < 1:
        raise RulesMalformed("a current key in force before round 1")
    if entries and entries[0][1] < 1:
        raise RulesMalformed("a replaced key in force before round 1")
    for (_, first, last), nxt in zip(entries, entries[1:] + [(None, since, None)]):
        if first > last:
            raise RulesMalformed("a replaced key whose first round is after its last")
        if nxt[1] != last + 1:
            raise RulesMalformed("a history whose rounds do not follow on")


# ---- the height digest and where the section is written -------------------------------------------------

def height_digest_rules(height: int, eight: Sequence[bytes], finality: bytes, rules: bytes) -> bytes:
    """CSD-2's height digest of a chain that enforces finality, at or above the lift: the eight section hashes,
    the finality section's, then the finality-rules section's."""
    if len(eight) != 8 or any(len(h) != 32 for h in eight) or len(finality) != 32 or len(rules) != 32:
        raise ValueError("eight 32-byte section hashes and two 32-byte payloads")
    hashes = list(eight) + [section_hash(FINALITY, finality), section_hash(RULES, rules)]
    return th(TAG_CSD_HEIGHT, _u32(height) + b"".join(hashes))


def rules_lift(fields_from_entry: Optional[int], rules_from: bool) -> Optional[int]:
    """The lift of the tenth section: the block of height 2 on a chain whose first entry sets both
    `finality.fieldsFrom` and `finality.rulesFrom`; None on every other chain (no section, not even empty)."""
    if not rules_from or fields_from_entry is None:
        return None
    if fields_from_entry != 1:
        raise ValueError("finality.fieldsFrom is accepted only in the entry at height 1")
    return LIFT


def written(height: int, fields_from_entry: Optional[int], rules_from: bool) -> bool:
    """Whether the tenth section and the rules parts exist at `height`."""
    lift = rules_lift(fields_from_entry, rules_from)
    return lift is not None and height >= lift


# ---- the rules part of the chain record -----------------------------------------------------------------

def encode_chain_part(s: RulesState) -> bytes:
    """u8 form (1) ‖ set-change part ‖ stall part: 14 or 82 bytes."""
    return bytes([PART_FORM]) + _set_change(s.sequence, s.pending) + _stall(s.stall)


def decode_chain_part(data: bytes, tip: int) -> Tuple[int, Optional[Pending], Tuple[int, int]]:
    c = _Cursor(data)
    if c.u8() != PART_FORM:
        raise RulesMalformed("an unknown form of the part")
    sequence, pending = c.u32(), _read_pending(c)
    if pending is not None and pending[0] > tip:
        raise RulesMalformed("an election height above the tip")
    stall = (c.u32(), c.u32())
    if not 1 <= stall[1] <= tip:
        raise RulesMalformed("a last advance height outside 1 to the tip")
    c.end()
    return sequence, pending, stall


# ---- the rules part of a block's undo record ------------------------------------------------------------

@dataclass
class Effect:
    """What one block does to the rules state, as plain values. `set_change` is the set sequence and the
    pending change after the block's round start, or None when the round start changed neither (only a block
    that opens a round changes them); `advance` says the block advanced the finalized height (the stall record
    becomes the block's round and height); `evidence` the pairs the block recorded, each `(accused, a, b)`;
    `registered` the accounts the block registered as validators; `enacted` the consensus keys the block's
    round start replaced, each `(account, key id of the replaced key)`."""
    round: int
    opens: bool = False
    set_change: Optional[Tuple[int, Optional[Pending]]] = None
    advance: bool = False
    evidence: List[Tuple[bytes, bytes, bytes]] = field(default_factory=list)
    registered: List[bytes] = field(default_factory=list)
    enacted: List[Tuple[bytes, bytes]] = field(default_factory=list)


@dataclass
class RulesUndo:
    set_change: Optional[Tuple[int, Optional[Pending]]] = None    # None: 00, the block changed neither value
    stall: Optional[Tuple[int, int]] = None                         # None: 00, the block left the record unchanged
    records: List[Tuple[bytes, Optional[Penalty]]] = field(default_factory=list)
    pairs: List[Tuple[bytes, bytes, bytes]] = field(default_factory=list)
    histories: List[Tuple[bytes, Optional[Tuple[int, int]]]] = field(default_factory=list)


def apply_block(s: RulesState, e: Effect, height: int, p: Params) -> RulesUndo:
    """Apply one block's effect to `s` and return the rules part of its undo record."""
    u = RulesUndo()
    if e.set_change is not None:
        if not e.opens:
            raise ValueError("only a block that opens a round changes the set sequence or the pending change")
        if e.set_change != (s.sequence, s.pending):
            u.set_change = (s.sequence, s.pending)
            s.sequence, s.pending = e.set_change
    touched: Dict[bytes, Optional[Tuple[int, int]]] = {}
    for account, kid in e.enacted:
        if not e.opens or account in touched:
            raise ValueError("a key is enacted once per account, at a round start")
        since, entries = s.history[account]
        touched[account] = (since, len(entries))
        s.history[account] = (e.round, entries + [(_b32(kid), since, e.round - 1)])
    for account in e.registered:
        if account in s.history or account in touched:
            raise ValueError("a validator is registered once")
        touched[account] = None
        s.history[account] = (e.round, [])
    u.histories = sorted(touched.items())
    records = {}
    for accused, a, b in e.evidence:
        if accused in records or (accused, a, b) in s.pairs or a == b:
            raise ValueError("one evidence per accused in a block, a new pair of two blocks")
        records[accused] = s.penalties.get(accused)
        s.penalties[accused] = (jail_end_round(e.round, p), withheld_until_round(e.round, p), height, e.round)
        s.pairs.add((accused, a, b))
    u.records = sorted(records.items())
    u.pairs = sorted(e.evidence)
    if e.advance:
        if s.stall != (e.round, height):
            u.stall = s.stall
            s.stall = (e.round, height)
    return u


def encode_undo_part(u: RulesUndo) -> bytes:
    """u8 form (1) ‖ set-change undo ‖ stall undo ‖ penalty undo."""
    b = bytearray([PART_FORM])
    b += b"\x00" if u.set_change is None else b"\x01" + _set_change(*u.set_change)
    b += b"\x00" if u.stall is None else b"\x01" + _stall(u.stall)
    b += _u32(len(u.records))
    for a, rec in u.records:
        b += _b32(a) + (b"\x00" if rec is None else b"\x01" + _penalty(rec))
    b += _u32(len(u.pairs))
    for a, x, y in u.pairs:
        b += _b32(a) + _b32(x) + _b32(y)
    b += _u32(len(u.histories))
    for a, h in u.histories:
        b += _b32(a) + (b"\x00" if h is None else b"\x01" + _u32(h[0]) + _u32(h[1]))
    return bytes(b)


def undo_part_bound(records: int, pairs: int, histories: int) -> int:
    """The largest rules part of a block with `records` penalty records, `pairs` pairs and `histories` key
    histories changed: 1 + 74 + 9 + 12 + 49 r + 96 q + 41 g bytes (15 when the block changed nothing)."""
    return 1 + 74 + 9 + 12 + 49 * records + 96 * pairs + 41 * histories


def decode_undo_part(data: bytes, height: int, p: Params) -> RulesUndo:
    """Read the rules part of the undo record of the block at `height`, with the reader's checks."""
    if not LIFT <= height <= U32_MAX:
        raise RulesMalformed("a block at or above the lift has the part")
    c = _Cursor(data)
    if c.u8() != PART_FORM:
        raise RulesMalformed("an unknown form of the part")
    u = RulesUndo()
    flag = c.u8()
    if flag == 1:
        u.set_change = (c.u32(), _read_pending(c))
    elif flag != 0:
        raise RulesMalformed("a set-change flag other than 0 or 1")
    flag = c.u8()
    if flag == 1:
        u.stall = (c.u32(), c.u32())
        if not 1 <= u.stall[1] < height:
            raise RulesMalformed("a last advance height before the block outside 1 to the block's parent")
    elif flag != 0:
        raise RulesMalformed("a stall flag other than 0 or 1")
    for _ in range(c.u32()):
        a, flag = c.take(32), c.u8()
        if flag == 0:
            u.records.append((a, None))
        elif flag == 1:
            u.records.append((a, _read_penalty(c, p)))
        else:
            raise RulesMalformed("a record flag other than 0 or 1")
    _ascending([a for a, _ in u.records], "accused accounts")
    u.pairs = [(c.take(32), c.take(32), c.take(32)) for _ in range(c.u32())]
    _ascending(u.pairs, "pairs")
    if any(x == y for _, x, y in u.pairs):
        raise RulesMalformed("a pair of one block id")
    for _ in range(c.u32()):
        a, flag = c.take(32), c.u8()
        if flag == 0:
            u.histories.append((a, None))
        elif flag == 1:
            h = (c.u32(), c.u32())
            if h[0] < 1:
                raise RulesMalformed("a current key in force before round 1")
            u.histories.append((a, h))
        else:
            raise RulesMalformed("a history flag other than 0 or 1")
    _ascending([a for a, _ in u.histories], "history accounts")
    c.end()
    return u


def revert_block(s: RulesState, u: RulesUndo, height: int, block_round: int, opened_round: bool,
                 recovery: bool = False) -> None:
    """Take the block at `height` (of round `block_round`) back from `s` through its decoded rules part: the
    histories, the pairs, the records, the stall record, the set change. Every check is made before anything
    changes. `recovery` is the seam of a recovery block (its tally part of form 2): its round start may move
    the set sequence by more than one, so the set-change check does not bound the step; no recovery block
    exists without a recovery entry, and this reference never makes one."""
    if u.set_change is not None:
        step = s.sequence - u.set_change[0]
        if not (opened_round or recovery) or (not recovery and step not in (0, 1)):
            raise RevertRefused("a set change that the block could not have made")
    if u.stall is not None:
        if s.stall != (block_round, height) or not u.stall[1] < height:
            raise RevertRefused("a stall record that the block did not set")
    elif s.stall[1] >= height:
        raise RevertRefused("a stall record that the block set, with an undo that says it did not")
    if any(pair not in s.pairs for pair in u.pairs):
        raise RevertRefused("a pair that is not recorded")
    if any(a not in s.penalties for a, _ in u.records):
        raise RevertRefused("a record that is not held")
    for a, h in u.histories:
        if a not in s.history or (h is not None and len(s.history[a][1]) < h[1]):
            raise RevertRefused("a history shorter than its undo")
    for a, h in u.histories:
        if h is None:
            del s.history[a]
        else:
            s.history[a] = (h[0], s.history[a][1][:h[1]])
    for pair in u.pairs:
        s.pairs.discard(pair)
    for a, rec in u.records:
        if rec is None:
            del s.penalties[a]
        else:
            s.penalties[a] = rec
    if u.stall is not None:
        s.stall = u.stall
    if u.set_change is not None:
        s.sequence, s.pending = u.set_change
