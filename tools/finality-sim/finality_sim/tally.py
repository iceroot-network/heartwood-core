"""Independent chain tally following sections 6 through 8."""
import hashlib
import struct
from dataclasses import dataclass
from copy import deepcopy


U32 = 0xFFFFFFFF


def threshold(seats):
    return 2 * seats // 3 + 1


def floor_walk(own, previous, finalized, reach_floor):
    """First height a validator may precommit: walk back along its own blocks (height -> the
    previous height it named) while the walk stays above the finalized height and inside the reach."""
    n = previous
    while n > finalized and n >= reach_floor and n in own:
        n = own[n]
    return n + 1


@dataclass(frozen=True)
class Header:
    height: int
    producer: object
    previous: int
    prevoted: int
    block_id: bytes


def decode(raw):
    raw = bytes.fromhex(raw) if isinstance(raw, str) else raw
    if len(raw) not in (217, 249):
        raise ValueError('wrong header length')
    tag = b'heartwood/block-id/v1'
    return Header(struct.unpack_from('<I', raw, 5)[0], raw[177:209],
                  *struct.unpack_from('<II', raw, 209),
                  hashlib.sha256(bytes([len(tag)]) + tag + raw).digest())


def contradicting(a, b):
    if a.producer != b.producer or a.block_id == b.block_id:
        return None
    a, b = sorted((a, b), key=lambda x: (x.previous, x.prevoted, x.height, x.block_id))
    if a.prevoted == b.prevoted and b.height <= a.height:
        return 'DoubleForge'
    if b.previous < a.height:
        return 'OverlappingVotes'
    if b.prevoted < a.prevoted:
        return 'PrevotedDecreased'
    return None


def fork_choice(current, candidate, mode='Enforced'):
    """The tip comparison, ranked by a key: where finality is enforced (prevoted height, height, receipt flag),
    where it is not the prevoted height is left out of the key. A branch without the protected block is
    refused in both; a full tie keeps the current tip."""
    if mode not in ('Enforced', 'NotEnforced'):
        raise ValueError('unknown mode')
    if not candidate['contains_finalized']:
        return 'RefuseConflictsWithFinality'
    key = lambda x: ((x['max_height_prevoted'],) if mode == 'Enforced' else ()) + (x['height'], x['received_in_slot'])
    return 'TakeCandidate' if key(candidate) > key(current) else 'KeepCurrent'


def demotion(tip_is_one_of_pair, tip_has_child, tip_height, finalized_height):
    return ('RevertTip' if tip_is_one_of_pair and not tip_has_child
            and tip_height > finalized_height else 'Keep')


def demotion_reselect(tip_is_one_of_pair, tip_has_child, tip_height, finalized_height, parent, leaves):
    """The demotion and, after a revert, the tip taken among the held leaves. Written by ranking: the eligible
    leaves are sorted best first (larger MHP, greater height, own-slot flag, then the lower block id) and the
    first is taken only if it is strictly better than the parent on the first three."""
    if parent['height'] != tip_height - 1:
        raise ValueError('the parent is one below the tip')
    if len({x['block_id'] for x in leaves}) != len(leaves):
        raise ValueError('a leaf is listed once')
    if demotion(tip_is_one_of_pair, tip_has_child, tip_height, finalized_height) != 'RevertTip':
        return dict(action='Keep', tip='current')
    eligible = [x for x in leaves if x['chain_valid'] and x['contains_finalized'] and not x['in_pair']
                and x['height'] > finalized_height]
    eligible.sort(key=lambda x: (-x['max_height_prevoted'], -x['height'], not x['received_in_slot'], x['block_id']))
    rank = lambda x: (x['max_height_prevoted'], x['height'], x['received_in_slot'])
    if eligible and rank(eligible[0]) > rank(parent):
        return dict(action='RevertTip', tip=eligible[0]['block_id'])
    return dict(action='RevertTip', tip='parent')


class Tally:
    def __init__(self, seats=53, reach=158, anchor=0, members=None, round_slots=None):
        if not 0 <= anchor < U32:
            raise OverflowError('anchor leaves no height above it')
        self.anchor = self.finalized = self.expected = self.tip = anchor
        self.seats, self.reach = seats, reach
        self.round_slots = round_slots or seats
        self.quorum = threshold(seats)
        self.prevotes, self.precommits = {}, {}
        # max prevoted, max precommitted, seat start, last own, own blocks
        self.validators = {v: [0, 0, anchor + 1, 0, {}]
                           for v in (range(seats) if members is None else members)}

    def snapshot(self):
        return deepcopy(self.__dict__)

    def revert(self, undo):
        self.__dict__ = deepcopy(undo)

    def change_seat(self, leaving, entering, first_height):
        if first_height > U32:
            raise OverflowError('height overflows u32')
        if first_height != self.tip + 1 or entering in self.validators:
            raise ValueError('invalid round start seat change')
        undo = self.snapshot()
        del self.validators[leaving]
        self.validators[entering] = [0, 0, first_height, 0, {}]
        return undo

    def apply(self, producer, previous, height=None, save_undo=True):
        h = self.tip + 1 if height is None else height
        if h > U32:
            raise OverflowError('height overflows u32')
        if h != self.tip + 1 or not 0 <= previous < h or producer not in self.validators:
            raise ValueError('header is not applicable')
        old_finalized = self.finalized
        undo = self.snapshot() if save_undo else None
        s = self.validators[producer]
        reach = max(0, h - self.reach)
        lo = max(s[1] + 1, floor_walk(s[4], previous, self.finalized, reach), reach, s[2], self.finalized + 1)
        for j in range(lo, h):
            if self.prevotes.get(j, 0) >= self.quorum:
                self.precommits[j] = self.precommits.get(j, 0) + 1
                s[1] = j
                if self.precommits[j] >= self.quorum:
                    self.finalized = max(self.finalized, j)
        lo = max(previous + 1, s[3] + 1, s[0] + 1, reach, s[2], old_finalized + 1)
        for j in range(lo, h + 1):
            self.prevotes[j] = self.prevotes.get(j, 0) + 1
            if self.prevotes[j] >= self.quorum:
                self.expected = max(self.expected, j)
        s[0] = s[3] = self.tip = h
        s[4][h] = previous
        for counts in (self.prevotes, self.precommits):
            for j in list(counts):
                if j <= self.finalized or j < reach:
                    del counts[j]
        for other in self.validators.values():
            for j in list(other[4]):
                if j <= self.finalized or j < reach:
                    del other[4][j]
        return undo

    def digest(self):
        values = [self.anchor, self.finalized, self.expected, self.tip]
        heights = sorted(self.prevotes.keys() | self.precommits.keys())
        values.append(len(heights))
        for j in heights:
            values.extend((j, self.prevotes.get(j, 0), self.precommits.get(j, 0)))
        values.append(len(self.validators))
        for v, s in sorted(self.validators.items()):
            values.extend([v] + s[:4] + [len(s[4])])
            for pair in sorted(s[4].items()):
                values.extend(pair)
        return hashlib.sha256(b'FRTALLY1' + struct.pack('<' + 'I' * len(values), *values)).digest()[:8].hex()


def best_case(seats):
    t = Tally(seats, 3 * seats - 1)
    while t.finalized < 1:
        v = t.tip % seats
        t.apply(v, t.validators[v][3], save_undo=False)
    return t.tip - 1


def reselect_candidates(blocks, reverted_id, finalized_height):
    """The candidates of the re-selection over a held tree (a list of dicts with `block_id`, `parent_id` and the
    flags of a leaf): the eligible blocks, other than the reverted block and its parent (the tip the re-selection
    starts from), none of whose held children is eligible. Written from the children of each block."""
    byid = {x['block_id']: x for x in blocks}
    ok = lambda x: (x['chain_valid'] and x['contains_finalized'] and not x['in_pair']
                    and x['height'] > finalized_height)
    children = {}
    for x in blocks:
        children.setdefault(x['parent_id'], []).append(x)
    skip = {reverted_id, byid[reverted_id]['parent_id']}
    return [x['block_id'] for x in blocks
            if ok(x) and x['block_id'] not in skip and not any(ok(c) for c in children.get(x['block_id'], []))]
