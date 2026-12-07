"""Slot schedules, branch views, persistent signing records and run invariants."""
import random
from copy import deepcopy
from .tally import Tally, Header, contradicting, fork_choice

NAMES = ['online', 'offline5', 'offline10', 'offline17', 'offline18',
         'miss2pct', 'miss10pct', 'split26_27', 'split35_18', 'split36_17',
         'offline17_miss0.5pct', 'offline17_miss2pct', 'offline17_miss10pct']
MISS = {5: .02, 6: .10, 10: .005, 11: .02, 12: .10}
OFFLINE = (0, 5, 10, 17, 18, 0, 0, 0, 0, 0, 17, 17, 17)
SPLITS = {7: 26, 8: 35, 9: 36}


class Chain:
    def __init__(self, reach=158):
        self.tally = Tally(reach=reach)
        self.blocks = [None]
        self.final_at = {}

    def tip_view(self, other):
        f = other.tally.finalized
        contains = len(self.blocks) > f and self.blocks[f] == other.blocks[f]
        return dict(max_height_prevoted=self.blocks[-1].prevoted if self.blocks[-1] else 0,
                    height=self.tally.tip, received_in_slot=True, contains_finalized=contains)


def run(job):
    configuration, seed = job[:2]
    reach = job[2] if len(job) > 2 else 158
    rng = random.Random(seed)
    records = {}
    signed = {v: [] for v in range(53)}
    nodes = [Chain(reach)]
    all_views = []
    measured = []
    produced = 0
    split_size = SPLITS.get(configuration)
    # Leave at least three complete rounds after healing.
    duration = rng.randint(1, 3)
    start = rng.randint(3, 9-duration)
    members = list(range(53))
    rng.shuffle(members)
    group = set(members[:split_size]) if split_size else set()
    offline = set(members[:OFFLINE[configuration]])
    miss = MISS.get(configuration, 0)
    # The tail rows (17 offline with missed slots) have lags beyond the 108 blocks that three
    # rounds after the measured ones can hold, so they run longer before the lags are read.
    total_rounds = 24 if configuration >= 10 else 12
    small_finals = {}
    try:
        for round_index in range(total_rounds):
            if split_size and round_index == start:
                nodes = [nodes[0], deepcopy(nodes[0])]
            if split_size and round_index == start + duration:
                a, b = nodes
                small_finals = {h: b.blocks[h] for h in range(1, b.tally.finalized+1)}
                ab = fork_choice(a.tip_view(a), b.tip_view(a))
                ba = fork_choice(b.tip_view(b), a.tip_view(b))
                assert not (ab == ba == 'RefuseConflictsWithFinality'), 'mutual finality conflict'
                winner = b if ab == 'TakeCandidate' else a
                # Exact ties keep each local branch until a new block breaks the tie.
                if ab == ba == 'KeepCurrent' and a.blocks != b.blocks:
                    nodes = [a, b]
                else:
                    nodes = [winner]
            order = list(range(53))
            rng.shuffle(order)
            for slot_index, v in enumerate(order):
                if v in offline or rng.random() < miss:
                    continue
                partitioned = split_size and start <= round_index < start+duration
                chain = nodes[0 if v in group else 1] if len(nodes) == 2 else nodes[0]
                t = chain.tally
                h = t.tip + 1
                old = records.get(v)
                prev = max(old.height if old else 0, t.validators[v][3])
                if prev >= h:
                    continue
                slot = round_index*53 + slot_index
                candidate = Header(h, v, prev, t.expected, slot.to_bytes(8, 'little'))
                if old and contradicting(old, candidate):
                    continue
                assert all(contradicting(x, candidate) is None for x in signed[v]), 'honest contradiction'
                signed[v].append(candidate)
                records[v] = candidate
                f, e = t.finalized, t.expected
                t.apply(v, prev, save_undo=False)
                assert t.finalized >= f and t.expected >= e, 'nonmonotone tally'
                chain.blocks.append(candidate)
                for j in range(f+1, t.finalized+1):
                    chain.final_at[chain.blocks[j].block_id] = h
                if 3 <= round_index <= 8:
                    measured.append(candidate)
                produced += 1
                if len(nodes) == 2 and not partitioned:
                    other = nodes[1] if chain is nodes[0] else nodes[0]
                    if fork_choice(other.tip_view(other), chain.tip_view(other)) == 'TakeCandidate':
                        nodes = [chain]
            all_views.extend((c.blocks[:c.tally.finalized+1] for c in nodes))
        final_blocks = {}
        for prefix in all_views:
            for block in prefix[1:]:
                assert final_blocks.setdefault(block.height, block) == block, 'finality disagreement'
        for c in nodes:
            for h, block in final_blocks.items():
                assert h < len(c.blocks) and c.blocks[h] == block, 'final block abandoned'
        chain = max(nodes, key=lambda c: c.tally.tip)
        if configuration in (8, 9):
            assert all(h < len(chain.blocks) and chain.blocks[h] == b for h, b in small_finals.items()), 'small side finalized abandoned block'
        lags = []
        for b in measured:
            at = chain.final_at.get(b.block_id)
            if at is not None:
                lags.append(at-b.height)
            if configuration == 3:
                assert at is not None and at-b.height <= 159, 'offline17 latency bound'
        if configuration == 4:
            assert chain.tally.finalized == 0, 'offline18 unexpectedly finalized'
        if configuration >= 10:
            assert chain.tally.finalized > 0, 'no progress with 17 offline and missed slots'
        return configuration, lags, len(measured)-len(lags), produced
    except AssertionError as error:
        raise AssertionError(f'{NAMES[configuration]} seed={seed}: {error}') from error
