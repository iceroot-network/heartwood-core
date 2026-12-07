"""Byzantine forkers: a private branch built next to the public chain and released at a chosen slot.

Pure data: a header is a plain tuple of integers and bytes, there is no signature or encoded byte
string. A forker only chooses among header values that the validity rules admit. The tally, the
contradiction predicate and the fork choice are the simulator's own."""
import random
from collections import Counter
from copy import deepcopy
from .tally import Header, contradicting, fork_choice, threshold
from .sim import Chain

SEATS = 53
ROUNDS = 16
THRESHOLD = threshold(SEATS)
ACCOUNTABLE = 2 * THRESHOLD - SEATS        # validators provably guilty when two conflicting blocks are final (I-2)
BOUND = ACCOUNTABLE - 1                    # largest number of forkers that cannot cause conflicting finality
MIXED = 0                                  # f value: draw f from 1 to 16 per schedule
PADDED = -1                                # f value: as MIXED, and the forkers pad the shorter branch before each release
CONFIG_BASE, MIXED_CONFIG, PADDED_CONFIG = 100, 200, 201
PAD_BUDGET = 2 * SEATS                     # most blocks the forkers add to a branch before one release
# Per schedule the forkers draw their styles and header-value policies from one of these pools; the
# pools that favour 'both' and 'lo' are the efficient attackers, the others add variety.
STYLE_POOLS = (('private', 'both', 'both', 'public'), ('both',), ('both', 'both', 'both', 'private', 'public'))
POLICY_POOLS = (('lo', 'record', 'mid', 'top', 'rand'), ('lo',), ('lo', 'record'))


def row_name(f):
    return {MIXED: 'byzantine_mixed', PADDED: 'byzantine_tie'}.get(f) or f'byzantine_f{f}'


def config_number(f):
    return {MIXED: MIXED_CONFIG, PADDED: PADDED_CONFIG}.get(f) or CONFIG_BASE + f


def accountable(a, b, predicate=contradicting):
    """Validators with a block on chain a and a block on chain b that satisfy the contradiction predicate."""
    mine = {}
    for block in a.blocks[1:]:
        mine.setdefault(block.producer, []).append(block)
    return {block.producer for block in b.blocks[1:]
            if any(predicate(x, block) for x in mine.get(block.producer, ()))}


def eclipse_set(rng, f, honest, quorum):
    """Honest validators that see only the private branch until the release. Each side needs a quorum
    of validators to finalize and the forkers count on both, so a split can only make two final
    chains when each side holds at least quorum - f honest validators; half the draws aim there."""
    low = quorum - f
    high = len(honest) - low
    if rng.random() < .5 and low <= high:
        size = rng.randint(low, high)
    else:
        size = rng.randint(0, len(honest))
    return set(rng.sample(honest, size))


def plan_cycles(rng, f, honest, quorum):
    """(fork slot, release slot, eclipsed set) for one or two cycles; three rounds remain after the last."""
    cycles, at = [], rng.randrange(2 * SEATS, 5 * SEATS)
    for _ in range(rng.choice((1, 2))):
        release = at + rng.randint(30, 6 * SEATS)
        if release > (ROUNDS - 3) * SEATS:
            break
        cycles.append((at, release, eclipse_set(rng, f, honest, quorum)))
        at = release + rng.randint(SEATS, 3 * SEATS)
    return cycles


class Stop(Exception):
    """The schedule ended on a recorded conflict beyond the bound."""


class Schedule:
    def __init__(self, f, seed, reach, tally_factory, predicate):
        self.rng = random.Random(seed)
        self.reach, self.predicate, self.stats = reach, predicate, Counter()
        self.pad = f == PADDED
        if f in (MIXED, PADDED):
            f = self.rng.randint(1, 16)
        self.f = f
        members = list(range(SEATS))
        self.rng.shuffle(members)
        self.byz, self.honest = set(members[:f]), members[f:]
        styles = self.rng.choice(STYLE_POOLS)
        self.policies = self.rng.choice(POLICY_POOLS)
        self.style = {v: self.rng.choice(styles) for v in sorted(self.byz)}
        self.miss = self.rng.choice((0, 0, .02, .10))
        first = Chain(reach)
        if tally_factory:
            first.tally = tally_factory(reach)
        first.serial = self.serials = 0
        self.cycles = plan_cycles(self.rng, f, self.honest, first.tally.quorum)
        self.nodes, self.home = [first], {v: first for v in self.honest}
        self.holding, self.pub, self.priv, self.slot = False, None, None, 0
        self.records, self.signed = {}, {v: [] for v in self.honest}
        self.top, self.byz_signed = {v: 0 for v in self.byz}, {v: [] for v in self.byz}
        self.finals = {}

    def check(self, condition, message):
        if not condition:
            raise AssertionError(message)

    def block_id(self, chain):
        return self.slot.to_bytes(8, 'little') + bytes([chain.serial])

    def apply(self, chain, header):
        t = chain.tally
        finalized, expected = t.finalized, t.expected
        t.apply(header.producer, header.previous, save_undo=False)
        self.check(t.finalized >= finalized and t.expected >= expected, 'nonmonotone tally (I-4)')
        chain.blocks.append(header)
        if t.finalized > finalized:
            self.register(chain, finalized)

    def register(self, chain, start):
        """Record the final blocks of any chain view the moment they are final; a second block at one
        height, from any view, is conflicting finality (I-1)."""
        for j in range(start + 1, chain.tally.finalized + 1):
            block = chain.blocks[j]
            seen = self.finals.setdefault(j, (block, chain))
            if seen[0] != block:
                self.conflict(seen[1], chain, j)

    def conflict(self, a, b, height):
        guilty = accountable(a, b, self.predicate)
        self.stats['conflicts'] += 1
        self.stats['guilty'] = len(guilty)
        self.check(self.f > BOUND, f'finality disagreement (I-1) at height {height}, {len(guilty)} accountable')
        self.check(len(guilty) >= ACCOUNTABLE, f'accountability (I-2): {len(guilty)} guilty, {ACCOUNTABLE} needed')
        self.check(guilty <= self.byz, 'honest validator accused (I-9)')
        raise Stop

    def sample(self):
        for chain in self.nodes:
            self.register(chain, 0)

    def honest_block(self, v):
        chain = self.home[v]
        t = chain.tally
        h = t.tip + 1
        old = self.records.get(v)
        prev = max(old.height if old else 0, t.validators[v][3])
        if prev >= h:
            return
        header = Header(h, v, prev, t.expected, self.block_id(chain))
        self.stats['presign_checks'] += 1
        if old and contradicting(old, header):
            self.stats['presign_refusals'] += 1
            return
        self.check(all(contradicting(x, header) is None for x in self.signed[v]), 'honest contradiction (I-3)')
        self.signed[v].append(header)
        self.records[v] = header
        self.apply(chain, header)
        self.stats['honest_blocks'] += 1
        self.deliver(chain)

    def mhpf(self, v, chain, policy=None):
        """A previous-forged height the validity rules admit: at least the validator's latest block on
        this chain when that block is inside the reach (rule 3), below the new height (rule 1)."""
        t = chain.tally
        h = t.tip + 1
        last = t.validators[v][3]
        lo, hi = (last if h - last <= self.reach else 0), h - 1
        policy = policy or self.rng.choice(self.policies)
        pick = {'lo': lo, 'record': self.top[v], 'mid': (lo + hi) // 2, 'top': hi}.get(policy)
        if pick is None:
            pick = self.rng.randint(lo, hi)
        return max(lo, min(pick, hi))

    def targets(self, v):
        style = self.style[v]
        if self.holding:
            return {'private': [self.priv], 'both': [self.pub, self.priv], 'public': [self.pub]}[style]
        if len(self.nodes) == 1:
            return list(self.nodes)
        return list(self.nodes) if style == 'both' else [self.rng.choice(self.nodes)]

    def byzantine_block(self, v):
        if self.rng.random() < .05:
            return
        for chain in self.targets(v):
            if not any(chain is c for c in self.nodes):
                continue
            t = chain.tally
            header = Header(t.tip + 1, v, self.mhpf(v, chain), t.expected, self.block_id(chain))
            self.byz_signed[v].append(header)
            self.top[v] = max(self.top[v], header.height)
            self.apply(chain, header)
            self.stats['byz_blocks'] += 1
            self.stats['private_blocks'] += chain is self.priv
            self.deliver(chain)

    @staticmethod
    def key(chain):
        tip = chain.blocks[-1]
        return (tip.prevoted if tip else 0, chain.tally.tip)

    def pad_branches(self):
        """The forkers add blocks to the branch with the lower fork-choice key (prevoted height of the tip,
        then tip height) until the two keys are equal or the budget is spent: while the prevoted heights
        differ their blocks reach back as far as the rules admit (to raise the lower one), once they are
        equal their blocks prevote only the new height and pad the tip height. The header fields of every
        block obey the rules; the placement does not: the padding blocks are added at the release slot, outside
        the forkers' own slots, and the slot-to-producer check is not modelled, so this row's adversary is
        stronger than the protocol allows. All padding blocks that one forker adds on one chain at that slot
        share a block id, so pairs among them are never flagged as contradicting (this affects only the
        double-forger counter of this row; no verdict)."""
        order = sorted(self.byz)
        for _ in range(PAD_BUDGET):
            ka, kb = self.key(self.pub), self.key(self.priv)
            if ka == kb:
                break
            chain = self.pub if ka < kb else self.priv
            v = self.rng.choice(order)
            t = chain.tally
            header = Header(t.tip + 1, v, self.mhpf(v, chain, 'lo' if ka[0] != kb[0] else 'top'), t.expected, self.block_id(chain))
            self.byz_signed[v].append(header)
            self.top[v] = max(self.top[v], header.height)
            self.apply(chain, header)
            self.stats['pad_blocks'] += 1

    def deliver(self, chain):
        """After the release each side compares the other's tip after every block."""
        if self.holding or len(self.nodes) != 2:
            return
        other = self.nodes[1] if chain is self.nodes[0] else self.nodes[0]
        if fork_choice(other.tip_view(other), chain.tip_view(other)) == 'TakeCandidate':
            self.adopt(other, chain)
            self.stats['merged_later'] += 1

    def adopt(self, loser, winner):
        finalized = loser.tally.finalized
        self.check(len(winner.blocks) > finalized and winner.blocks[finalized] == loser.blocks[finalized],
                   'fork choice selected a branch without the finalized block (I-5)')
        self.nodes = [c for c in self.nodes if c is not loser]
        for v, chain in self.home.items():
            if chain is loser:
                self.home[v] = winner

    def fork(self, eclipsed):
        if len(self.nodes) != 1:
            self.stats['forks_skipped'] += 1
            return False
        self.serials += 1
        self.pub, self.priv = self.nodes[0], deepcopy(self.nodes[0])
        self.priv.serial = self.serials
        self.nodes = [self.pub, self.priv]
        for v in eclipsed:
            self.home[v] = self.priv
        self.holding = True
        self.stats['forks'] += 1
        return True

    def release(self):
        a, b = self.pub, self.priv
        self.holding = False
        if self.pad:
            self.pad_branches()
        self.sample()                      # every view, before any comparison or drop
        ab = fork_choice(a.tip_view(a), b.tip_view(a))
        ba = fork_choice(b.tip_view(b), a.tip_view(b))
        self.check(not ab == ba == 'RefuseConflictsWithFinality', 'mutual finality conflict (I-1)')
        self.stats['releases'] += 1
        if ab == 'TakeCandidate':
            self.adopt(a, b)
            self.stats['public_takes_private'] += 1
        elif ba == 'TakeCandidate':
            self.adopt(b, a)
            self.stats['private_takes_public'] += 1
        else:
            self.stats['tie' if ab == ba == 'KeepCurrent' else 'refused'] += 1
            self.stats['padded_ties'] += bool(self.pad and ab == ba == 'KeepCurrent')
        self.stats['private_blocks_seen'] += len(b.blocks) - 1

    def run(self):
        pending, active = list(self.cycles), None
        try:
            for round_index in range(ROUNDS):
                order = list(range(SEATS))
                self.rng.shuffle(order)
                for slot_index, v in enumerate(order):
                    self.slot = round_index * SEATS + slot_index
                    if active and self.slot == active[1]:
                        self.release()
                        active = None
                    if active is None and pending and self.slot == pending[0][0]:
                        cycle = pending.pop(0)
                        active = cycle if self.fork(cycle[2]) else None
                    if self.rng.random() < self.miss:
                        continue
                    self.byzantine_block(v) if v in self.byz else self.honest_block(v)
                self.sample()
            self.sample()
        except Stop:
            pass
        double = sum(any(self.predicate(x, y) for i, x in enumerate(hs) for y in hs[i + 1:])
                     for hs in self.byz_signed.values())
        self.stats['double_forgers'] = double
        self.stats['max_finalized'] = max(c.tally.finalized for c in self.nodes)
        self.stats['f'] = self.f
        return dict(self.stats, conflicts=self.stats['conflicts'])


def run(job, tally_factory=None, predicate=contradicting):
    """job = (f, seed[, reach]); f = MIXED draws f from 1 to 16. Returns a dict of counters, or raises
    AssertionError naming the configuration and the seed."""
    f, seed = job[:2]
    reach = job[2] if len(job) > 2 else 158
    try:
        return Schedule(f, seed, reach, tally_factory, predicate).run()
    except AssertionError as error:
        raise AssertionError(f'{row_name(f)} seed={seed}: {error}') from error
