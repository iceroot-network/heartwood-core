"""Round arithmetic: by height (the earlier scheme) and by slot (from the first activation).

By height, round r holds heights (r-1)*n+1 .. r*n, and a round starts at every height h with
(h-1) mod n = 0. By slot, a round is n consecutive slots from an origin slot; the round of a
block is a function of its slot alone, and the first block whose slot lies at or past the next
round's first slot opens that round, however many slots stayed empty.
"""
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

from .params import check_u32


def height_round(height: int, n: int) -> int:
    if height < 1:
        raise ValueError("height must be 1 or more")
    return (height - 1) // n + 1


def height_round_starts(height: int, n: int) -> bool:
    return height >= 1 and (height - 1) % n == 0


@dataclass(frozen=True)
class SlotRounds:
    """Slot rounds with origin slot `origin` whose first round has number `first_round`."""
    origin: int
    first_round: int
    n: int = 53

    def round_of_slot(self, slot: int) -> int:
        if slot < self.origin:
            raise ValueError("slot before the origin")
        check_u32("slot", slot)
        return check_u32("round", self.first_round + (slot - self.origin) // self.n)

    def producer_index(self, slot: int) -> int:
        if slot < self.origin:
            raise ValueError("slot before the origin")
        return (slot - self.origin) % self.n

    def round_first_slot(self, rnd: int) -> int:
        """First slot of round `rnd`. A round below the scheme's first round has no first slot: it is
        refused, not answered with a slot before the origin."""
        if rnd < self.first_round:
            raise ValueError("round before the first round")
        return check_u32("slot", self.origin + (rnd - self.first_round) * self.n)


def fresh_genesis(n: int = 53, origin_round: int = 1) -> SlotRounds:
    """Genesis sits in slot 0 and in round `origin_round` (1 in the block format draft, which counts
    rounds from 1), so that round holds n-1 forged blocks next to genesis."""
    return SlotRounds(origin=0, first_round=origin_round, n=n)


def in_place(a1_height: int, a1_slot: int, n: int = 53) -> SlotRounds:
    """Slot rounds that start on a chain that counted rounds by height.

    The activation height must itself be a height-based round start. The activation block's slot
    is the origin and the round numbers continue from that block's height-based round.
    """
    if not height_round_starts(a1_height, n):
        raise ValueError("activation height is not a round start by height")
    return SlotRounds(origin=a1_slot, first_round=height_round(a1_height, n), n=n)


@dataclass(frozen=True)
class Scheme:
    """Height rounds below `a1_height`, slot rounds from it. a1_height None means all by height."""
    n: int = 53
    a1_height: Optional[int] = None
    slots: Optional[SlotRounds] = None

    def block_round(self, height: int, slot: int) -> int:
        if self.a1_height is None or height < self.a1_height:
            return height_round(height, self.n)
        assert self.slots is not None
        return self.slots.round_of_slot(slot)


Block = Tuple[int, int]  # (height, slot)


def opens_round(chain: Sequence[Block], scheme: Scheme, parent_round: int) -> List[bool]:
    """For each block, whether it is the first block of its round on this chain."""
    out = []
    prev = parent_round
    for height, slot in chain:
        r = scheme.block_round(height, slot)
        out.append(r > prev)
        prev = r
    return out


def activation_effective_height(chain: Sequence[Block], scheme: Scheme, parent_round: int,
                                activation: int) -> Optional[int]:
    """Height of the first block at or after `activation` that opens a round, or None."""
    flags = opens_round(chain, scheme, parent_round)
    for (height, _), f in zip(chain, flags):
        if height >= activation and f:
            return height
    return None


def attestation_valid(attested_round: int, current_round: int) -> bool:
    """An attestation names a round and is valid in it and in the next one."""
    return current_round in (attested_round, attested_round + 1)
