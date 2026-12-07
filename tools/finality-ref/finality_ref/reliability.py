"""Slots assigned and missed, counted by slot from the first activation (specification section 3.2).

Before the activation a round is `n` blocks by height, the forging order is that of the round of the
block that follows an empty slot, and an empty slot belongs to the validator at index `slot mod n` of
that order. After it a round is `n` consecutive slots from the origin slot: an empty slot belongs to
the producer index `(slot - origin) mod n` of the order of the round that the slot itself is in, so
every seated validator is assigned exactly one slot in every complete round. The reliability figure is
`floor(10^6 * produced / (produced + missed))`, absent when both are 0 (the indexer's definition over a
window of chain time; this module takes the whole chain as its window).

The order of a round is the seated validators rotated left by `round mod n`, the convention of the
set-change worlds; real nodes use the unbiased permutation, which changes no count here.
PROVISIONAL (ID format): the missed-slot rule before the activation follows docs/spec/indexer.md of
the block format draft, which writes `slot mod activeValidators` without an origin.
"""
from typing import Dict, List, Optional, Sequence, Tuple

from .rounds import Scheme


def order_of_round(rnd: int, n: int) -> List[int]:
    k = rnd % n
    seats = list(range(n))
    return seats[k:] + seats[:k]


def missed_slots(blocks: Sequence[Tuple[int, int, int]], scheme: Scheme) -> List[Tuple[int, int, int]]:
    """(slot, validator, round) for every slot strictly between two consecutive blocks. `blocks` are
    (height, slot, producer) in chain order."""
    n = scheme.n
    out = []
    for (h0, s0, _), (h1, s1, _) in zip(blocks, blocks[1:]):
        for s in range(s0 + 1, s1):
            if scheme.a1_height is not None and scheme.slots is not None and s >= scheme.slots.origin:
                rnd, idx = scheme.slots.round_of_slot(s), scheme.slots.producer_index(s)
            else:
                rnd, idx = scheme.block_round(h1, s1), s % n
            out.append((s, order_of_round(rnd, n)[idx], rnd))
    return out


def reliability_ppm(produced: int, missed: int) -> Optional[int]:
    return None if produced + missed == 0 else (10 ** 6 * produced) // (produced + missed)


def figures(blocks: Sequence[Tuple[int, int, int]], scheme: Scheme) -> Dict:
    """Per validator produced, missed and the figure; per round (from the activation, complete
    rounds only) the number of slots assigned to each validator."""
    n = scheme.n
    missed = missed_slots(blocks, scheme)
    produced: Dict[int, int] = {v: 0 for v in range(n)}
    miss: Dict[int, int] = {v: 0 for v in range(n)}
    for _, _, v in blocks:
        produced[v] += 1
    for _, v, _ in missed:
        miss[v] += 1
    per_round: Dict[int, Dict[int, int]] = {}
    if scheme.a1_height is not None and scheme.slots is not None and blocks:
        origin = scheme.slots.origin
        last_round = scheme.block_round(blocks[-1][0], blocks[-1][1])
        for h, s, v in blocks:
            if h >= scheme.a1_height:
                r = scheme.slots.round_of_slot(s)
                if r < last_round:
                    per_round.setdefault(r, {}).setdefault(v, 0)
                    per_round[r][v] += 1
        for s, v, r in missed:
            if s >= origin and r < last_round:
                per_round.setdefault(r, {}).setdefault(v, 0)
                per_round[r][v] += 1
    return {"produced": [produced[v] for v in range(n)], "missed": [miss[v] for v in range(n)],
            "ppm": [reliability_ppm(produced[v], miss[v]) for v in range(n)],
            "assigned_per_round": [[r, [per_round[r].get(v, 0) for v in range(n)]] for r in sorted(per_round)]}
