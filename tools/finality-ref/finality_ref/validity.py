"""Header validity rules 0 to 4 of section 5 (the generator check and signatures are judged
elsewhere), and the sequence number that the validator set hash carries.

The inputs are chain facts, never tally state: the validator's latest block on the chain the new
block extends is read from the chain itself. The tally's own `last_own` restarts at 0 when a
validator re-enters the seated set, so using it for rule 3 would accept a header that the rule
refuses.
"""
from typing import Dict, List, Optional, Sequence, Tuple

from .recovery import set_hash as hash_of_set

PRE_LIFT, SHADOW, ENFORCED = "pre_lift", "shadow", "enforced"
PHASES = (PRE_LIFT, SHADOW, ENFORCED)


def latest_own_on_chain(chain: Sequence[Tuple[int, int]], producer: int) -> int:
    """Height of `producer`'s latest block on the chain, 0 if it has none. `chain` lists
    (height, producer) for the blocks the new block extends."""
    return max((h for h, v in chain if v == producer), default=0)


def hash_sequence(phase: str, gated_sequence: int) -> int:
    """The sequence inside the set hash: 0 until enforcement (the set is sealed as sequence 0 there,
    and the shadow period's ungated membership changes never move it), then the count of gated
    changes and recoveries."""
    return gated_sequence if phase == ENFORCED else 0


def header_set_hash(chain_id: int, genesis_hash: bytes, phase: str, gated_sequence: int,
                    seats: Sequence[tuple]) -> bytes:
    return hash_of_set(chain_id, genesis_hash, hash_sequence(phase, gated_sequence), seats)


def header_validity(*, phase: str, height: int, mhpf: int, mhp: int, set_hash: Optional[bytes],
                    expected_mhp: int, chain_latest_own: int, expected_set_hash: Optional[bytes],
                    reach: int, set_hash_kept: bool = True) -> Dict[str, List[int]]:
    """Rules 0 to 4. Returns the rules that make the header invalid and, separately, the rules that
    are computed and counted but not enforced in the shadow period.

    `set_hash_kept` is True for the chain's layout; False reads the 217-byte comparison form.

    Rule 0 before the lift: MHPF, MHP and the set hash are all zero (an absent hash counts as zero).
    Rule 1 from the lift: MHPF < height.
    Rule 2 from enforcement: MHP equals the node's expected prevoted height (counted in the shadow).
    Rule 3 from enforcement: MHPF >= the validator's latest block on the chain, if that block lies
           within the reach of this height (height - reach, saturating at 0, or above); counted in the
           shadow.
    Rule 4 from the lift: the set hash equals the hash of the round's seated set (not applied to the
           217-byte comparison form).
    """
    if phase not in PHASES:
        raise ValueError("phase")
    invalid: List[int] = []
    counted: List[int] = []
    if phase == PRE_LIFT:
        if mhpf != 0 or mhp != 0 or (set_hash is not None and set_hash != bytes(32)):
            invalid.append(0)
        return {"invalid": invalid, "counted_only": counted}
    if mhpf >= height:
        invalid.append(1)
    if mhp != expected_mhp:
        (invalid if phase == ENFORCED else counted).append(2)
    if chain_latest_own > 0 and chain_latest_own >= max(0, height - reach) and mhpf < chain_latest_own:
        (invalid if phase == ENFORCED else counted).append(3)
    if set_hash_kept and set_hash != expected_set_hash:
        invalid.append(4)
    return {"invalid": invalid, "counted_only": counted}
