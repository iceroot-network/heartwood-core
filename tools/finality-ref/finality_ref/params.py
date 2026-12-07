"""Parameters and the threshold function.

Every value that the specification calls provisional is a field here, so a different answer
changes one line.
"""
from dataclasses import dataclass


U32_MAX = 0xFFFFFFFF


class Overflow(ValueError):
    """An operation that would overflow an unsigned 32-bit height, round, sequence or slot."""


def check_u32(name: str, value: int) -> int:
    """Heights, rounds, sequence numbers and slots are u32 in headers and records; an operation
    that would leave the range is refused (specification section 3.4)."""
    if not 0 <= value <= U32_MAX:
        raise Overflow("%s %d is outside the u32 range" % (name, value))
    return value


def threshold(seats: int) -> int:
    """floor(2 * seats / 3) + 1: 36 for 53 seats."""
    return (2 * seats) // 3 + 1


@dataclass(frozen=True)
class Params:
    seats: int = 53
    reach: int = 158              # implied-vote reach W, in heights below the header's own
    round_slots: int = 53
    election_check_rounds: int = 24
    seats_per_change: int = 1
    stall_alert_rounds: int = 4
    stall_pause_rounds: int = 24
    jail_election_checks: int = 8       # J: election checks of jail after the next check
    withheld_rounds: int = 128          # R: rounds of withheld rewards after evidence
    # Header layout: True is the chain's layout, the 32-byte validator set hash in every header (249 bytes).
    # False is the 217-byte comparison form, kept only for the size figures and the vector records that use it.
    set_hash_in_header: bool = True
    # Number of the round that holds a fresh network's genesis block. PROVISIONAL (ID format):
    # the block format draft (docs/spec/blocks.md) counts rounds from 1.
    origin_round: int = 1

    @property
    def threshold(self) -> int:
        return threshold(self.seats)

    @property
    def header_len(self) -> int:
        return 249 if self.set_hash_in_header else 217


def scaled(seats: int, **kw) -> Params:
    """Small instance for the models: T = floor(2n/3)+1 and reach W = 3n - 1."""
    base = dict(seats=seats, reach=3 * seats - 1, round_slots=seats)
    base.update(kw)
    return Params(**base)


ICEROOT = Params()
# Lisk's published parameters (101 active seats, threshold 68, three-round window).
LISK = Params(seats=101, reach=3 * 101 - 1, round_slots=101)
