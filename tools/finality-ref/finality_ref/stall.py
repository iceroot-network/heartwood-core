"""The stall counter, its levels and the pause filter.

The levels are `ok`, `stalled` and `paused` (docs/finality.md section 13). The threshold of the middle level is
the alert threshold (`Params.stall_alert_rounds`): at or above it the node logs an alert and reports `stalled`."""
from .params import Params

OK, STALLED, PAUSED = "ok", "stalled", "paused"

PAUSE_ALLOWED = frozenset({
    "evidence",
    "validator_registration",
    "validator_resignation",
    "validator_resignation_revoke",
    "validator_update",
    "htlc_claim",
    "htlc_refund",
})


def stall_rounds(current_round: int, last_advance_round: int) -> int:
    """Rounds since the round of the last block whose application advanced the finalized height."""
    return max(0, current_round - last_advance_round)


def level(rounds_since_progress: int, p: Params) -> str:
    """`paused` from the pause threshold, `stalled` from the alert threshold, else `ok`."""
    if rounds_since_progress >= p.stall_pause_rounds:
        return PAUSED
    if rounds_since_progress >= p.stall_alert_rounds:
        return STALLED
    return OK


def block_allowed(kinds, rounds_since_progress: int, p: Params) -> bool:
    """A block is valid in a pause only if every transaction is of an allowed kind."""
    if level(rounds_since_progress, p) != PAUSED:
        return True
    return all(k in PAUSE_ALLOWED for k in kinds)
