"""The finality-gated set change, jail and withheld rewards."""
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence

from .params import Params, check_u32


@dataclass(frozen=True)
class Pending:
    election_height: int
    leaving: int
    entering: int


def is_check_round(rnd: int, p: Params) -> bool:
    """Whether round `rnd`'s number is a multiple of the cadence, as the node's `set_change::is_check_round` answers.

    The rule is about round numbers only. No check runs in the round the genesis block opens (docs/finality.md
    section 11, at a round start), whatever the cadence: that round has no opening block above the genesis, so the
    round start excludes it, not this rule (`worlds.run_world` checks no world round 0; idref's round start checks
    no round below 2). Round 1 is a multiple of a cadence of 1 here, and still no check runs in it."""
    return rnd % p.election_check_rounds == 0


def election_check(rnd: int, p: Params, ranking: Sequence[int], seated: Iterable[int],
                   jailed: Iterable[int], eligible: Iterable[int],
                   pending: Optional[Pending]) -> Optional[tuple]:
    """Return (leaving, entering) to record in the round's first block, or None.

    `ranking` lists every registered validator by descending vote weight with ties already
    broken. `eligible` is the registered validators that are not jailed and not resigned. The
    check runs only on a check round and only when no change is pending; one seat changes.

    `jailed` holds the validators jailed at the check and the seated validators that must leave although their
    jail has ended (`must_leave`, docs/finality.md section 9.3); the caller passes both. A jailed seated validator
    (one of `jailed`) leaves first (with several, the lowest-ranked of them in the full ranking), and
    the best-ranked eligible validator outside the set enters; with no such validator nothing is recorded, and
    nothing else leaves in the jailed validator's place. Only without a jailed seated validator does a seated
    validator that is not eligible for another reason (resigned, or not registered) leave: the last of them
    in the full ranking. Only when every seated validator is eligible does the lowest-ranked seated validator
    outside the top `seats` eligible leave.
    """
    if not is_check_round(rnd, p) or pending is not None:
        return None
    pos = {v: i for i, v in enumerate(ranking)}
    seated = list(seated)
    seated_set = set(seated)
    jailed = set(jailed)
    eligible_set = set(eligible) - jailed
    elig = [v for v in ranking if v in eligible_set]
    enter_pool = [v for v in elig if v not in seated_set]
    ineligible = [v for v in seated if v not in eligible_set]
    leaving_pool = [v for v in ineligible if v in jailed] or ineligible
    if leaving_pool:
        if not enter_pool:
            return None
        leaving = max(leaving_pool, key=lambda v: (pos.get(v, len(pos)), v))
        return (leaving, enter_pool[0])
    target = elig[:p.seats]
    target_set = set(target)
    out = [v for v in seated if v not in target_set]
    inside = [v for v in target if v not in seated_set]
    if not out or not inside:
        return None
    leaving = max(out, key=lambda v: (pos.get(v, len(pos)), v))
    return (leaving, inside[0])


def must_leave(seat_start: Optional[int], evidence_height: Optional[int]) -> bool:
    """Whether a seated validator must leave at a check although its jail may have ended (docs/finality.md section
    9.3): the last evidence recorded against it was recorded at or above its `seat_start` in the tally after the
    parent of the opening block, so it was found guilty in the seat it still holds. It stays so until a change removes
    it; a validator that entered at this round start (no `seat_start` there) or after its last evidence is not."""
    if seat_start is None or evidence_height is None:
        return False
    return evidence_height >= seat_start


def takes_effect(pending: Pending, finalized_at_parent: int, at_round_start: bool) -> bool:
    """The change takes effect at the first round start whose parent block already has a
    finalized height at or above the election block's height."""
    return at_round_start and finalized_at_parent >= pending.election_height


def jail_end_round(evidence_round: int, p: Params) -> int:
    """First round at which the accused is eligible again: J election checks after the next one."""
    k = p.election_check_rounds
    check_u32("evidence round", evidence_round)
    return check_u32("jail end round", (evidence_round // k + 1 + p.jail_election_checks) * k)


def withheld_until_round(evidence_round: int, p: Params) -> int:
    check_u32("evidence round", evidence_round)
    return check_u32("withheld bound", evidence_round + p.withheld_rounds)


def next_sequence(sequence: int) -> int:
    """The set sequence after one gated change; refused at the u32 limit."""
    return check_u32("set sequence", check_u32("set sequence", sequence) + 1)


def evidence_admissible(rnd: int, jail_end: int, withheld_until: int, pair_recorded: bool) -> bool:
    return (not pair_recorded) and rnd >= jail_end and rnd >= withheld_until


def evidence_already_penalized(header_rounds: Sequence[int], last_penalty_round: Optional[int]) -> bool:
    """Rule EVR-10 (docs/spec/operations.md 7.14): an EVIDENCE is refused when no header's round is above the
    round of the block that recorded the last EVIDENCE against the accused; with none recorded there is no
    bound. The round is kept after the jail and withheld periods end, so the periods are not read here."""
    for r in header_rounds:
        check_u32("header round", r)
    if last_penalty_round is None:
        return False
    check_u32("last penalty round", last_penalty_round)
    return not any(r > last_penalty_round for r in header_rounds)


def block_withheld(withheld_until: int, evidence_height: int, height: int, rnd: int) -> bool:
    return height > evidence_height and rnd < withheld_until


def withheld_split(reward: int, donations: Sequence[int]) -> tuple:
    """(validator share burned, donations paid). The reward stays issued; the share is burned."""
    paid = sum(donations)
    if paid > reward:
        raise ValueError("donations exceed the reward")
    return reward - paid, paid


def one_seat_ok(old_members: Iterable[int], new_members: Iterable[int], seats_per_change: int = 1) -> bool:
    return len(set(new_members) - set(old_members)) <= seats_per_change
