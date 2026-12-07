"""A set-change world: rounds of a seated set with elections, jail, resignations and the gate.

A world is a fresh chain. Its round `r` (a world index; the position in the list of rounds and the
number in the log) is the round numbered `origin_round + r`: the genesis block opens world round 0,
which is round 1 of the block format. Everything the specification states in round numbers (the
cadence of the election checks, the jail end, the withheld bound) is computed from the round number
and written back as a world index.

The vector convention for production order: in round r the seated validators produce in
ascending order of id, rotated left by r mod seats. Real nodes use the unbiased permutation
instead; the gate and the tally do not depend on the order.
"""
from typing import Dict, List

from .params import Params
from .setchange import (Pending, election_check, jail_end_round, must_leave, next_sequence, one_seat_ok,
                        takes_effect, withheld_until_round)
from .tally import Tally


def run_world(p: Params, initial_ranking: List[int], rounds: List[Dict], gate=takes_effect) -> Dict:
    """rounds[r] may hold: ranking (new full ranking), jail, resign, revoke, offline (id lists).

    Event timing in world round r: a new ranking, resignations and revokes are the state that round r's
    election check reads (the completed state of the parent block); `jail` is evidence recorded in blocks of
    round r, so it applies after the round's check and is first seen by the next check; its jail end and
    withheld bound are computed from round r's own number. The log lists a round's evidence entries
    first, in the order of the inputs (before the round's effect and election entries), whatever the
    timing of their effect on eligibility. The accused is not eligible for exactly J checks
    whether or not round r is a check round. Its evidence height is the height of the round's opening block (the
    parent's height in a round with no block); a seated validator whose last evidence is at or above its
    `seat_start` must leave at a check even after its jail ends, until a change removes it (`setchange.must_leave`).

    A round in which no seated validator produces has no opening block: it has no due effect and
    no election check, whatever its number (specification section 11). A change that was due in
    such a round takes effect at the next round that has an opening block.

    No election check runs in the round the genesis block opens (world round 0), whatever the cadence;
    the first check is in the first later round whose number is a multiple of the cadence.

    Returns the log of effects and checks, the seated sequence and finalized height per round,
    and whether the one-seat bound held between consecutive finalized heights: the seated sets
    in force when the finalized height first reached each of two consecutive values differ by
    at most `seats_per_change` seats. `gate` is the effect rule; the tests replace it by a
    weaker one to show that the bound check can fail.
    """
    ranking = list(initial_ranking)
    seated = sorted(ranking[:p.seats])
    sequence = 0
    tally = Tally.anchored(p, 0, seated)
    pending = None
    jail_end: Dict[int, int] = {}
    withheld: Dict[int, int] = {}
    evidence_height: Dict[int, int] = {}
    resigned = set()
    last_own: Dict[int, int] = {}
    log: List[list] = []
    per_round: List[list] = []
    snapshots = [(0, tuple(seated))]       # (finalized height, seated set when it was first reached)
    origin = p.origin_round
    for r, ev in enumerate(rounds):
        rnd = origin + r                    # the round number of world round r
        if "ranking" in ev:
            ranking = list(ev["ranking"])
        # Evidence is recorded in blocks of round r, after the check that opens it. It is logged here, in the
        # order of the inputs, but only `jail_next` and `withheld_next` take it; the check of this round reads
        # `jail_end` and `withheld`, the state of the parent block.
        jail_next, withheld_next = dict(jail_end), dict(withheld)
        recorded = []
        for v in ev.get("jail", []):
            if v in jail_next and r < jail_next[v]:
                log.append(["evidence_refused", r, v])
                continue
            if v in withheld_next and r < withheld_next[v]:
                log.append(["evidence_refused", r, v])
                continue
            jail_next[v] = jail_end_round(rnd, p) - origin
            withheld_next[v] = withheld_until_round(rnd, p) - origin
            recorded.append(v)
            log.append(["jailed", r, v, jail_next[v], withheld_next[v]])
        resigned |= set(ev.get("resign", []))
        resigned -= set(ev.get("revoke", []))
        offline = set(ev.get("offline", []))
        first_height = tally.tip + 1
        due = pending is not None and gate(pending, tally.finalized, True)
        after = sorted((set(seated) - {pending.leaving}) | {pending.entering}) if due else seated
        k = r % p.seats
        order = after[k:] + after[:k]
        producers = [v for v in order if v not in offline]
        # the seat starts of the tally after the parent of the opening block (section 9.3, "must leave")
        seat_start = {v: s.seat_start for v, s in tally.val.items()}
        if producers:                       # the round has an opening block
            if due:
                old = list(seated)
                seated = after
                sequence = next_sequence(sequence)
                tally.seat_change(pending.leaving, pending.entering, first_height)
                log.append(["effect", r, pending.leaving, pending.entering, sequence])
                pending = None
            jailed_now = {v for v, e in jail_end.items() if r < e}
            eligible = [v for v in ranking if v not in jailed_now and v not in resigned]
            check_here = r > 0              # no check in the round the genesis block opens
            leave = {v for v in seated if must_leave(seat_start.get(v), evidence_height.get(v))}
            res = election_check(rnd, p, ranking, seated, (jailed_now | leave) & set(seated), eligible, pending) \
                if check_here else None
            if res is not None:
                pending = Pending(first_height, res[0], res[1])
                log.append(["election", r, first_height, res[0], res[1]])
            for v in producers:
                h = tally.tip + 1
                tally.apply(h, v, last_own.get(v, 0))
                last_own[v] = h
        # The evidence listed in this round takes hold now: the next check is the first to see it.
        jail_end, withheld = jail_next, withheld_next
        for v in recorded:
            evidence_height[v] = first_height if producers else first_height - 1
        if tally.finalized != snapshots[-1][0]:
            snapshots.append((tally.finalized, tuple(seated)))
        per_round.append([r, tally.tip, tally.finalized, sequence])
    one_seat = all(one_seat_ok(a, b, p.seats_per_change) for (_, a), (_, b) in zip(snapshots, snapshots[1:]))
    return {"log": log, "rounds": per_round, "one_seat": one_seat,
            "final_seated": list(seated), "digest": tally.digest()[:8].hex()}
