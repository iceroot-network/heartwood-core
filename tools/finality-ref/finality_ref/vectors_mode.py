"""V-F3 records of the fork choice comparison in its two forms: operation `fork_choice` with a `mode` member.

The records are written after every other record of V-F3, so the earlier ones (whose input has no `mode`
member and which are answered by the enforced form) stay byte for byte as they were. `Enforced` is the
comparison on a network that enforces finality; `NotEnforced` skips the comparison of max_height_prevoted
(docs/finality.md section 7, "Rollbacks of earlier fork handling"): a greater height, then the receipt rule,
no block id, and the current tip stays on a full tie. The hand-written cases come first, the seeded random
ones last.
"""
from typing import Dict, List

from . import forkchoice as fc
from .rng import Rng

OP = "fork_choice"


def _record(rec, mode: str, a: fc.TipView, b: fc.TipView, note: str) -> Dict:
    return rec("V-F3", OP, {"current": a.__dict__, "candidate": b.__dict__, "mode": mode},
               {"verdict": fc.prefer_in(mode, a, b)}, note)


def hand_written(rec) -> List[Dict]:
    out = []
    cur = fc.TipView(1, 2, True, True)
    for mode in fc.MODES:
        # every candidate around the current tip (prevoted height 1, height 2): the prevoted height, the height
        # and the two receipt flags
        for mhp in (0, 1, 2):
            for height in (1, 2, 3):
                for cur_flag in (False, True):
                    for cand_flag in (False, True):
                        a = fc.TipView(1, 2, cur_flag, True)
                        b = fc.TipView(mhp, height, cand_flag, True)
                        out.append(_record(rec, mode, a, b,
                                           "the candidate's prevoted height and height around the tip's, "
                                           "and both receipt flags"))
        # a branch without the protected block is refused whatever it holds
        for mhp, height in ((0, 1), (1, 2), (3, 9)):
            out.append(_record(rec, mode, cur, fc.TipView(mhp, height, True, False),
                               "a branch that does not contain the protected block is refused"))
        # a full tie keeps the tip unless it was not received in its slot and the candidate was
        for cur_flag in (False, True):
            for cand_flag in (False, True):
                out.append(_record(rec, mode, fc.TipView(2, 3, cur_flag, True), fc.TipView(2, 3, cand_flag, True),
                                   "a full tie: only the receipt rule can change the tip"))
    # where finality is not enforced the prevoted height does not make a tie a difference
    for cur_flag in (False, True):
        for cand_flag in (False, True):
            for cur_mhp, cand_mhp in ((1, 2), (2, 1), (0, 3)):
                out.append(_record(rec, fc.NOT_ENFORCED, fc.TipView(cur_mhp, 3, cur_flag, True),
                                   fc.TipView(cand_mhp, 3, cand_flag, True),
                                   "equal heights with different prevoted heights are a tie where finality "
                                   "is not enforced"))
    # the two forms disagree
    out.append(_record(rec, fc.ENFORCED, fc.TipView(1, 5, True, True), fc.TipView(3, 4, True, True),
                       "a larger prevoted height beats a greater height where finality is enforced"))
    out.append(_record(rec, fc.NOT_ENFORCED, fc.TipView(1, 5, True, True), fc.TipView(3, 4, True, True),
                       "a larger prevoted height does not beat a greater height where finality is not enforced"))
    out.append(_record(rec, fc.ENFORCED, fc.TipView(3, 4, True, True), fc.TipView(1, 5, True, True),
                       "a greater height with a smaller prevoted height loses where finality is enforced"))
    out.append(_record(rec, fc.NOT_ENFORCED, fc.TipView(3, 4, True, True), fc.TipView(1, 5, True, True),
                       "a greater height wins where finality is not enforced"))
    return out


def random_cases(rec, count: int = 120) -> List[Dict]:
    rng = Rng(0xF3FD)
    out = []
    for mode in fc.MODES:
        for _ in range(count):
            def view():
                return fc.TipView(rng.below(4), rng.below(4), rng.chance(500), not rng.chance(100))
            a, b = view(), view()
            out.append(_record(rec, mode, a, b, ""))
    return out


def gen_f3_modes(rec) -> List[Dict]:
    return hand_written(rec) + random_cases(rec)
