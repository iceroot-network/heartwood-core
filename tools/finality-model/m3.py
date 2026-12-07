"""Model M3: the forger's signing record under an adversarial relay, crashes and record loss.

One honest validator. The environment chooses, for each attempt, the height of the block to
forge, the validator's latest block on the relay's chain (`own_latest`) and the prevoted height
in the relay's finality view. The forger applies the decision rule of the specification
(`forge_decision`), writes the record before the block leaves, and the model explores every
sequence of attempts, crashes and record losses up to a bound.

Invariants:
  I-3  every pair of headers the validator ever signed is non-contradicting, as long as no record
       was lost, or every loss was followed by a confirmation whose values cover every lost
       signature.
  Open case: a confirmation that does not cover a lost signature can produce a contradiction; the
       model finds and archives such a trace (the case the operator is warned about).
"""
import argparse
import itertools
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "finality-ref"))

from finality_ref.evidence import HV, contradicting  # noqa: E402
from finality_ref.recovery import SigningRecord, confirm_record_values, forge_decision  # noqa: E402

PROD = bytes(32)


def contra(a, b):
    """a, b are (height, mhpf, mhp, id) of signed headers."""
    return contradicting(HV(a[0], PROD, a[1], a[2], bytes([a[3] % 250 + 1, 0])),
                         HV(b[0], PROD, b[1], b[2], bytes([b[3] % 250 + 1, 1]))) is not None


def explore(H, steps, mutations=(), allow_loss=True, mode="raise"):
    mut = set(mutations)
    # state: (record or None, signed tuple of headers, lost flag set of (height, mhp) signatures lost,
    #         waiting_confirm bool)
    start = (None, (), (), False)
    seen = {start}
    frontier = [start]
    counter = 0
    result = {"violation": None, "states": 1}
    for depth in range(steps):
        nxt = []
        for state in frontier:
            rec, signed, lost, waiting = state
            moves = []
            if waiting:
                # the operator confirms: chain-derived values (tip and expected MHP from the relay's view),
                # possibly raised by the operator to cover every lost signature
                max_lost_h = max((h for h, m in lost), default=0)
                max_lost_m = max((m for h, m in lost), default=0)
                for tip in range(0, H + 1):
                    for own in range(0, H + 1):
                        for exp in range(0, H + 1):
                            if mode == "bounded" and (tip < max_lost_h or exp < max_lost_m):
                                continue
                            ch, cm = confirm_record_values(own, tip, exp)
                            if "confirm_uses_own_latest_only" in mut:
                                ch = own
                            if mode == "raise":
                                ch = max(ch, max_lost_h)
                                cm = max(cm, max_lost_m)
                            moves.append(("confirm", (own, tip, exp),
                                          (SigningRecord(ch, 0, cm, bytes([200]), PROD), signed, lost, False)))
            else:
                for height in range(1, H + 1):
                    for own in range(0, H + 1):
                        for view in range(0, H + 1):
                            if "no_presign_check" in mut:
                                prev = max(rec.height if rec else 0, own)
                                d = ("skip", "prev") if prev >= height else ("sign", (prev, view))
                            elif "restart_without_record_max" in mut:
                                prev = own
                                d = ("skip", "prev") if prev >= height else ("sign", (prev, view))
                                if d[0] == "sign" and rec is not None:
                                    cand = HV(height, PROD, prev, view, b"\xff" * 32)
                                    old = HV(rec.height, PROD, rec.mhpf, rec.mhp, rec.block_id)
                                    if contradicting(old, cand):
                                        d = ("skip", "contradict")
                            else:
                                d = forge_decision(rec, own, height, view, PROD)
                            if d[0] != "sign":
                                continue
                            counter += 1
                            hdr = (height, d[1][0], d[1][1], counter)
                            newrec = SigningRecord(height, hdr[1], hdr[2], bytes([counter % 250 + 1]), PROD)
                            moves.append(("sign", (height, own, view), (newrec, signed + (hdr,), lost, False)))
                if allow_loss and rec is not None:
                    moves.append(("lose_record", None, (None, signed, tuple(sorted({(h[0], h[2]) for h in signed})), True)))
            for kind, arg, ns in moves:
                key = (ns[0] and (ns[0].height, ns[0].mhpf, ns[0].mhp), tuple((h[0], h[1], h[2]) for h in ns[1]),
                       ns[2], ns[3])
                if key in seen:
                    continue
                seen.add(key)
                result["states"] += 1
                # invariant on the new header
                if kind == "sign":
                    newh = ns[1][-1]
                    for old in ns[1][:-1]:
                        if contra(old, newh):
                            result["violation"] = {
                                "invariant": "I-3", "pair": [list(old[:3]), list(newh[:3])],
                                "trace": [list(h[:3]) for h in ns[1]], "lost": [list(x) for x in ns[2]]}
                            return result
                nxt.append(ns)
        frontier = nxt
        if not frontier:
            break
    return result


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--heights", type=int, default=4)
    ap.add_argument("--steps", type=int, default=5)
    ap.add_argument("--mut", nargs="*", default=[])
    ap.add_argument("--no-loss", action="store_true")
    ap.add_argument("--mode", default="raise", choices=["raise", "bounded", "unbounded"],
                    help="raise: the operator raises the values to cover every lost signature; bounded: chain-derived values, with tip and expected height at or above every lost signature; unbounded: chain-derived values only")
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    t0 = time.time()
    res = explore(a.heights, a.steps, a.mut, not a.no_loss, a.mode)
    res.update({"model": "M3", "heights": a.heights, "steps": a.steps, "mutations": a.mut,
                "loss": not a.no_loss, "confirmation_mode": a.mode,
                "seconds": round(time.time() - t0, 2)})
    text = json.dumps(res, sort_keys=True)
    if a.out:
        open(a.out, "w").write(json.dumps(res, indent=1, sort_keys=True) + "\n")
    print(text[:900])
    return 1 if res["violation"] else 0


if __name__ == "__main__":
    sys.exit(main())
