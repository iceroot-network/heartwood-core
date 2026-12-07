"""The pure rules of m3.qnt, m4.qnt, m4h.qnt and m5.qnt against the Python reference.

For every input of a small domain, the Python function (finality_ref.recovery.forge_decision,
recovery.confirm_record_values, recovery.application_decision, forkchoice.prefer and forkchoice.demotion,
stall.level) gives the expected result; a generated Quint module compares it with the Quint definition
(unmutated) over the same inputs, and `quint run` evaluates the comparison. Exit status 0 when every
case agrees.

    python3 -I conform_b.py [--heights 3]
"""
import argparse
import itertools
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "finality-ref"))
from finality_ref import stall  # noqa: E402
from finality_ref.forkchoice import KEEP, REFUSE, TAKE, TipView, demotion, prefer  # noqa: E402
from finality_ref.params import scaled  # noqa: E402
from finality_ref.recovery import (APPLY, REJECT, VOID, RecoveryRecord, SigningRecord, application_decision,  # noqa: E402
                                   confirm_record_values, forge_decision)

PROD = bytes(32)


def lit(t):
    return "(" + ", ".join(str(x).lower() if isinstance(x, bool) else str(x) for x in t) + ")"


def forge_cases(hmax):
    out = []
    for present in (False, True):
        for rh, rf, rm in itertools.product(range(hmax + 1), repeat=3):
            if not present and (rh, rf, rm) != (0, 0, 0):
                continue
            for own, height, view in itertools.product(range(hmax + 1), range(1, hmax + 1), range(hmax + 1)):
                rec = SigningRecord(rh, rf, rm, bytes([7]), PROD) if present else None
                d = forge_decision(rec, own, height, view, PROD)
                if d[0] == "sign":
                    out.append((present, rh, rf, rm, own, height, view, 0, d[1][0]))
                else:
                    reason = 1 if d[1].startswith("previous") else 2
                    prev = max(rh if present else 0, own)
                    out.append((present, rh, rf, rm, own, height, view, reason, prev))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--heights", type=int, default=3)
    a = ap.parse_args(argv)
    hm = a.heights
    fc = forge_cases(hm)
    conf = [(own, tip, exp) + confirm_record_values(own, tip, exp)
            for own, tip, exp in itertools.product(range(hm + 1), repeat=3)]
    pref = []
    for cm, ch, cr, nm, nh, nr, nf in itertools.product(range(3), range(3), (False, True), range(3), range(3), (False, True), (False, True)):
        r = prefer(TipView(cm, ch, cr, True), TipView(nm, nh, nr, nf))
        pref.append((cm, ch, cr, nm, nh, nr, nf, {KEEP: 0, TAKE: 1, REFUSE: 2}[r]))
    dem = []
    for pair, child, th, fh in itertools.product((False, True), (False, True), range(4), range(4)):
        dem.append((pair, child, th, fh, demotion(pair, child, th, fh) == "RevertTip"))
    p = scaled(4, stall_alert_rounds=2, stall_pause_rounds=4)
    lv = [(c, {stall.OK: 0, stall.STALLED: 1, stall.PAUSED: 2}[stall.level(c, p)]) for c in range(0, 9)]
    app = []
    for ra, fin, rs, seq, anc in itertools.product(range(5), range(5), range(1, 3), range(0, 4), (False, True)):
        d = application_decision(RecoveryRecord(5, rs, ra, b"\0" * 32, ()), parent_finalized=fin, parent_sequence=seq,
                                 anchor_is_ancestor=anc)
        app.append((ra, fin, rs, seq, anc, {APPLY: 0, VOID: 1, REJECT: 2}[d]))

    def lst(rows):
        return "[" + ", ".join(lit(r) for r in rows) + "]"

    src = '''module conf {
  import m3(H = 4, MUT = "none", MODE = "raise") as a3 from "../m3"
  import m4(NH = 2, H = 4, B = 4, BRANCH = 2, BBS = 1, MUT = "none") as a4 from "../m4"
  import m5(N = 4, NREG = 6, H = 4, W = 11, ALERT = 2, PAUSE = 4, G = 2, LIM = 12, RMAX = 4, RET = true, MUT = "none") as a5 from "../m5"
  var x: int
  action init = x' = 0
  action step = x' = x
  pure val forge = %s
  pure val pref = %s
  pure val dem = %s
  pure val lv = %s
  pure val conf = %s
  pure val app = %s
  // m3.decide and m5.forgeSign give the same result as forge_decision (reason class and previous forged height)
  val okForge3: bool = forge.foldl(true, (ok, c) => {
    val d = a3::decide(c._1, c._2, c._3, c._4, c._5, c._6, c._7)
    ok and (if (c._8 == 0) d.reason == 0 else d.reason != 0) and (c._8 != 1 or d.reason == 1) and (c._8 != 2 or d.reason >= 2) and d.prev == c._9
  })
  val okForge5: bool = forge.foldl(true, (ok, c) => {
    val d = a5::forgeSign(c._1, c._2, c._3, c._4, c._5, c._6, c._7)
    ok and (if (c._8 == 0) d._1 == 0 else d._1 == c._8) and d._2 == c._9
  })
  val okPref: bool = pref.foldl(true, (ok, c) => ok and a4::prefer(c._1, c._2, c._3, c._4, c._5, c._6, c._7) == c._8)
  val okDem: bool = dem.foldl(true, (ok, c) => ok and a4::revertTip(c._1, c._2, c._3, c._4) == c._5)
  val okApp: bool = app.foldl(true, (ok, c) => ok and a5::appDec(c._1, c._2, c._3, c._4, c._5) == c._6)
  val okLvl: bool = lv.foldl(true, (ok, c) => ok and a5::lvl(c._1) == c._2)
  // m3.confirm: max(own, tip) and the expected MHP (confirm_record_values with no operator values)
  val okConf: bool = conf.foldl(true, (ok, c) => ok and (if (c._1 > c._2) c._1 else c._2) == c._4 and c._3 == c._5)
}
''' % (lst(fc), lst(pref), lst(dem), lst(lv), lst(conf), lst(app))
    d = os.path.join(HERE, "tmp")
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, "conf_b.qnt")
    open(path, "w").write(src)
    bad = 0
    for inv in ("okForge3", "okForge5", "okPref", "okDem", "okLvl", "okConf", "okApp"):
        r = subprocess.run(["quint", "run", path, "--main", "conf", "--backend", "typescript", "--max-steps", "1", "--max-samples", "1",
                            "--invariants", inv], capture_output=True, text=True, cwd=d)
        ok = "No violation found" in r.stdout
        bad += 0 if ok else 1
        print("%-10s %s" % (inv, "agrees" if ok else "DIFFERS"), "(forge cases %d, prefer %d, demotion %d, level %d, confirm %d)" % (
            len(fc), len(pref), len(dem), len(lv), len(conf)) if inv == "okForge3" else "")
        if not ok:
            print(r.stdout[-800:], r.stderr[-800:])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
