"""Run lists of build B (models M3, M4, M5), in the shapes run_queue.py reads (see its EXTRA table)."""

M3_INV = "inv3 inv3covered flagMatch sane"


def m3(n, h, mode, mut="none"):
    return "H=%d MODE=%s" % (h, mode)


EXTRA = {
    "m3": ("apalache", [
        # id, model, params, mutation, invariants, steps, timeout, expect, note
        ("m3-n4-raise", "m3", "H=8 MODE=raise", "none", M3_INV, 10, 86400, "pass",
         "table n=4: depth 2T+2 = 8, length depth + 2 = 10; the operator raises the confirmed values to cover every lost signature"),
        ("m3-n4-bounded", "m3", "H=8 MODE=bounded", "none", M3_INV, 10, 86400, "pass",
         "table n=4; chain-derived confirmation with tip and expected MHP at or above every lost signature"),
        ("m3-n4-unbounded-open", "m3", "H=8 MODE=unbounded", "none", "inv3", 10, 86400, "violation",
         "H = 8 (n = 4); free relay view; the case the specification leaves to the operator: chain-derived values below a lost signature"),
        ("m3-n4-wopen", "m3", "H=8 MODE=unbounded", "none", "wOpenCase", 10, 86400, "violation",
         "H = 8 (n = 4); free relay view; witness: a confirmation below a lost signature, then a contradicting header"),
        ("m3-n4-mut-restart_without_record_max", "m3", "H=8 MODE=raise", "restart_without_record_max", "inv3", 10, 86400, "violation",
         "restart without max(record, chain): I-3 fails"),
        ("m3-n4-mut-no_presign_check", "m3", "H=8 MODE=raise", "no_presign_check", "inv3", 10, 86400, "violation",
         "no MHP check before signing: I-3 fails under an adversarial view"),
        ("m3-n4-mut-confirm_uses_own_latest_only", "m3", "H=8 MODE=bounded", "confirm_uses_own_latest_only", "inv3", 10, 86400, "violation",
         "confirm-record writes ownLatest instead of max(ownLatest, tip): I-3 fails with a discarded branch below the tip"),
        ("m3-n4-wsign", "m3", "H=8 MODE=raise", "none", "wSign", 10, 3600, "violation", "coverage: a signature"),
        ("m3-n4-wcrash", "m3", "H=8 MODE=raise", "none", "wCrash", 10, 3600, "violation", "coverage: a crash between the record write and the send"),
        ("m3-n4-wrefuse3", "m3", "H=8 MODE=raise", "none", "wRefuse3", 10, 3600, "violation", "coverage: failover to a lagging relay, the pre-signing check refuses on condition 3"),
        ("m3-n4-wrefusep", "m3", "H=8 MODE=raise", "none", "wRefuseP", 10, 3600, "violation", "coverage: previous forged height not below the height (skip)"),
        ("m3-n4-wloss", "m3", "H=8 MODE=raise", "none", "wLoss", 10, 3600, "violation", "coverage: record loss with a signature on record"),
        ("m3-n7-wopen", "m3", "H=12 MODE=unbounded", "none", "wOpenCase", 14, 86400, "violation",
         "H = 12 (n = 7); free relay view; witness of the case the specification leaves to the operator"),
        # consistent relay view (view below the height of the signed block; confirmation reads an expected MHP not above the tip)
        ("m3-n4-hv-unbounded-open", "m3", "H=8 MODE=unbounded_hv", "none", "inv3", 10, 86400, "violation",
         "H = 8 (n = 4); consistent view; the case the specification leaves to the operator"),
        ("m3-n4-hv-wopen", "m3", "H=8 MODE=unbounded_hv", "none", "wOpenCase", 10, 86400, "violation",
         "H = 8 (n = 4); consistent view; witness of the case the specification leaves to the operator"),
        ("m3-n7-hv-wopen", "m3", "H=12 MODE=unbounded_hv", "none", "wOpenCase", 14, 86400, "violation",
         "H = 12 (n = 7); consistent view; witness of the case the specification leaves to the operator"),
        ("m3-n4-hv-mut-restart_without_record_max", "m3", "H=8 MODE=raise_hv", "restart_without_record_max", "inv3", 10, 86400, "violation",
         "consistent view; restart without max(record, chain): I-3 fails"),
        ("m3-n4-hv-mut-no_presign_check", "m3", "H=8 MODE=raise_hv", "no_presign_check", "inv3", 10, 86400, "violation",
         "consistent view; no MHP check before signing: I-3 fails (or not: see the record)"),
        ("m3-n4-hv-mut-confirm_uses_own_latest_only", "m3", "H=8 MODE=bounded_hv", "confirm_uses_own_latest_only", "inv3", 10, 86400, "violation",
         "consistent view; confirm-record writes ownLatest instead of max(ownLatest, tip): I-3 fails"),
        # control runs: the consistent-view guard bites (free mode signs a header with MHP at or above its height; the guarded mode never does)
        ("m3-n4-ctrl-free-viewsBelowHeight", "m3", "H=8 MODE=raise", "none", "viewsBelowHeight", 6, 3600, "violation",
         "control: with a free view a signed header can carry an MHP at or above its height"),
        ("m3-n4-ctrl-hv-viewsBelowHeight", "m3", "H=8 MODE=raise_hv", "none", "viewsBelowHeight", 8, 21600, "pass",
         "control: with a consistent view every signed header carries an MHP below its height"),
        ("m3-n7-raise", "m3", "H=12 MODE=raise", "none", M3_INV, 14, 86400, "pass", "table n=7: depth 12, length 14"),
        ("m3-n7-bounded", "m3", "H=12 MODE=bounded", "none", M3_INV, 14, 86400, "pass", "table n=7"),
    ]),
}

M4H_INV = "inv5 l5 noFaultSanction"


def m4h_rows():
    rows = []
    for n, d in ((4, 8), (7, 12), (10, 16)):
        p = "D=%d S=3" % d
        rows += [
            ("m4h-n%d-base" % n, "m4h", p, "none", M4H_INV, 10, 21600, "pass",
             "table n=%d (depth %d): the heal after a partition of T against n - T; I-5 for the majority side, LV-5 as bounded response, sanction only for a conflict" % (n, d)),
            ("m4h-n%d-mut-permanent_ban" % n, "m4h", p, "permanent_ban", "l5", 10, 21600, "violation",
             "permanent ban of conflicting peers: the minority never adopts the majority chain (LV-5 fails)"),
        ]
    p = "D=8 S=3"
    rows += [
        ("m4h-n4-wsanction", "m4h", p, "none", "wSanction", 10, 3600, "violation", "coverage: a conflicting peer is disconnected for the sanction period"),
        ("m4h-n4-wadopt", "m4h", p, "none", "wAdopt", 10, 3600, "violation", "coverage: the minority node adopts the majority chain after the heal"),
        ("m4h-n4-wnoconflict", "m4h", p, "none", "wNoConflict", 10, 3600, "violation", "coverage: a heal without a conflicting block (no sanction applied)"),
        ("m4h-n4-wdeepfork", "m4h", p, "none", "wDeepFork", 10, 3600, "violation", "coverage: a majority that finalized two or more heights above the fork point"),
    ]
    return rows


EXTRA["m4h"] = ("apalache", m4h_rows())


# ---- M5 (n = 4 instance: the pause thresholds are the shortened 2 and 4 rounds of the Python model) ----------
M5_P = "N=4 NREG=6 W=11 ALERT=2 PAUSE=4 G=2 LIM=12 RMAX=8 RET=true"
M5_ALL = "inv10fin inv10counts inv10pause inv10anchor inv8 inv8kind sane l4 l6"


# the same instance with the thresholds shortened to 1 and 2 rounds (the rule is the same; a pause fits in a short run)
M5_Q = "N=4 NREG=6 W=11 ALERT=1 PAUSE=2 G=2 LIM=12 RMAX=3 RET=true"


def m5_rows():
    r = [("m5-n4-ladder-s8", "m5", M5_P + " H=8", "none", M5_ALL, 8, 7200, "pass",
          "ladder: n=4, length 8 (the table's recovery depth for n=4 is 4T+n+2 = 18); thresholds 2 and 4 rounds"),
         ("m5-n4q-ladder-s8", "m5", M5_Q + " H=8", "none", M5_ALL, 8, 21600, "pass",
          "ladder: n=4, length 8, thresholds shortened to 1 and 2 rounds so that the pause is reached")]
    r += [
        ("m5-n4q-wapply", "m5", M5_Q + " H=6", "none", "wApply", 6, 7200, "violation", "coverage: a recovery record is applied"),
        ("m5-n4q-wreject", "m5", M5_Q + " H=6", "none", "wReject", 6, 7200, "violation", "coverage: a record whose anchor is not on the chain is rejected (the second stalled branch)"),
        ("m5-n4q-mut-counts_kept", "m5", M5_Q + " H=6", "counts_kept", "inv10counts", 6, 7200, "violation", "old-set counts kept across the record: I-10 fails"),
        ("m5-n4q-mut-no_anchor_check", "m5", M5_Q + " H=6", "no_anchor_check", "inv10anchor", 6, 7200, "violation", "recovery without the anchor, applied on a branch that does not hold it: I-10 fails"),
        ("m5-n4q-wwithdraw", "m5", M5_Q + " H=8", "none", "wWithdraw", 8, 21600, "violation", "coverage: the release procedure withdraws a record anchored below a counted survivor's MHP"),
        ("m5-n4q-mut-counter_not_reset", "m5", M5_Q + " H=8", "counter_not_reset", "inv10pause", 8, 21600, "violation", "the stall counter survives the transition: the pause survives (I-10, R-2)"),
        ("m5-n4q-mut-pause_ignores_kind", "m5", M5_Q + " H=8", "pause_ignores_kind", "inv8kind", 8, 21600, "violation", "the pause lets every kind through (I-8)"),
        ("m5-n4q-mut-finalized_lowered", "m5", M5_Q + " H=10", "finalized_lowered", "inv10fin", 10, 43200, "violation", "a record that finality has overtaken is applied: the finalized height is lowered (I-10)"),
        ("m5-n4q-mut-pause_reads_tip", "m5", M5_Q + " H=12", "pause_reads_tip", "inv8", 12, 43200, "violation", "the pause reads the tip instead of the block's own prefix: I-8 fails"),
    ]
    return r


EXTRA["m5"] = ("apalache", m5_rows())

# random simulation (kind "sim": id, model, params, mutation, invariants, steps, samples, timeout, expected, note)
M5S = M5_P + " H=40"


def m5_sims():
    r = [("sim-m5-n4-base", "m5", M5S, "none", M5_ALL, 45, 6000, 3000, "pass", "no violation found in the samples (not a proof)")]
    for w, note in (("wPause", "coverage: a block judged under the pause"), ("wAlert", "coverage: a block judged under the alert"),
                    ("wApply", "coverage: a record applied"), ("wVoid", "coverage: a void record"), ("wReject", "coverage: a rejected record (anchor on the other branch)"),
                    ("wWithdraw", "coverage: a withdrawn record (anchor below a counted survivor's MHP)"),
                    ("wRet", "coverage: the departed return"), ("wAdvAfterApply", "coverage: finality advances after the record"),
                    ("wL6Reached", "coverage: LV-6 is not vacuous: LIM blocks after a record with enough live members"),
                    ("wL4Reached", "coverage: LV-4 is not vacuous: LIM blocks after the return"),
                    ("wRefuseAfter", "coverage: a live producer refuses after a record (expected only under the survivor mutation)")):
        if w == "wRefuseAfter":
            r.append(("sim-m5-n4-" + w.lower(), "m5", M5S, "none", w, 45, 3000, 900, "pass",
                      "no counted live producer refuses after a record when the anchor bound holds (no violation found in the samples, not a proof)"))
        else:
            r.append(("sim-m5-n4-" + w.lower(), "m5", M5S, "none", w, 45, 20000, 900, "violation", note))
    for mu, inv in (("counts_kept", "inv10counts"), ("no_anchor_check", "inv10anchor"), ("finalized_lowered", "inv10fin"),
                    ("counter_not_reset", "inv10pause"), ("pause_ignores_kind", "inv8kind"), ("pause_reads_tip", "inv8"),
                    ("anchor_below_survivor_mhp", "l6")):
        r.append(("sim-m5-n4-mut-" + mu, "m5", M5S, mu, inv, 45, 20000, 1500, "violation", "mutation " + mu))
    r.append(("sim-m5-n4-mut-anchor_below_survivor_mhp-wrefuse", "m5", M5S, "anchor_below_survivor_mhp", "wRefuseAfter", 45, 20000, 1500, "violation",
              "witness: a counted survivor refuses after the record (pre-signing check against its signed MHP)"))
    return r


EXTRA["m5sim"] = ("sim", m5_sims())

# ---- M4 -------------------------------------------------------------------------------------------------
M4_ALL = "inv3 inv4 inv5 inv7 invD2 invL3 invL1"


def m4_rows():
    p = "NH=2 BRANCH=3 BBS=2"
    r = [
        ("m4-nh2-ladder-h3", "m4", p + " H=3 B=6", "none", M4_ALL, 5, 21600, "pass", "ladder: two honest nodes and one Byzantine producer, depth 3, length 5"),
        ("m4-nh2-wdemote", "m4", p + " H=3 B=6", "none", "wDemote", 5, 21600, "violation", "coverage: a demotion (a childless pair member as tip is reverted)"),
        ("m4-nh2-wpair", "m4", p + " H=3 B=6", "none", "wPair", 4, 7200, "violation", "coverage: two blocks of one slot by one producer held by a node"),
        ("m4-nh2-winvalid", "m4", p + " H=3 B=6", "none", "wInvalid", 4, 7200, "violation", "coverage: an invalid block (a claimed MHP that is not the parent's expected MHP) reaches a node"),
        ("m4-nh2-mut-no_finality_refusal", "m4", p + " H=4 B=8", "no_finality_refusal", "inv5 inv4", 8, 21600, "violation", "fork choice without the finality guard: I-5 and I-4 fail"),
        ("m4-nh2-mut-demote_below_final", "m4", p + " H=3 B=6", "demote_below_final", "inv7", 6, 21600, "violation", "demotion ignores the finalized height: I-7 fails"),
        ("m4-nh2-mut-no_demotion", "m4", p + " H=3 B=6", "no_demotion", "invD2", 5, 21600, "violation", "no demotion: a childless pair member stays the tip"),
        ("m4-nh2-mut-demote_with_child", "m4", p + " H=4 B=8", "demote_with_child", "invL3", 8, 21600, "violation", "a branch through a pair member that has a child is treated as demoted: a node stays below a branch it should follow (LV-3, safety form)"),
        ("m4-nh2-mut-compare_before_validation", "m4", p + " H=3 B=6", "compare_before_validation", "invL1", 5, 21600, "violation", "an invalid candidate with a high claimed MHP is compared first and reverts the live tip (LV-1 under a high-MHP forker, safety form)"),
    ]
    return r


EXTRA["m4"] = ("apalache", m4_rows())


def m4_sims():
    P = "NH=2 BRANCH=3 BBS=2 H=8 B=24"
    r = [("sim-m4-nh2-base", "m4", P, "none", M4_ALL, 40, 6000, 3000, "pass", "no violation found in the samples (not a proof)")]
    for w, note in (("wPair", "pair held"), ("wDemote", "demotion"), ("wSwitch", "fork-choice switch"), ("wRefuseFin", "a branch without the finalized block"),
                    ("wInvalid", "invalid block with a claimed MHP"), ("wFinal", "finalization"), ("wLate", "block released after its slot"),
                    ("wByzSwitch", "a node follows a Byzantine-built branch")):
        r.append(("sim-m4-nh2-" + w.lower(), "m4", P, "none", w, 40, 30000, 900, "violation", "coverage: " + note))
    for mu, inv in (("no_finality_refusal", "inv5"), ("demote_below_final", "inv7"), ("no_demotion", "invD2"),
                    ("demote_with_child", "invL3"), ("compare_before_validation", "invL1")):
        r.append(("sim-m4-nh2-mut-" + mu, "m4", P, mu, inv, 40, 60000, 1500, "violation", "mutation " + mu))
    return r


EXTRA["m4sim"] = ("sim", m4_sims())


# narrower instances for the mutants a wide random search found rarely or not at all: one honest node, the
# shortest sequence that triggers the rule is five to seven steps
def m4_sims2():
    P = "NH=1 BRANCH=3 BBS=2 H=3 B=8"
    r = []
    for mu, inv, note in (("demote_below_final", "inv7", "demotion ignores the finalized height: the finalized pair member is reverted (I-7)"),
                          ("no_demotion", "invD2", "no demotion: a childless pair member stays the tip"),
                          ("demote_with_child", "invL3", "a branch through a pair member that has a child is ineligible: a node stays below a branch it should follow (LV-3, safety form)"),
                          ("compare_before_validation", "invL1", "an invalid candidate with a high claimed MHP reverts the live tip before validation (LV-1 under a high-MHP forker, safety form)")):
        r.append(("sim-m4-nh1-mut-" + mu, "m4", P, mu, inv, 8, 400000, 1500, "violation", note))
    return r


EXTRA["m4sim2"] = ("sim", m4_sims2())


# M5 at n = 7 (the table's pause part runs at 4 and 7): T = 5, three seated validators depart, reach 3n - 1 = 20, LIM = 4T
def m5_n7_rows():
    return [("m5-n7q-ladder-s6", "m5", "N=7 NREG=9 W=20 ALERT=1 PAUSE=2 G=3 LIM=20 RMAX=3 RET=true H=6", "none", M5_ALL, 6, 43200, "pass",
             "ladder: n=7, length 6, thresholds shortened to 1 and 2 rounds (the table's depth for n=7 is 4T+n+2 = 29)"),
            ("m5-n7q-ladder-s8", "m5", "N=7 NREG=9 W=20 ALERT=1 PAUSE=2 G=3 LIM=20 RMAX=3 RET=true H=8", "none", M5_ALL, 8, 43200, "pass",
             "ladder: n=7, length 8, thresholds shortened to 1 and 2 rounds")]


EXTRA["m5n7"] = ("apalache", m5_n7_rows())


# M4 with one honest node (cheaper by an order of magnitude): the Apalache witnesses of the mutants and a ladder
def m4_nh1_rows():
    p = "NH=1 BRANCH=3 BBS=2"
    return [
        ("m4-nh1-wdemote", "m4", p + " H=2 B=5", "none", "wDemote", 4, 7200, "violation", "coverage: a demotion (one honest node)"),
        ("m4-nh1-mut-no_demotion", "m4", p + " H=2 B=5", "no_demotion", "invD2", 4, 7200, "violation", "no demotion: a childless pair member stays the tip"),
        ("m4-nh1-mut-compare_before_validation", "m4", p + " H=2 B=5", "compare_before_validation", "invL1", 4, 7200, "violation", "an invalid candidate with a high claimed MHP reverts the live tip before validation (safety form of LV-1)"),
        ("m4-nh1-mut-demote_below_final", "m4", p + " H=2 B=5", "demote_below_final", "inv7", 6, 21600, "violation", "demotion ignores the finalized height (I-7)"),
        ("m4-nh1-mut-no_finality_refusal", "m4", p + " H=3 B=7", "no_finality_refusal", "inv5 inv4", 7, 21600, "violation", "fork choice without the finality guard (I-5, I-4)"),
        ("m4-nh1-mut-demote_with_child", "m4", p + " H=3 B=7", "demote_with_child", "invL3", 7, 21600, "violation", "a branch through a pair member that has a child is ineligible (safety form of LV-3)"),
        ("m4-nh1-ladder-h3", "m4", p + " H=3 B=7", "none", M4_ALL, 6, 43200, "pass", "ladder: one honest node and one Byzantine producer, depth 3, length 6"),
    ]


EXTRA["m4nh1"] = ("apalache", m4_nh1_rows())
