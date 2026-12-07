"""Run lists of the follow-up lane of gate MODEL: the cheap rows at n = 7 and 10, the heal with a validator count,
the temporal checks under weak fairness and the response properties above their bound.

Read by run_queue.py as `--set f-cheap | f-heal | f-temporal | f-resp`; every entry is
(id, model, params, mutation, invariants, steps, timeout seconds, expected, note), and a bound below the
plan's is never a claim of the plan's coverage. A checked list that starts with `temporal:` or `tlc:` is a temporal
property; run_queue.py passes it to run_quint.py as --temporal (Apalache) or --engine tlc --temporal.
"""

EXTRA = {}

M1_7 = "N=7 NB=2 BRANCH=2 BBS=1 POLICY_ALL=false RULE3=true W=20"
M2_7 = "N=7 R=9 NB=0 BRANCH=2 BBS=1 K=1 M=1 JAIL=true POLICY_ALL=false RULE3=true W=20 ABSTRACT=true"
M1_10 = "N=10 NB=3 BRANCH=2 BBS=1 POLICY_ALL=false RULE3=true W=29"
M2_10 = "N=10 R=12 NB=0 BRANCH=2 BBS=1 K=1 M=1 JAIL=true POLICY_ALL=false RULE3=true W=29 ABSTRACT=true"
M1_INV = "inv1 inv2 inv3 inv4 sane"
M2_INV = "inv6 inv6h inv4 pendOk sane"

EXTRA["f-cheap"] = ("apalache", [
    ("m1-n7-ladder-h3", "m1", M1_7 + " H=3 B=6", "none", M1_INV, 5, 21600, "pass",
     "n=7 (T=5, f=2), depth 3, length 5: the same bound as the n=4 ladder row; no finalization fits at this depth, so I-1 and I-2 hold trivially and I-3, I-4 and sane are the content"),
    ("m2a-n7-ladder-h3", "m2", M2_7 + " H=3 B=6", "none", M2_INV, 5, 21600, "pass",
     "n=7 (T=5), nine registered, abstract mode, depth 3, length 5: the same bound as the n=4 ladder row"),
    ("m1-n10-ladder-h3", "m1", M1_10 + " H=3 B=6", "none", M1_INV, 5, 21600, "pass",
     "n=10 (T=7, f=3), depth 3, length 5; no finalization fits at this depth, so I-1 and I-2 hold trivially and I-3, I-4 and sane are the content"),
    ("m2a-n10-ladder-h3", "m2", M2_10 + " H=3 B=6", "none", M2_INV, 5, 21600, "pass",
     "n=10 (T=7), twelve registered, abstract mode, depth 3, length 5"),
])


# ---- the heal with a validator count (m4hn.qnt) ------------------------------------------------------------
HEAL_INV = "minNoFin minNoMhp inv5 l5 noFaultSanction"


def heal_rows():
    rows = []
    for n, d, t in ((4, 8, 3), (7, 12, 5), (10, 16, 7)):
        p = "N=%d D=%d S=3 Q=%d MAJ=%d REQFIN=true" % (n, d, t, t)
        rows += [
            ("m4hn-n%d-base" % n, "m4hn", p, "none", HEAL_INV, 10, 21600, "pass",
             "n=%d: the split is T=%d against %d; the minority's finalized height and expected MHP are derived from counts of validators (minNoFin, minNoMhp); I-5, LV-5 as bounded response, sanction only for a conflict" % (n, t, n - t)),
            ("m4hn-n%d-mut-permanent_ban" % n, "m4hn", p, "permanent_ban", "l5", 10, 21600, "violation",
             "n=%d: permanent ban of conflicting peers: the minority never adopts the majority chain (LV-5 fails)" % n),
        ]
    p = "N=4 D=8 S=3 Q=3 MAJ=3 REQFIN=true"
    rows += [
        ("m4hn-n4-wsanction", "m4hn", p, "none", "wSanction", 10, 3600, "violation", "coverage: a conflicting peer is disconnected for the sanction period"),
        ("m4hn-n4-wadopt", "m4hn", p, "none", "wAdopt", 10, 3600, "violation", "coverage: the minority node adopts the majority chain after the heal"),
        ("m4hn-n4-wshape", "m4hn", p, "none", "wShape", 10, 3600, "violation", "coverage: the 36/17-shaped state (majority finalized above the fork, minority holds a block above the fork)"),
        ("m4hn-n4-wdeepfork", "m4hn", p, "none", "wDeepFork", 10, 3600, "violation", "coverage: a majority that finalized two or more heights above the fork point, with a conflict"),
        ("m4hn-n4-nofin-wnoconflict", "m4hn", "N=4 D=8 S=3 Q=3 MAJ=3 REQFIN=false", "none", "wNoConflict", 10, 3600, "violation",
         "REQFIN=false: a heal without a conflict (no sanction is applied)"),
        ("m4hn-n4-nofin-base", "m4hn", "N=4 D=8 S=3 Q=3 MAJ=3 REQFIN=false", "none", "minNoFin minNoMhp inv5 noFaultSanction", 10, 21600, "pass",
         "REQFIN=false: the scenario premise dropped; I-5 and the sanction rule still hold, LV-5 is not claimed (the majority may not have finalized)"),
        ("m4hn-n4-ctrl-quorum2", "m4hn", "N=4 D=8 S=3 Q=2 MAJ=2 REQFIN=false", "none", "minNoFin", 3, 3600, "violation",
         "control: a 2/2 split with a quorum of 2: a minority of Q validators finalizes above the fork, so the derived invariant minNoFin fails (it is computed from the counts, not assumed)"),
    ]
    return rows


EXTRA["f-heal"] = ("apalache", heal_rows())


M5R = "N=4 W=11 ALERT=1 PAUSE=2 RCAP=12"


# ---- temporal checks under weak fairness (Apalache's temporal mode; fairness written out by hand) -------------
def temporal_rows():
    p = "N=4 D=8 S=3 Q=3 MAJ=3 REQFIN=true"
    return [
        ("t-lv5-n4-base", "m4hn_t", p, "none", "temporal:lv5", 9, 21600, "pass",
         "LV-5 under weak fairness of heal, contact, tick, fetch and idle: the minority eventually adopts the majority chain (n=4, T=3)"),
        ("t-lv5-n4-mut-permanent_ban", "m4hn_t", p, "permanent_ban", "temporal:lv5", 9, 21600, "violation",
         "permanent ban: a lasso in which only the ban's clock runs satisfies the fairness condition and the minority never adopts"),
        ("t-lv5-n4-ctrl-nofair", "m4hn_t", p, "none", "temporal:lv5NoFair", 9, 21600, "violation",
         "control: without fairness LV-5 fails (the environment may stutter for good before the heal), so the fairness assumption is used"),
        ("t-lv5-n4-ctrl-nosanction", "m4hn_t", p, "none", "temporal:ctrlNoSanction", 9, 21600, "violation",
         "control: a property that is false in the model (no sanction is ever applied) has a lasso, so the temporal mode finds violations here"),
    ]


EXTRA["f-temporal"] = ("apalache", temporal_rows())


# ---- LV-4 and LV-6 above the response bound (m5r.qnt: the response after the event, reachable-state start) -----
# n=4: T=3, the reach W=11, LIM=12=4T (the plan's bound), thresholds of one and two rounds (as the n=4 rows of m5.qnt);
# the tip is at most 3 and the anchor at most 1, so H = 3 + LIM + 3 leaves room above the bound. The return entry builds its state by running k <= 2 blocks above the anchor (m5r.qnt, startRet).


def resp_rows():
    rec = M5R + " REC=true"
    ret = M5R + " REC=false"
    r = []
    for lim, h, st in ((12, 18, 14),):
        r += [
            ("m5r-rec-n4-wadv", "m5r", rec + " LIM=%d H=%d" % (lim, h), "none", "wAdv", st, 21600, "violation",
             "non-vacuity: after a record the finalized height rises above the anchor (shortest witness = the latency in blocks)"),
            ("m5r-rec-n4-wrequired", "m5r", rec + " LIM=%d H=%d" % (lim, h), "none", "wRequired", st, 21600, "violation",
             "non-vacuity: LIM blocks after a record with at least T members live, the response was required and was given"),
            ("m5r-rec-n4-resp", "m5r", rec + " LIM=%d H=%d" % (lim, h), "none", "sane l6", st, 43200, "pass",
             "LV-6 above the bound at n=4: within LIM=12 blocks of the record the finalized height has risen above the anchor; step bound 14 > LIM, so the premise is reached only by runs with at most 2 refusals (a refusal is a step without a block); runs with more refusals are checked below the bound only (LIM = 6 rows and the TLC rows cover them)"),
            ("m5r-rec-n4-mut-anchor_below_survivor_mhp", "m5r", rec + " LIM=%d H=%d" % (lim, h), "anchor_below_survivor_mhp", "l6", st, 43200, "violation",
             "recovery anchored below a counted survivor's signed MHP: the counted survivor refuses, the others sign LIM blocks and finality does not rise (LV-6 fails)"),
            ("m5r-ret-n4-wadv", "m5r", ret + " LIM=%d H=%d" % (lim, h), "none", "wAdv", st, 21600, "violation",
             "non-vacuity: after the return of the departed the finalized height rises"),
            ("m5r-ret-n4-wpaused", "m5r", ret + " LIM=%d H=%d" % (lim, h), "none", "wPausedStart", 1, 3600, "violation",
             "non-vacuity: the start of the return entry is a paused chain"),
            ("m5r-ret-n4-wlifted", "m5r", ret + " LIM=%d H=%d" % (lim, h), "none", "wLifted", st, 21600, "violation",
             "non-vacuity: the pause lifts after the finalized height rises"),
            ("m5r-ret-n4-wrequired", "m5r", ret + " LIM=%d H=%d" % (lim, h), "none", "wRequired", st, 21600, "violation",
             "non-vacuity: LIM blocks after the return the response was required and was given"),
            ("m5r-ret-n4-resp", "m5r", ret + " LIM=%d H=%d" % (lim, h), "none", "sane l4", st, 43200, "pass",
             "LV-4 above the bound at n=4: within LIM=12 blocks of the return the finalized height rises and the pause lifts; step bound 14 > LIM, so the premise is reached only by runs with at most 2 refusals (a refusal is a step without a block); runs with more refusals are checked below the bound only (LIM = 6 rows and the TLC rows cover them)"),
        ]
    # the tight bound: LIM = 6 = 2T, the measured latency in blocks (the shortest witness of `wadv`); the mutant needs
    # LIM blocks produced by the members that do not refuse, so it is run at the tight bound
    for tag, e in (("rec", rec), ("ret", ret)):
        r.append(("m5r-%s-n4-lim6-resp" % tag, "m5r", e + " LIM=6 H=12", "none", "sane " + ("l6" if tag == "rec" else "l4"), 8, 21600, "pass",
                  "tight bound: LIM = 6 blocks (the measured latency), step bound 8 > LIM; the response is given in the block that reaches the bound"))
    # non-vacuity at the tight bound: with a step bound of 8 and LIM = 6 the premise (6 blocks since the event) can be
    # reached by runs with up to two refusals, and the response is required and given in the block that reaches the bound
    for tag, e in (("rec", rec), ("ret", ret)):
        r.append(("m5r-%s-n4-lim6-wrequired" % tag, "m5r", e + " LIM=6 H=12", "none", "wRequired", 8, 21600, "violation",
                  "non-vacuity at the tight bound: LIM = 6 blocks after the %s the response was required and was given (step bound 8)" % ("record" if tag == "rec" else "return")))
    r.append(("m5r-rec-n4-lim6-mut-anchor_below_survivor_mhp", "m5r", rec + " LIM=6 H=12", "anchor_below_survivor_mhp", "l6", 14, 43200, "violation",
              "recovery anchored below a counted survivor's signed MHP, tight bound LIM = 6: the counted survivor refuses, the others sign 6 blocks and the finalized height does not rise (LV-6 fails)"))
    return r


EXTRA["f-resp"] = ("apalache", resp_rows())


# ---- LV-6 and LV-4 as temporal properties, checked by TLC (native weak fairness, the whole reachable graph) -----
def tlc_resp_rows():
    rec = "N=4 W=11 ALERT=1 PAUSE=2 RCAP=12 REC=true LIM=12 H=10"
    ret = "N=4 W=11 ALERT=1 PAUSE=2 RCAP=12 REC=false LIM=12 H=10"
    return [
        ("tlc-lv6-n4-ctrl-neveradv", "m5r_f", rec, "none", "tlc:ctrlNeverAdv", 0, 21600, "violation",
         "control: a property that is false in the model (the finalized height never rises) fails, so TLC finds violations here"),
        ("tlc-lv6-n4-ctrl-nofair", "m5r_f", rec, "none", "tlc:lv6NoFair", 0, 21600, "violation",
         "control: without fairness LV-6 fails (the run may do nothing for good right after the record)"),
        ("tlc-lv6-n4-mut-anchor_below_survivor_mhp", "m5r_f", rec, "anchor_below_survivor_mhp", "tlc:lv6", 0, 21600, "violation",
         "recovery anchored below a counted survivor's signed MHP: the survivor refuses for good, the finalized height never rises although production and refusal are fair"),
        ("tlc-lv6-n4-base", "m5r_f", rec, "none", "tlc:lv6", 0, 43200, "pass",
         "LV-6 under weak fairness of production and refusal at n=4 (T=3), at most one member with a signing record: after a record with at least T members live the finalized height eventually rises above the anchor; whole reachable graph"),
        ("tlc-lv4-n4-ctrl-neveradv", "m5r_f", ret, "none", "tlc:ctrlNeverAdv", 0, 21600, "violation",
         "control: the finalized height never rises (false) after the return"),
        ("tlc-lv4-n4-base", "m5r_f", ret, "none", "tlc:lv4", 0, 43200, "pass",
         "LV-4 under weak fairness at n=4, at most one member with a signing record: after the departed return to a paused chain the finalized height eventually rises and the next block is judged below the pause level; whole reachable graph"),
    ]


EXTRA["f-tlc"] = ("apalache", tlc_resp_rows())


# ---- LV-3 as a temporal property, checked by TLC (m4t.qnt; the smallest tree that holds the equivocation case) --
def tlc_m4_rows():
    p = "NH=2 H=2 B=4 BRANCH=2 BBS=2"
    return [
        ("tlc-m4-lv3-ctrl-nopair", "m4t", p, "none", "tlc:ctrlNoPair", 0, 21600, "violation",
         "control: a property that is false in the model (no node ever holds a pair) fails, so TLC finds violations here"),
        ("tlc-m4-lv3-mut-demote_with_child", "m4t", p, "demote_with_child", "tlc:lv3", 0, 43200, "violation",
         "demotion of a block with a child: a branch through a pair member that has a child is ignored, a node stays behind it for good while production, delivery and the slot clock are fair"),
        ("tlc-m4-lv3-base", "m4t", p, "none", "tlc:lv3", 0, 43200, "pass",
         "LV-3 under weak fairness of the slot clock, honest production and every delivery, one equivocator, two honest nodes, height 2: eventually and for good no node is behind an eligible leaf; whole reachable graph"),
        ("tlc-m4-lv3-ctrl-always", "m4t", p, "none", "tlc:lv3Always", 0, 43200, "pass",
         "the safety form invL3 as a temporal property (holds in every state)"),
    ]


EXTRA["f-tlc-m4"] = ("apalache", tlc_m4_rows())


# ---- LV-3 with Apalache's temporal mode (same wrapper) -------------------------------------------------------
def apalache_m4_rows():
    p = "NH=2 H=2 B=4 BRANCH=2 BBS=2"
    return [
        ("t-m4-lv3-mut-demote_with_child", "m4t", p, "demote_with_child", "temporal:lv3", 10, 21600, "violation",
         "demotion of a block with a child: a branch through a pair member that has a child is ignored, a node stays behind it for good while production, delivery and the slot clock are fair (Apalache temporal mode, hand-written fairness)"),
        ("t-m4-lv3-base", "m4t", p, "none", "temporal:lv3", 10, 43200, "pass",
         "LV-3 under weak fairness of the slot clock, honest production and every delivery (Apalache temporal mode, hand-written fairness), one equivocator, two honest nodes, height 2"),
    ]


EXTRA["f-t-m4"] = ("apalache", apalache_m4_rows())


# ---- LV-6 and LV-4 under TLC with every member allowed a signing record (m5r_g.qnt) ---------------------------
def tlc_shapes_rows():
    rec = "N=4 W=11 ALERT=1 PAUSE=2 RCAP=12 REC=true LIM=12 H=10"
    ret = "N=4 W=11 ALERT=1 PAUSE=2 RCAP=12 REC=false LIM=12 H=10"
    return [
        ("tlc-g-lv6-n4-mut-anchor_below_survivor_mhp", "m5r_g", rec, "anchor_below_survivor_mhp", "tlc:lv6", 0, 21600, "violation",
         "every member may have a signing record (five shapes): a counted survivor signed above the anchor, refuses for good, and the finalized height never rises"),
        ("tlc-g-lv6-n4-base", "m5r_g", rec, "none", "tlc:lv6", 0, 43200, "pass",
         "LV-6 under weak fairness with every member allowed a signing record (five shapes), n=4; whole reachable graph"),
        ("tlc-g-lv4-n4-base", "m5r_g", ret, "none", "tlc:lv4", 0, 43200, "pass",
         "LV-4 under weak fairness with every member allowed a signing record (five shapes), n=4; whole reachable graph"),
    ]


EXTRA["f-tlc-g"] = ("apalache", tlc_shapes_rows())


# ---- M1 expiry scenario (m1x.qnt): the first phase and the stall in one model, from the anchor --------------------
def expiry_rows():
    p = "N=4 W=11 E=1 H=16"
    inv = "expHeld noRefuse sane"
    return [
        ("m1x-n4-wstall", "m1x", p, "none", "wStall", 5, 3600, "violation",
         "coverage: the first phase ends (the expected MHP reaches E after three blocks of three different validators) and the stall begins"),
        ("m1x-n4-wwindow", "m1x", p, "none", "wWindowPassed", 14, 21600, "violation",
         "coverage: the chain is more than W heights above the peak expected MHP (the scenario passes the reach)"),
        ("m1x-n4-mut-expected_mhp_not_sticky", "m1x", p, "expected_mhp_not_sticky", "expHeld noRefuse", 14, 21600, "violation",
         "expected MHP not sticky: once the height that carries the expected MHP leaves the window the expected MHP falls to 0 (the run starts at the anchor and the first phase is part of the run)"),
        ("m1x-n4-mut-expected_mhp_not_sticky-refusal", "m1x", p, "expected_mhp_not_sticky", "noRefuse", 15, 43200, "violation",
         "expected MHP not sticky: a live forger whose record holds the earlier expected MHP refuses once the expected MHP has fallen (the recorded failure is the refusal, not an I-3 violation)"),
        ("m1x-n4-sticky", "m1x", p, "none", inv, 16, 43200, "pass",
         "sticky expected MHP: after more than W heights without quorum progress, up to the block after the one at which the non-sticky expected MHP of a peak of 3 falls, the expected MHP has not fallen and every live honest forger can sign"),
    ]


EXTRA["f-expiry"] = ("apalache", expiry_rows())
