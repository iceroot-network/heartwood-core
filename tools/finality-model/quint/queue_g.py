"""Run lists of the dedicated LV-3 model (`lv3.qnt`, temporal wrapper `lv3t.qnt`), all under TLC with weak fairness.

Read by run_queue.py as `--set g-lv3-n4 | g-lv3-n4c | g-lv3-n4w | g-lv3-n7`; every entry is
(id, model, params, mutation, invariants, steps, timeout seconds, expected, note); a checked name that starts with
`tlc:` is a temporal property passed to run_quint.py as --engine tlc --temporal. The step bound is not used by TLC.
"""

EXTRA = {}

# n = NH + 1 validators; the equivocator leads the slots of position EP in the rotation of n slots
# WAIT=false: after a demotion the node re-selects at once over every held eligible leaf (the reference procedure);
# WAIT=true: the literal reading, the new tip is the parent only until the next block arrives.
# P4: the gate rows, one height of headroom above the goal (G = H - 1); P4C: the goal at the cap (G = H);
# P4W / P4WC: the waits reading with and without headroom.
P4 = "NH=3 H=4 B=8 BE=2 SMAX=7 EP=1 SYNC=true G=3 WAIT=false"
P4C = "NH=3 H=3 B=8 BE=2 SMAX=7 EP=1 SYNC=true G=3 WAIT=false"
P4W = "NH=3 H=4 B=8 BE=2 SMAX=7 EP=1 SYNC=true G=3 WAIT=true"
P4WC = "NH=3 H=3 B=8 BE=2 SMAX=7 EP=1 SYNC=true G=3 WAIT=true"
P7 = "NH=6 H=4 B=8 BE=2 SMAX=9 EP=1 SYNC=true G=3 WAIT=false"
T = 21600


def rows(p, tag, tmo, keep=None):
    pre = "g-lv3-" + tag
    out = [
        (pre + "-base", "lv3t", p, "none", "tlc:lv3", 1, tmo, "pass",
         "LV-3 under weak fairness of the slot clock, honest signing and delivery: eventually and for good no node is below an eligible leaf or below the block under a childless pair member, and every node is at the goal height"),
        (pre + "-leaf", "lv3t", p, "none", "tlc:lv3Leaf", 1, tmo, "pass",
         "the same with the leaf form of the property alone (as the safety form of the fork-choice model)"),
        (pre + "-mut-demote_with_child", "lv3t", p, "demote_with_child", "tlc:lv3", 1, tmo, "violation",
         "mutation: a branch through a pair member is not followed; a fair run in which a node stays behind for good"),
        (pre + "-mut-demote_with_child-leaf", "lv3t", p, "demote_with_child", "tlc:lv3Leaf", 1, tmo, "violation",
         "the same mutation against the leaf form of the property"),
        (pre + "-mut-no_demotion", "lv3t", p, "no_demotion", "tlc:lv3", 1, tmo, "pass",
         "mutation: no demotion; progress is not lost (the demotion rule protects safety of the tip, not progress); informational"),
        (pre + "-ctrl-nofair", "lv3t", p, "none", "tlc:lv3NoFair", 1, tmo, "violation",
         "control: no fairness assumption, the run may stop for good"),
        (pre + "-ctrl-nodemote", "lv3t", p, "none", "tlc:ctrlNoDemote", 1, tmo, "violation",
         "control with a false conclusion: no demotion ever; fails, so a demotion happens in a fair run"),
        (pre + "-ctrl-nopair", "lv3t", p, "none", "tlc:ctrlNoPair", 1, tmo, "violation",
         "control with a false conclusion: no pair is ever held"),
        (pre + "-ctrl-nogrow", "lv3t", p, "none", "tlc:ctrlNoGrow", 1, tmo, "violation",
         "non-vacuity: a fair run in which the equivocation is held, a node demotes, and a node then goes above the demoted height"),
        (pre + "-ctrl-demote-then-goal", "lv3t", p, "none", "tlc:ctrlDemoteThenGoal", 1, tmo, "violation",
         "non-vacuity: a fair run with a demotion in which every node also reaches the goal height"),
        (pre + "-ctrl-goal-above-cap", "lv3t", p, "none", "tlc:ctrlGoalAboveCap", 1, tmo, "violation",
         "control with a false conclusion: every node above the largest height; the goal is not trivially true"),
        (pre + "-safety", "lv3t", p, "none", "tlc:lv3Always", 1, tmo, "pass",
         "the safety form of LV-3 (no node below an eligible leaf it holds) as an always-property: holds in every state"),
        (pre + "-safety-rev", "lv3t", p, "none", "tlc:lv3RevAlways", 1, tmo, "violation",
         "the safety form extended by the block under a childless pair member: fails in the rule as specified (a node can sit below a held honest block until the next block); the temporal form above shows the chain recovers"),
    ]
    return [r for r in out if keep is None or r[0][len(pre):] in keep]


EXTRA["g-lv3-n4"] = ("apalache", rows(P4, "n4", T, keep={
    "-base", "-mut-demote_with_child", "-ctrl-nofair"}) + [
    ("g-lv3-n4-ep0", "lv3t", P4.replace("EP=1", "EP=0"), "none", "tlc:lv3", 1, T, "pass",
     "the equivocator leads the first slot of the rotation"),
    ("g-lv3-n4-ep3", "lv3t", P4.replace("EP=1", "EP=3"), "none", "tlc:lv3", 1, T, "pass",
     "the equivocator leads the last position of the rotation"),
    ("g-lv3-n4-async", "lv3t", P4C.replace("SYNC=true", "SYNC=false"), "none", "tlc:lv3Ok", 1, T, "pass",
     "no bound on the delay of honest blocks (delivery only weakly fair): the property without the goal height, goal at the cap"),
    ("g-lv3-n4-mut-demote_with_child-async", "lv3t", P4C.replace("SYNC=true", "SYNC=false"), "demote_with_child", "tlc:lv3Ok", 1, T, "violation",
     "the mutation without the delay bound"),
])
# the goal at the cap (G = H = 3): the rows of the first lane run, with the exact tie rule
EXTRA["g-lv3-n4c"] = ("apalache", rows(P4C, "n4c", T, keep={
    "-base", "-mut-demote_with_child", "-ctrl-nofair", "-ctrl-nogrow", "-ctrl-goal-above-cap", "-safety-rev"}))
EXTRA["g-lv3-n4w"] = ("apalache", [
    ("g-lv3-n4w-h4-goal", "lv3t", P4W, "none", "tlc:lv3Goal", 1, T, "pass",
     "literal reading (the node waits for the next block after a demotion), one height of headroom: the goal is reached"),
    ("g-lv3-n4w-h4-lv3", "lv3t", P4W, "none", "tlc:lv3", 1, T, "violation",
     "literal reading, the full formula: the conjunct on leaves fails at the end of a bounded run (a node below a held leaf because production stopped at the cap)"),
    ("g-lv3-n4w-h3-goal", "lv3t", P4WC, "none", "tlc:lv3Goal", 1, T, "violation",
     "literal reading with the goal at the cap: no honest block can be signed above the cap, so a node can end below it"),
])
EXTRA["g-lv3-n7"] = ("apalache", [
    ("g-lv3-n7-base", "lv3t", P7, "none", "tlc:lv3", 1, T, "pass",
     "n = 7 (six honest nodes and the equivocator)"),
    ("g-lv3-n7-mut-demote_with_child", "lv3t", P7, "demote_with_child", "tlc:lv3", 1, T, "violation",
     "n = 7 with the mutation"),
    ("g-lv3-n7-ctrl-nofair", "lv3t", P7, "none", "tlc:lv3NoFair", 1, T, "violation",
     "n = 7 control without fairness"),
])
