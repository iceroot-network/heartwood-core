#!/usr/bin/env python3
"""fin_recipes.py: the devnet recipes of the finality release (FIN-1 group 1.6), written as data and checked offline.

    tools/fin_recipes.py list                     the recipes, their runs and the rounds each is held to
    tools/fin_recipes.py check                    read every recipe in tools/difftest/recipes/fin and check it
    tools/fin_recipes.py plan RECIPE [--rounds N] print every command and step of a recipe; start nothing
    tools/fin_recipes.py test                     the recipes' own tests (tools/fin_recipes_test.py, tools/fin_indexer_test.py)

A recipe is a JSON file (format `heartwood-fin-recipe/1`) that says what a live run is: the topology (the
FIN drill topology, five nodes A to E holding 17, 10, 9, 9 and 8 of the 53 seats, plus two registered
validators without seats whose forger runs on node E; `devnet init` cannot make those two, because the genesis block
registers exactly the validators that hold seats, so a plan lists them as a need), the chain's milestones, the
steps and the checks. A recipe whose checks read an indexer carries an `indexer` step: an indexer following node A,
started after the devnet and stopped before it, by tools/fin_indexer.py, which builds its tree with the gate
launcher's builder. This program reads and checks recipes and prints the commands they stand for. It starts no
node, no devnet and no process, writes no file and contacts nothing; the live parts are run by hand on the build
server, one recipe at a time, from the lines `plan` prints.

THE RUN LENGTH. Every live run is 2 rounds (about 14 minutes at 8 s slots) by default and at most 5, and a run
longer than 2 rounds is a named exception with the behaviour that needs it (FIN-PLAN section 7.0). The
table `RUN_LENGTHS` below is that table. A recipe names its run; a stop beyond the run's length is refused
when the recipe is read, before anything is printed or started, and a run longer than 2 rounds must carry the
exception text of the table. That is the only place the stop is held: this program prints the plan and starts
nothing, so a run left going past its last round is stopped by no watcher or deadline of the program's. A runner
that starts the run (the live-run scenarios or the gate launcher) is to read `RUN_LENGTHS` before bring-up and
stop the forgers at the end of the last round; until it does, the last line of the plan is run by hand.

Environment (all optional): FIN_ROUNDS (the stop, in rounds; default the recipe's), FIN_HEARTWOOD (the node
binary), FIN_HEARTWOOD_PREVIOUS (the previous release's binary, for UPGRADE), FIN_RUNS (the directory of runs),
FIN_PREFIX (the loopback address prefix), FIN_SEED, FIN_EPOCH_DELAY.
"""

import argparse
import json
import os
import re
import shlex
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RECIPE_DIR = os.path.join(HERE, "difftest", "recipes", "fin")
FORMAT = "heartwood-fin-recipe/1"

SEATS = 53
SLOT_SECONDS = 8
BY_DEFAULT = 2
MOST = 5

# FIN-PLAN section 7.0: the run, its gate, its rounds, and why more than 2 (None for 2).
RUN_LENGTHS = {
    "a1-live": ("A1", 2, None),
    "forger-restart-drill": ("A1", 2, None),
    "upgrade-a1": ("A1", 2, None),
    "upgrade-a2": ("A2", 2, None),
    "a2-live": ("A2", 4, "The first finalized height above the A2 anchor lands up to 108 blocks after it (120 with missed slots), in round 3, and round 4 shows it advancing"),
    "fresh-2": ("A2", 4, "The first finalized height above the genesis lands at or before height 121, in round 3, and round 4 shows it advancing"),
    "fresh": ("FRESH", 4, "The first finalized height above the genesis lands at or before height 121, in round 3, and round 4 shows it advancing"),
    "d-1": ("A3", 4, "As A2 live, after the A3 re-anchor"),
    "d-2": ("DRILLS", 2, None),
    "d-7": ("DRILLS", 2, None),
    "d-8": ("DRILLS", 2, None),
    "d-10": ("DRILLS", 2, None),
    "d-11": ("DRILLS", 2, None),
    "d-12": ("DRILLS", 2, None),
    "d-3": ("DRILLS", 4, "The split lasts 1.5 rounds, and finality resumes about 71 blocks after the heal"),
    "d-4": ("DRILLS", 3, "The split lasts 1.5 rounds; the 17 side's fetch and adoption follow the heal, so the run sets p2p.finalityConflictDisconnect to 1 minute"),
    "d-5": ("DRILLS", 5, "Evidence within a round, the election block at the next round start, its finality 71 to 108 blocks later, and the change at the round start after that"),
    "d-6": ("DRILLS", 4, "The election block at the first round start, its finality, and the new member's first slot at the round start after it"),
    "d-9": ("DRILLS", 3, "With stallAlertRounds 1 and stallPauseRounds 2: the last finalization lands within about a round of the stop, the alert a round later and the pause a round after that"),
    "kw": ("KW", 2, None),
    "recover": ("RECOVER", 5, "The record's round is round 3, and the new set needs about two rounds of live slots before its first finalization"),
    "upgrade-a3": ("UPGRADE", 4, "The malicious forger acts in the shadow period before A3, and the first finalization above the re-anchor lands up to 108 blocks after it"),
}

RECIPE_KEYS = {"format", "id", "title", "kind", "run", "gate", "rounds", "exception", "topology", "chain",
               "binaries", "requires", "uses", "indexer", "steps", "checks", "note", "provisional"}
INDEXER_KEYS = {"follows"}
BINARY_KEYS = {"new", "previous", "previousNodes"}
AT_KEYS = ("round", "slot", "height", "afterSlots", "afterBlocks", "afterOwnSlots")
TOPOLOGY_KEYS = {"nodes", "seats", "cuts"}
NODE_KEYS = {"name", "seats", "seatless"}
CUT_KEYS = {"name", "isolated", "sides"}


class RecipeError(Exception):
    pass


def check_lengths():
    """The table itself: every run at most 5 rounds, and every run above 2 names its reason."""
    for run, (gate, rounds, why) in RUN_LENGTHS.items():
        if not BY_DEFAULT <= rounds <= MOST:
            raise RecipeError(f"{run}: {rounds} rounds are outside {BY_DEFAULT} to {MOST}")
        if (rounds > BY_DEFAULT) != bool(why):
            raise RecipeError(f"{run}: a run above {BY_DEFAULT} rounds carries its reason, and a run of {BY_DEFAULT} none")


def only_keys(obj, allowed, what):
    if not isinstance(obj, dict):
        raise RecipeError(f"{what} is an object")
    for key in obj:
        if key not in allowed:
            raise RecipeError(f"{what}: {key!r} is not a field of the format")


def check_topology(topology):
    """Five nodes holding the 53 seats, and the cuts computed from the seats: the sides of each cut are the
    seats of the isolated nodes and the seats of the others."""
    only_keys(topology, TOPOLOGY_KEYS, "topology")
    nodes = topology.get("nodes")
    if not isinstance(nodes, list) or len(nodes) != 5:
        raise RecipeError("the topology has five nodes, A to E")
    names = []
    for node in nodes:
        only_keys(node, NODE_KEYS, "a node")
        names.append(node.get("name"))
        if not isinstance(node.get("seats"), int) or node["seats"] < 1:
            raise RecipeError(f"node {node.get('name')}: seats is a whole number of 1 or more")
        if "seatless" in node and (not isinstance(node["seatless"], int) or node["seatless"] < 1):
            raise RecipeError(f"node {node['name']}: seatless is a whole number of 1 or more")
    if names != ["A", "B", "C", "D", "E"]:
        raise RecipeError(f"the nodes are A to E in order, not {names}")
    total = sum(n["seats"] for n in nodes)
    if total != topology.get("seats") or total != SEATS:
        raise RecipeError(f"the nodes hold {total} seats; the chain has {SEATS}")
    if [n["seats"] for n in nodes] != [17, 10, 9, 9, 8]:
        raise RecipeError("the FIN drill topology holds 17, 10, 9, 9 and 8 seats")
    seatless = {n["name"]: n["seatless"] for n in nodes if "seatless" in n}
    if seatless != {"E": 2}:
        raise RecipeError("two registered validators without seats, whose forger runs on node E")
    by_name = {n["name"]: n["seats"] for n in nodes}
    for cut in topology.get("cuts", []):
        only_keys(cut, CUT_KEYS, "a cut")
        isolated = sum(by_name[x] for x in cut["isolated"])
        sides = [total - isolated, isolated]
        if sides != cut["sides"]:
            raise RecipeError(f"the cut {cut['name']!r} gives {sides[0]}/{sides[1]} seats, the recipe says {cut['sides']}")


def check_stop(recipe, rounds=None):
    """The stop of a run: the rounds it is held to are the table's for its run, and a stop beyond them is refused."""
    run = recipe.get("run")
    if run not in RUN_LENGTHS:
        raise RecipeError(f"{recipe.get('id')}: {run!r} is not a run of section 7.0 ({', '.join(sorted(RUN_LENGTHS))})")
    gate, most, why = RUN_LENGTHS[run]
    if recipe.get("gate") != gate:
        raise RecipeError(f"{recipe['id']}: run {run} belongs to gate {gate}, not {recipe.get('gate')}")
    stop = recipe.get("rounds") if rounds is None else rounds
    if not isinstance(stop, int) or isinstance(stop, bool) or stop < 1:
        raise RecipeError(f"{recipe['id']}: the stop is a whole number of rounds, 1 or more")
    if stop > MOST:
        raise RecipeError(f"{recipe['id']}: {stop} rounds are above the {MOST} rounds no live run exceeds: refused")
    if stop > most:
        raise RecipeError(f"{recipe['id']}: {stop} rounds are above the {most} of run {run} (section 7.0): refused")
    if recipe.get("rounds") is not None and recipe["rounds"] > most:
        raise RecipeError(f"{recipe['id']}: the recipe's own stop of {recipe['rounds']} rounds is above the {most} of run {run}")
    if most > BY_DEFAULT:
        if recipe.get("exception") != why:
            raise RecipeError(f"{recipe['id']}: a run of {most} rounds is a named exception and the recipe carries its reason from section 7.0")
    elif recipe.get("exception") is not None:
        raise RecipeError(f"{recipe['id']}: run {run} is {BY_DEFAULT} rounds and names no exception")
    return stop


def load(path, rounds=None, recipes=None):
    """Read and check one recipe. `rounds` is a stop asked for on the command line; it is checked first, so a
    stop beyond the run's length is refused before anything else about the recipe is."""
    check_lengths()
    try:
        with open(path, encoding="utf-8") as handle:
            recipe = json.load(handle)
    except (OSError, ValueError) as error:
        raise RecipeError(f"{path}: {error}") from None
    only_keys(recipe, RECIPE_KEYS, f"recipe {os.path.basename(path)}")
    if recipe.get("format") != FORMAT:
        raise RecipeError(f"{path}: the format is not {FORMAT}")
    if not isinstance(recipe.get("id"), str) or os.path.basename(path) != recipe["id"] + ".json":
        raise RecipeError(f"{path}: the id names the file")
    if recipe.get("kind") == "run":
        recipe["stop"] = check_stop(recipe, rounds)
        topology = recipe.get("topology")
        if isinstance(topology, str):
            if not re.fullmatch(r"[a-z0-9-]+", topology):
                raise RecipeError(f"{recipe['id']}: {topology!r} is not the name of a topology recipe")
            base = load(os.path.join(os.path.dirname(path), topology + ".json"))
            if base.get("kind") != "topology":
                raise RecipeError(f"{recipe['id']}: {topology} is not a topology recipe")
            recipe["topology"] = base["topology"]
        else:
            raise RecipeError(f"{recipe['id']}: a run takes a topology recipe by name")
        check_chain(recipe)
        if recipe["run"] == "recover":
            check_recover(recipe)
    elif recipe.get("kind") == "topology":
        if rounds is not None:
            raise RecipeError(f"{recipe['id']}: a topology is no run and has no stop")
        check_topology(recipe.get("topology"))
    else:
        raise RecipeError(f"{recipe.get('id')}: kind is run or topology")
    return recipe


def check_indexer(recipe):
    """The indexer step: a recipe whose checks speak of the indexer carries one, and one that carries one has such
    a check. The indexer follows node A only: the gate launcher's tree builder, which the step uses, names the
    first node as the indexer's one peer."""
    step = recipe.get("indexer")
    reads = [c for c in recipe["checks"] if "indexer" in f"{c.get('kind', '')} {c.get('what', '')}".lower()]
    if step is None:
        if reads:
            raise RecipeError(f"{recipe['id']}: a check reads the indexer and the recipe starts none")
        return
    only_keys(step, INDEXER_KEYS, "the indexer step")
    names = [n["name"] for n in recipe["topology"]["nodes"]]
    if step.get("follows") != names[0]:
        raise RecipeError(f"{recipe['id']}: the indexer follows node {names[0]}, the first node, and no other")
    if not reads:
        raise RecipeError(f"{recipe['id']}: the recipe starts an indexer and no check reads it")


def check_chain(recipe):
    chain = recipe.get("chain")
    if not isinstance(chain, dict):
        raise RecipeError(f"{recipe['id']}: a run states its chain")
    for key in ("steps", "checks"):
        if not isinstance(recipe.get(key), list) or not recipe[key]:
            raise RecipeError(f"{recipe['id']}: a run lists its {key}")
    for step in recipe["steps"]:
        only_keys(step, {"at", "do"}, "a step")
        if not isinstance(step.get("do"), dict) or "action" not in step["do"]:
            raise RecipeError(f"{recipe['id']}: a step has an action")
        at = step.get("at")
        if not isinstance(at, dict) or len(at) < 1:
            raise RecipeError(f"{recipe['id']}: a step says when")
        for key, value in at.items():
            if key not in AT_KEYS:
                raise RecipeError(f"{recipe['id']}: a step cannot be placed by {key!r}")
            if not isinstance(value, int) or value < 0:
                raise RecipeError(f"{recipe['id']}: {key} is a whole number")
        stop_slot = recipe["stop"] * SEATS
        if "round" in at and not 1 <= at["round"] <= recipe["stop"]:
            raise RecipeError(f"{recipe['id']}: a step in round {at['round']} is outside the {recipe['stop']} rounds of the run")
        if "slot" in at and not (at["slot"] < SEATS if "round" in at else at["slot"] < stop_slot):
            raise RecipeError(f"{recipe['id']}: a step in slot {at['slot']} is outside the run")
        if "round" in at and "slot" in at and (at["round"] - 1) * SEATS + at["slot"] >= stop_slot:
            raise RecipeError(f"{recipe['id']}: a step after the end of the run")
        if "height" in at and at["height"] > stop_slot:
            raise RecipeError(f"{recipe['id']}: a step after the end of the run")
        for key in ("afterSlots", "afterBlocks"):
            if key in at and at[key] > stop_slot:
                raise RecipeError(f"{recipe['id']}: {key} {at[key]} is longer than the run")
        if "afterOwnSlots" in at:
            node = step["do"].get("node")
            held = {n["name"]: n["seats"] for n in recipe["topology"]["nodes"]}
            if node not in held:
                raise RecipeError(f"{recipe['id']}: afterOwnSlots counts the slots of a node, and the step names none")
            if not 1 <= at["afterOwnSlots"] <= held[node] * recipe["stop"]:
                raise RecipeError(f"{recipe['id']}: node {node} holds {held[node] * recipe['stop']} slots in the run, "
                                  f"not {at['afterOwnSlots']}")
    check_binaries(recipe)
    for check in recipe["checks"]:
        only_keys(check, {"kind", "what"}, "a check")
        if not check.get("kind") or not check.get("what"):
            raise RecipeError(f"{recipe['id']}: a check has a kind and says what it shows")
    check_indexer(recipe)


# RECOVER (DESIGN-FIN41 section 11): the record's round and set id, the release step's margin and the pass points.
RECOVER_ROUND = 3
RECOVER_SET_ID = 2
RECOVER_FIRST_ENTRY = {"finality.roundsBySlot": True, "finality.fieldsFrom": True, "finality.rulesFrom": True,
                       "finality.electionCheckRounds": 1, "finality.stallAlertRounds": 4, "finality.stallPauseRounds": 24}
RECOVER_CHECKS = ("finality-resumes", "finalized-never-decreases", "crossing-state", "release-bound", "no-outside-block",
                  "old-node-held", "old-forger-refused", "relays-restart-resume", "empty-database-replay",
                  "no-election-change", "no-evidence", "pending-change-dropped", "release-tool-output")


def slot_of(step):
    """The slot of the run a step is placed at (rounds are 1-based, a round is SEATS slots)."""
    at = step["at"]
    return (at["round"] - 1) * SEATS + at["slot"]


def check_recover(recipe):
    """What the RECOVER drill is held to, read from its data: the survivors' seats against the threshold, the order of
    the steps around the release, the entry's margin against the stalled rate, the restarts before the record's
    round and after it, and the checks that carry the pass points."""
    name = recipe["id"]
    seats = {n["name"]: n["seats"] for n in recipe["topology"]["nodes"]}
    threshold = 2 * SEATS // 3 + 1
    chain = recipe["chain"]
    if chain.get("milestones") != dict({"height": 1}, **RECOVER_FIRST_ENTRY):
        raise RecipeError(f"{name}: the first entry sets rounds by slot, the lift, enforcement, a check every round and the stall thresholds 4 and 24")
    release = chain.get("release") or {}
    if release.get("record", {}).get("round") != RECOVER_ROUND or release["record"].get("setId") != RECOVER_SET_ID:
        raise RecipeError(f"{name}: the record is round {RECOVER_ROUND} with set id {RECOVER_SET_ID} (a skip from sequence 0)")
    survivors = release.get("counted", {}).get("survivors", [])
    registered = release.get("counted", {}).get("registered", [])
    live = sum(seats[x] for x in survivors)
    stopped = SEATS - live
    if live >= threshold or live + len(registered) < threshold or stopped != seats["B"] + seats["E"]:
        raise RecipeError(f"{name}: the survivors ({live} seats) are below the threshold {threshold} alone, and with the "
                          f"registered validators reach it; the stopped nodes are B and E")
    steps = recipe["steps"]

    def named(action):
        return [s for s in steps if s["do"]["action"] == action]

    stops = [s for s in named("stop-forger") if s["do"].get("node") in ("B", "E")]
    if sorted(s["do"]["node"] for s in stops) != ["B", "E"] or any(slot_of(s) != SEATS - 1 for s in stops):
        raise RecipeError(f"{name}: the forgers of B and E stop at the last slot of round 1, before slot {SEATS}")
    releases = named("release-step")
    if len(releases) != 1:
        raise RecipeError(f"{name}: one release step")
    rel = releases[0]
    first_slot = slot_of(rel)
    if rel["at"]["round"] != 2 or first_slot <= max(slot_of(s) for s in stops):
        raise RecipeError(f"{name}: the release step is in round 2, after the stop")
    do = rel["do"]
    margin = do.get("entryMargin") or {}
    held = release.get("entryMargin") or {}
    if margin != {k: held.get(k) for k in ("min", "max")} or not 1 <= margin.get("min", 0) <= margin.get("max", 0):
        raise RecipeError(f"{name}: the release step carries the recipe's entry margin")
    # the stalled chain forges `live` blocks in SEATS slots: the entry's height, tip + margin.max, is reached inside round 2
    if (2 * SEATS - first_slot) * live < margin["max"] * SEATS:
        raise RecipeError(f"{name}: the entry at tip + {margin['max']} is not reached inside round 2 from slot {first_slot} "
                          f"at {live} blocks in {SEATS} slots")
    # docs/finality.md 14.2, Anchor bound: the record is anchored at the tip of the halted chain when the release is cut,
    # which every counted relay holds (recovery_check.py refuses an anchor below the tip)
    notes = named("note-anchor")
    if (len(notes) != 1 or slot_of(notes[0]) != first_slot or steps.index(notes[0]) > steps.index(rel)
            or sorted(notes[0]["do"].get("nodes", [])) != sorted(survivors)):
        raise RecipeError(f"{name}: the anchor H is the tip at the release step, noted once, on every counted relay")
    if do.get("record") != {"round": RECOVER_ROUND, "setId": RECOVER_SET_ID, "anchor": "H"} or do.get("tool") != "tools/release/recovery_check.py":
        raise RecipeError(f"{name}: the release step runs recovery_check.py on the record of round {RECOVER_ROUND}")
    if do.get("leadRounds") != RECOVER_ROUND - rel["at"]["round"]:
        raise RecipeError(f"{name}: the lead of the record's round over the release round is {RECOVER_ROUND - rel['at']['round']}")
    if sorted(do.get("counted", {}).get("survivors", [])) != sorted(survivors) or do["append"]["nodes"] != ["A", "C", "D", "E"]:
        raise RecipeError(f"{name}: the release is appended to nodes A, C, D and E and counts the survivors")
    # every restart of the release is after the release step and before the record's round; node B keeps its old files
    before = (RECOVER_ROUND - 1) * SEATS
    restarts = [s for s in steps if slot_of(s) > first_slot and slot_of(s) < before
                and s["do"]["action"] in ("restart-relay", "restart-forger", "start-forger")]
    relays = sorted(n for s in restarts if s["do"]["action"] == "restart-relay" for n in s["do"]["nodes"])
    forgers = sorted(n for s in restarts if s["do"]["action"] == "restart-forger" for n in s["do"]["nodes"])
    if relays != ["A", "C", "D", "E"] or forgers != ["A", "C", "D"] or any("B" in str(s["do"].get("nodes", s["do"].get("node"))) for s in restarts):
        raise RecipeError(f"{name}: relays A, C, D and E and forgers A, C and D restart after the release and before round {RECOVER_ROUND}")
    fresh = [s for s in restarts if s["do"]["action"] == "start-forger"]
    if len(fresh) != 1 or fresh[0]["do"].get("firstStartWithoutRecord") is not True or fresh[0]["do"].get("node") != "E" \
            or fresh[0]["do"].get("validators") != registered:
        raise RecipeError(f"{name}: the forger of the registered validators starts on node E with --never-signed")
    registers = named("register-validators")
    if len(registers) != 1 or registers[0]["do"].get("names") != registered or slot_of(registers[0]) >= slot_of(stops[0]):
        raise RecipeError(f"{name}: the registered validators are registered in round 1, before the stop")
    resigns = named("resign-validators")
    if len(resigns) != 1 or resigns[0]["do"].get("count") != 3 or slot_of(resigns[0]) >= slot_of(stops[0]):
        raise RecipeError(f"{name}: three validators of node E resign in round 1, so that the record's set is the top 53 eligible")
    after = [s for s in steps if slot_of(s) >= before]
    if [s["do"]["action"] for s in after] != ["restart-relay", "start-forger", "start-empty-relay", "restart-relay"]:
        raise RecipeError(f"{name}: after the crossing: relay C restarts, the old-milestones forger starts, the empty-database "
                          f"relay starts, relay D restarts")
    crossing_restart, old_forger, empty, later = after
    if crossing_restart["do"]["nodes"] != ["C"] or crossing_restart["at"]["round"] != RECOVER_ROUND:
        raise RecipeError(f"{name}: relay C restarts in round {RECOVER_ROUND}, right after the crossing")
    if old_forger["do"].get("node") != "B" or old_forger["do"].get("relay") != "A" or "old" not in old_forger["do"].get("milestones", ""):
        raise RecipeError(f"{name}: the old-milestones forger of node B's validators attaches to relay A")
    if empty["at"]["round"] != RECOVER_ROUND + 1 or empty["do"].get("database") != "empty" or "release" not in empty["do"].get("milestones", ""):
        raise RecipeError(f"{name}: relay F starts in round {RECOVER_ROUND + 1} with the release's milestones and an empty database")
    if later["do"]["nodes"] != ["D"] or not later["do"].get("when"):
        raise RecipeError(f"{name}: relay D restarts after the first finalization above H")
    kinds = [c["kind"] for c in recipe["checks"]]
    for kind in RECOVER_CHECKS:
        if kinds.count(kind) != 1:
            raise RecipeError(f"{name}: the checks carry {kind} once")


def check_binaries(recipe):
    """The release each process runs: a forger of the previous release takes its node's place, so the node's own
    forger is stopped before it starts (two processes forging with one set of keys would be a double forge), it
    is attached to a relay of this release, and a node of the previous release is a node of the topology."""
    binaries = recipe.get("binaries")
    steps = recipe["steps"]
    previous_forgers = [(i, s["do"]) for i, s in enumerate(steps) if s["do"]["action"] == "start-previous-forger"]
    if binaries is None:
        if previous_forgers:
            raise RecipeError(f"{recipe['id']}: a forger of the previous release needs the previous release's binary")
        return
    only_keys(binaries, BINARY_KEYS, "binaries")
    if not binaries.get("new") or not binaries.get("previous"):
        raise RecipeError(f"{recipe['id']}: binaries name the binary of this release and of the previous one")
    names = [n["name"] for n in recipe["topology"]["nodes"]]
    old_nodes = binaries.get("previousNodes", [])
    if not isinstance(old_nodes, list) or any(x not in names for x in old_nodes) or len(set(old_nodes)) != len(old_nodes):
        raise RecipeError(f"{recipe['id']}: previousNodes are nodes of the topology, each once")
    for index, do in previous_forgers:
        node, relay = do.get("node"), do.get("relay")
        if node not in names or relay not in names or relay in old_nodes:
            raise RecipeError(f"{recipe['id']}: a forger of the previous release is attached to a relay of this release")
        if node in old_nodes:
            raise RecipeError(f"{recipe['id']}: node {node} is a node of the previous release, which brings its own forger")
        stopped = [i for i, s in enumerate(steps[:index]) if s["do"] == {"action": "stop-forger", "node": node}]
        if not stopped:
            raise RecipeError(f"{recipe['id']}: node {node}'s own forger is stopped before the previous release's "
                              f"forger starts for its validators")


def all_recipes(rounds=None):
    out = []
    for name in sorted(os.listdir(RECIPE_DIR)):
        if name.endswith(".json"):
            out.append(load(os.path.join(RECIPE_DIR, name)))
    return out


def sh(argv):
    """A command line to print; a $VARIABLE the caller sets is left as it is, anything else is quoted."""
    return " ".join(a if re.fullmatch(r"[\w@%+=:,./$-]+", a) else shlex.quote(a) for a in argv)


def plan_lines(recipe, env):
    """Every command and step a run of the recipe stands for, as lines. Starts nothing."""
    stop = recipe["stop"]
    heartwood = env.get("FIN_HEARTWOOD", "$FIN_HEARTWOOD")
    root = os.path.join(env.get("FIN_RUNS", "$FIN_RUNS"), recipe["id"], "devnet")
    topology = recipe["topology"]
    seats = [n["seats"] for n in topology["nodes"]]
    lines = [
        f"{recipe['id']}: {recipe['title']}",
        f"run {recipe['run']} (gate {recipe['gate']}): {stop} rounds = {stop * SEATS} slots of {SLOT_SECONDS} s, about "
        f"{stop * SEATS * SLOT_SECONDS // 60} minutes; the forgers stop at the end of round {stop} (slot {stop * SEATS - 1})",
    ]
    if recipe.get("exception"):
        lines.append(f"named exception (FIN-PLAN 7.0): {recipe['exception']}")
    if recipe.get("provisional"):
        lines.append(f"PROVISIONAL: {recipe['provisional']}")
    lines += [
        "topology: " + ", ".join(f"{n['name']} {n['seats']}" + (f" + {n['seatless']} without seats" if n.get("seatless") else "")
                                  for n in topology["nodes"]) + f" = {sum(seats)} seats",
    ]
    if any(n.get("seatless") for n in topology["nodes"]):
        lines.append("  the registered validators without seats are not made by `devnet init` (the genesis block registers exactly the "
                     "validators that hold seats): the chain below has none")
    for cut in topology.get("cuts", []):
        lines.append(f"  cut {cut['name']}: {cut['sides'][0]}/{cut['sides'][1]} seats")
    init = [heartwood, "devnet", "--dir", root, "init", "--validators", str(len(seats)), "--relays", "0",
            "--seat-split", ",".join(map(str, seats))]
    needs = list(recipe.get("requires") or [])
    milestones = recipe["chain"].get("milestones")
    by_slot = isinstance(milestones, dict) and milestones.get("finality.roundsBySlot")
    # `devnet init --rounds-by-slot` sets the switch in the entry at height 1 and nowhere else
    if by_slot and milestones.get("height", 1) == 1:
        init.append("--rounds-by-slot")
    elif by_slot:
        needs.append(f"a milestones entry at height {milestones.get('height')} with finality.roundsBySlot "
                     "(`devnet init --rounds-by-slot` sets the switch at height 1 only)")
    if by_slot and milestones.get("height", 1) == 1:
        # the other settings of the first entry: the lift has a flag of its own, the rest are `--milestone-entry`
        if milestones.get("finality.fieldsFrom"):
            init.append("--fields-from")
        for key, value in milestones.items():
            if key not in ("height", "finality.roundsBySlot", "finality.fieldsFrom"):
                init += ["--milestone-entry", f"1:{key}={json.dumps(value)}"]
    init += ["--seed", env.get("FIN_SEED", "fin-devnet"), "--address-prefix", env.get("FIN_PREFIX", "127.0.0"),
             "--epoch-delay", env.get("FIN_EPOCH_DELAY", "120"), "--force"]
    if recipe.get("indexer"):
        # the indexer step writes beside the devnet directory and takes only a run directory with its private home
        lines += ["", "the run directory holds the run's private home (the indexer step takes no other directory): "
                  + sh(["mkdir", "-p", "-m", "0700", os.path.join(os.path.dirname(root), "home")])]
    lines += ["", "1. " + sh(init), "2. " + sh([heartwood, "devnet", "--dir", root, "start"])]
    n = 3
    indexer = recipe.get("indexer")
    if indexer:
        lines.append(f"{n}. the indexer, following node {indexer['follows']} (its tree is built by the gate launcher's builder; "
                     "started and later stopped by its recorded process): "
                     + sh(["python3", "-I", "tools/fin_indexer.py", "up", root, "--heartwood", heartwood]))
        n += 1
    if recipe.get("binaries"):
        lines.append(f"{n}. previous release binary: {recipe['binaries']['previous']}; this release: {recipe['binaries']['new']}"
                     + (f"; nodes of the previous release: {', '.join(recipe['binaries']['previousNodes'])}"
                        if recipe['binaries'].get('previousNodes') else ""))
        n += 1
    for step in recipe["steps"]:
        lines.append(f"{n}. at {json.dumps(step['at'], sort_keys=True)}: {json.dumps(step['do'], sort_keys=True)}")
        n += 1
    ending = ", then the checks, then "
    if indexer:
        ending = (", then the checks (the indexer is read before it is stopped), then "
                  + sh(["python3", "-I", "tools/fin_indexer.py", "down", root]) + ", then ")
    lines.append(f"{n}. at the end of round {stop}: " + sh([heartwood, "devnet", "--dir", root, "stop", "--role", "forger"])
                 + ending + sh([heartwood, "devnet", "--dir", root, "stop"]))
    lines += ["", "checks:"] + [f"  - {c['kind']}: {c['what']}" for c in recipe["checks"]]
    if recipe.get("uses"):
        lines += ["", "USES (built in this tree):"] + [f"  - {u}" for u in recipe["uses"]]
    if needs:
        lines += ["", "NEEDS (not built; see the lane's STOP list):"] + [f"  - {r}" for r in needs]
    lines.append("")
    lines.append(f"the stop of {stop} rounds is held here, when this plan is read: a stop beyond the run's length is refused before "
                 "a line is printed. Once the run starts nothing watches the clock: the last numbered line, at the end of the "
                 "last round, is the person's to run")
    lines.append("this program starts nothing: run the lines above by hand on the build server, within its monthly ceiling")
    return lines


def main(argv=None, env=None):
    env = dict(os.environ if env is None else env)
    parser = argparse.ArgumentParser(prog="fin_recipes.py", description="the devnet recipes of the finality release")
    parser.add_argument("command", choices=["list", "check", "plan", "test"])
    parser.add_argument("recipe", nargs="?", help="plan: the recipe's id")
    parser.add_argument("--rounds", type=int, help="plan: the stop in rounds (default the recipe's; FIN_ROUNDS)")
    args = parser.parse_args(argv)
    if args.command == "test":
        import unittest
        sys.path.insert(0, HERE)
        suite = unittest.defaultTestLoader.loadTestsFromNames(["fin_recipes_test", "fin_indexer_test"])
        return 0 if unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful() else 1
    try:
        if args.command == "list":
            for recipe in all_recipes():
                if recipe["kind"] == "run":
                    print(f"{recipe['id']}: run {recipe['run']}, gate {recipe['gate']}, {recipe['stop']} rounds")
                else:
                    print(f"{recipe['id']}: topology")
            return 0
        if args.command == "check":
            recipes = all_recipes()
            print(f"{len(recipes)} recipes read and checked")
            return 0
        if not args.recipe:
            parser.error("plan takes a recipe")
        rounds = args.rounds
        if rounds is None and env.get("FIN_ROUNDS"):
            try:
                rounds = int(env["FIN_ROUNDS"])
            except ValueError:
                raise RecipeError("FIN_ROUNDS is not a number") from None
        recipe = load(os.path.join(RECIPE_DIR, args.recipe + ".json"), rounds)
        if recipe["kind"] != "run":
            raise RecipeError(f"{args.recipe} is a topology; plan a run")
        for line in plan_lines(recipe, env):
            print(line)
        return 0
    except RecipeError as error:
        print(f"fin_recipes: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
