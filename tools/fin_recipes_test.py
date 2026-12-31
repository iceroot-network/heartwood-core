#!/usr/bin/env python3
"""Tests of fin_recipes.py. They start nothing: no process, no devnet, no network, no file is written.

The tests check that a valid recipe refuses a stop longer than its run.
"""

import io
import json
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import fin_recipes as F  # noqa: E402


def run_main(argv, env=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = F.main(argv, env={} if env is None else env)
    return code, out.getvalue(), err.getvalue()


def path(recipe_id):
    return os.path.join(F.RECIPE_DIR, recipe_id + ".json")


class Recipes(unittest.TestCase):
    RUNS = ("a1-devnet", "upgrade-a1")

    def test_the_table_of_section_7_0_is_consistent(self):
        F.check_lengths()
        self.assertEqual({v[1] for v in F.RUN_LENGTHS.values()} - {2}, {3, 4, 5})
        # the runs of this group are 2 rounds, no named exception
        for run in ("a1-live", "forger-restart-drill", "upgrade-a1", "upgrade-a2"):
            self.assertEqual(F.RUN_LENGTHS[run][1:], (2, None), run)

    def test_the_recover_run_is_five_rounds_and_its_record_is_in_round_3(self):
        gate, rounds, why = F.RUN_LENGTHS["recover"]
        self.assertEqual((gate, rounds), ("RECOVER", 5))
        self.assertIn("The record's round is round 3,", why)
        self.assertNotIn("round 2", why)

    def test_every_recipe_is_read_and_checked(self):
        recipes = F.all_recipes()
        self.assertEqual(sorted(r["id"] for r in recipes), ["a1-devnet", "fin-topology", "recover", "upgrade-a1"])
        code, out, _ = run_main(["check"])
        self.assertEqual((code, out), (0, "4 recipes read and checked\n"))

    def test_the_topology_is_17_10_9_9_8_and_gives_the_cuts_of_the_drills(self):
        t = F.load(path("fin-topology"))["topology"]
        self.assertEqual([n["seats"] for n in t["nodes"]], [17, 10, 9, 9, 8])
        self.assertEqual(sum(n["seats"] for n in t["nodes"]), 53)
        self.assertEqual([n["name"] for n in t["nodes"] if n.get("seatless")], ["E"])
        sides = {c["name"]: c["sides"] for c in t["cuts"]}
        # isolate A for 36/17, B and E for 35/18, A and C for 26/27 (the plan's section 7)
        self.assertEqual(sides, {"isolate A": [36, 17], "isolate B and E": [35, 18], "isolate A and C": [27, 26]})
        # B's 11/11/11/10/10 split of the gate devnet makes none of them
        old = [11, 11, 11, 10, 10]
        reached = {sum(old[i] for i in cut) for cut in ([0], [1, 4], [0, 2])}
        self.assertTrue(reached.isdisjoint({17, 18, 26}))

    def test_a_topology_is_no_run(self):
        code, out, err = run_main(["plan", "fin-topology"])
        self.assertEqual((code, out), (2, ""))
        self.assertIn("topology", err)

    def test_each_run_is_planned_at_its_length_and_starts_nothing(self):
        for recipe_id in self.RUNS:
            code, out, err = run_main(["plan", recipe_id])
            self.assertEqual((code, err), (0, ""), recipe_id)
            self.assertIn("2 rounds = 106 slots", out)
            self.assertIn("--seat-split 17,10,9,9,8", out)
            self.assertIn("starts nothing", out)
            # the seatless validators are no option of `devnet init`: no line asks for one
            self.assertNotIn("--seatless-validators", out)
            self.assertIn("not made by `devnet init`", out)
            self.assertIn("USES (built in this tree):", out)

    def test_the_needs_of_a_plan_are_what_is_not_built(self):
        _, a1, _ = run_main(["plan", "a1-devnet"])
        self.assertNotIn("NEEDS", a1)
        _, upgrade, _ = run_main(["plan", "upgrade-a1"])
        self.assertIn("NEEDS (not built;", upgrade)
        self.assertIn("without seats", upgrade)
        self.assertIn("--milestone-entry", upgrade)
        # the options that are built are not needs
        needs = upgrade[upgrade.index("NEEDS"):]
        self.assertNotIn("devnet init --seat-split", needs)

    def test_every_run_refuses_a_stop_beyond_its_length_before_anything_is_printed(self):
        for recipe_id in self.RUNS:
            recipe = F.load(path(recipe_id))
            most = F.RUN_LENGTHS[recipe["run"]][1]
            for beyond in (most + 1, 5, 6, 100):
                if beyond <= most:
                    continue
                code, out, err = run_main(["plan", recipe_id, "--rounds", str(beyond)])
                self.assertEqual((code, out), (2, ""), (recipe_id, beyond))
                self.assertIn("refused", err)
                # the same stop through the environment
                code, out, err = run_main(["plan", recipe_id], env={"FIN_ROUNDS": str(beyond)})
                self.assertEqual((code, out), (2, ""), (recipe_id, beyond))
                self.assertIn("refused", err)
            # and the loader refuses it on its own, with the run's length in the message
            with self.assertRaises(F.RecipeError) as raised:
                F.load(path(recipe_id), most + 1)
            self.assertIn(f"above the {most} of run {recipe['run']}", str(raised.exception))
            # at the length it is accepted, and a shorter stop too
            self.assertEqual(F.load(path(recipe_id), most)["stop"], most)
            self.assertEqual(F.load(path(recipe_id), 1)["stop"], 1)

    def test_a_stop_of_zero_or_a_word_is_refused(self):
        for recipe_id in self.RUNS:
            code, out, _ = run_main(["plan", recipe_id, "--rounds", "0"])
            self.assertEqual((code, out), (2, ""))
            code, out, err = run_main(["plan", recipe_id], env={"FIN_ROUNDS": "many"})
            self.assertEqual((code, out), (2, ""))
            self.assertIn("not a number", err)

    def test_the_upgrade_recipe_names_the_previous_release_and_the_refusal(self):
        recipe = F.load(path("upgrade-a1"))
        self.assertEqual(sorted(recipe["binaries"]), ["new", "previous", "previousNodes"])
        kinds = [c["kind"] for c in recipe["checks"]]
        self.assertIn("forger-link-refused", kinds)
        self.assertIn("previous-forger-signs-nothing", kinds)
        text = next(c["what"] for c in recipe["checks"] if c["kind"] == "forger-link-refused")
        self.assertIn("from the block before the activation", text)

    def test_the_a1_recipe_stops_node_d_s_forger_until_three_of_its_own_slots_have_passed(self):
        recipe = F.load(path("a1-devnet"))
        stop, start = recipe["steps"]
        self.assertEqual((stop["do"], stop["at"]["round"]), ({"action": "stop-forger", "node": "D"}, 1))
        # placed by D's own slots: a count of wall slots would hold none or one of D's 9 of 53
        self.assertEqual((start["do"], start["at"]), ({"action": "start-forger", "node": "D"}, {"afterOwnSlots": 3}))
        self.assertTrue(recipe["chain"]["milestones"]["finality.roundsBySlot"])
        self.assertEqual(recipe["rounds"], 2)
        missed = next(c["what"] for c in recipe["checks"] if c["kind"] == "missed-slots")
        self.assertIn("every slot of node D's validators between the stop and the restart", missed)
        self.assertIn("at least three", missed)

    def test_the_a1_recipe_starts_an_indexer_after_the_devnet_and_stops_it_before_it(self):
        recipe = F.load(path("a1-devnet"))
        self.assertEqual(recipe["indexer"], {"follows": "A"})
        # the steps of the recipe are unchanged: the step is not one of them
        self.assertEqual([s["do"]["action"] for s in recipe["steps"]], ["stop-forger", "start-forger"])
        _, out, _ = run_main(["plan", "a1-devnet"], env={"FIN_HEARTWOOD": "/bin/heartwood", "FIN_RUNS": "/runs"})
        lines = out.splitlines()
        start = next(i for i, line in enumerate(lines) if line.startswith("2. "))
        up = next(i for i, line in enumerate(lines) if "tools/fin_indexer.py up /runs/a1-devnet/devnet --heartwood /bin/heartwood" in line)
        first_step = next(i for i, line in enumerate(lines) if '"action": "stop-forger"' in line)
        self.assertLess(start, up)
        self.assertLess(up, first_step)
        last = next(line for line in lines if line.startswith("6. at the end of round 2"))
        self.assertLess(last.index("stop --role forger"), last.index("fin_indexer.py down"))
        self.assertLess(last.index("fin_indexer.py down"), last.rindex("devnet --dir /runs/a1-devnet/devnet stop"))
        self.assertIn("the indexer is read before it is stopped", last)
        # the plan makes the run's private home before the devnet: the indexer step takes only that directory
        home = next(i for i, line in enumerate(lines) if "mkdir -p -m 0700 /runs/a1-devnet/home" in line)
        self.assertLess(home, next(i for i, line in enumerate(lines) if line.startswith("1. ")))
        # a run with no indexer step prints no indexer line and no home line
        _, other, _ = run_main(["plan", "upgrade-a1"])
        self.assertNotIn("fin_indexer", other)
        self.assertNotIn("/home", other)

    def test_a_recipe_whose_checks_read_the_indexer_starts_one_and_the_reverse(self):
        recipe = F.load(path("a1-devnet"))
        self.assertTrue(any("indexer" in c["what"] for c in recipe["checks"]))
        without = json.loads(json.dumps(recipe))
        del without["indexer"]
        with self.assertRaises(F.RecipeError) as raised:
            F.check_chain(without)
        self.assertIn("reads the indexer and the recipe starts none", str(raised.exception))
        unread = json.loads(json.dumps(recipe))
        for check in unread["checks"]:
            check["what"] = check["what"].replace("the indexer's missed slots equal the relays'", "the relays' missed slots agree")
        with self.assertRaises(F.RecipeError) as raised:
            F.check_chain(unread)
        self.assertIn("no check reads it", str(raised.exception))
        # the launcher's builder names the first node as the indexer's one peer
        other = json.loads(json.dumps(recipe))
        other["indexer"]["follows"] = "D"
        with self.assertRaises(F.RecipeError) as raised:
            F.check_chain(other)
        self.assertIn("the first node, and no other", str(raised.exception))
        extra = json.loads(json.dumps(recipe))
        extra["indexer"]["port"] = 1
        with self.assertRaises(F.RecipeError) as raised:
            F.check_chain(extra)
        self.assertIn("not a field", str(raised.exception))

    def test_the_switch_for_rounds_by_slot_is_asked_of_devnet_init_at_height_1_only(self):
        recipe = F.load(path("a1-devnet"))
        self.assertIn("--rounds-by-slot", "\n".join(F.plan_lines(recipe, {})))
        later = json.loads(json.dumps(recipe))
        later["chain"]["milestones"]["height"] = 54
        text = "\n".join(F.plan_lines(later, {}))
        init = next(line for line in text.splitlines() if line.startswith("1. "))
        self.assertNotIn("--rounds-by-slot", init)
        self.assertIn("a milestones entry at height 54 with finality.roundsBySlot", text)
        self.assertIn("NEEDS", text)

    def test_a_stop_beyond_the_run_s_length_is_refused_for_the_recipe_with_the_indexer_step(self):
        recipe = F.load(path("a1-devnet"))
        self.assertIn("indexer", recipe)
        for beyond in (3, 4, 5):
            code, out, err = run_main(["plan", "a1-devnet", "--rounds", str(beyond)])
            self.assertEqual((code, out), (2, ""), beyond)
            self.assertIn("above the 2 of run a1-live", err)
        self.assertEqual(F.load(path("a1-devnet"), 2)["stop"], 2)

    def test_a_step_counted_in_a_node_s_own_slots_names_the_node_and_stays_within_its_slots(self):
        recipe = F.load(path("a1-devnet"))
        broken = json.loads(json.dumps(recipe))
        broken["steps"][1]["do"] = {"action": "start-forger"}
        with self.assertRaises(F.RecipeError) as raised:
            F.check_chain(broken)
        self.assertIn("names none", str(raised.exception))
        # D holds 9 seats: 2 rounds hold 18 of its slots, so 19 and 0 are outside the run
        for count in (0, 19):
            broken = json.loads(json.dumps(recipe))
            broken["steps"][1]["at"] = {"afterOwnSlots": count}
            with self.assertRaises(F.RecipeError) as raised:
                F.check_chain(broken)
            self.assertIn("holds 18 slots", str(raised.exception))

    def test_the_upgrade_recipe_stops_the_nodes_own_forger_before_the_previous_one_starts(self):
        recipe = F.load(path("upgrade-a1"))
        actions = [(s["do"]["action"], s["do"].get("node")) for s in recipe["steps"]]
        self.assertLess(actions.index(("stop-forger", "C")), actions.index(("start-previous-forger", "C")))
        self.assertIn("no-double-forge", [c["kind"] for c in recipe["checks"]])
        # without the stop the recipe is refused: two processes would forge with node C's keys
        broken = json.loads(json.dumps(recipe))
        broken["steps"] = [s for s in broken["steps"] if s["do"]["action"] != "stop-forger"]
        with self.assertRaises(F.RecipeError) as raised:
            F.check_chain(broken)
        self.assertIn("own forger is stopped before", str(raised.exception))
        # a stop of another node's forger does not do
        broken = json.loads(json.dumps(recipe))
        broken["steps"][0]["do"]["node"] = "D"
        with self.assertRaises(F.RecipeError):
            F.check_chain(broken)
        # and a stop placed after the start does not do either
        broken = json.loads(json.dumps(recipe))
        broken["steps"][0], broken["steps"][1] = broken["steps"][1], broken["steps"][0]
        with self.assertRaises(F.RecipeError):
            F.check_chain(broken)

    def test_the_upgrade_recipe_runs_a_node_of_the_previous_release_that_the_floor_refuses(self):
        recipe = F.load(path("upgrade-a1"))
        self.assertEqual(recipe["binaries"]["previousNodes"], ["B"])
        check = next(c for c in recipe["checks"] if c["kind"] == "previous-node-refused-by-floor")
        self.assertIn("version floor refuses the node of the previous release (node B)", check["what"])
        self.assertTrue(any("node B started from the previous release" in r for r in recipe["requires"]))
        code, out, _ = run_main(["plan", "upgrade-a1"])
        self.assertIn("nodes of the previous release: B", out)
        # a node of the previous release must be a node of the topology; a forger of the previous release
        # attaches to a relay of this release
        for edit, text in ((lambda r: r["binaries"].update(previousNodes=["Z"]), "nodes of the topology"),
                           (lambda r: r["binaries"].update(previousNodes=["A"]), "relay of this release"),
                           (lambda r: r["binaries"].update(previousNodes=["C"]), "brings its own forger")):
            broken = json.loads(json.dumps(recipe))
            edit(broken)
            with self.assertRaises(F.RecipeError) as raised:
                F.check_chain(broken)
            self.assertIn(text, str(raised.exception))

    def test_a_run_that_stands_in_for_the_activation_says_so_in_its_plan(self):
        for recipe_id in self.RUNS:
            recipe = F.load(path(recipe_id))
            self.assertIn("in-place switch", recipe["provisional"], recipe_id)
            code, out, _ = run_main(["plan", recipe_id])
            self.assertIn("PROVISIONAL: ", out, recipe_id)

    def test_the_plan_says_the_stop_is_held_when_it_is_read_and_not_during_the_run(self):
        for recipe_id in self.RUNS:
            code, out, _ = run_main(["plan", recipe_id])
            self.assertIn("Once the run starts nothing watches the clock", out)
            self.assertIn("at the end of round 2", out)


def broken_recover(edit):
    recipe = json.loads(json.dumps(F.load(path("recover"))))
    edit(recipe)
    return recipe


class Recover(unittest.TestCase):
    """The RECOVER recipe (DESIGN-FIN41 section 11), read as data; each refusal below changes one value of a copy."""

    def test_the_recipe_is_five_rounds_with_the_record_in_round_3_and_is_planned_without_starting_anything(self):
        recipe = F.load(path("recover"))
        self.assertEqual((recipe["run"], recipe["gate"], recipe["stop"]), ("recover", "RECOVER", 5))
        code, out, err = run_main(["plan", "recover"])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("5 rounds = 265 slots", out)
        init = next(line for line in out.splitlines() if line.startswith("1. "))
        for word in ("--seat-split 17,10,9,9,8", "--rounds-by-slot", "--fields-from", "--milestone-entry 1:finality.rulesFrom=true",
                     "--milestone-entry 1:finality.electionCheckRounds=1", "--milestone-entry 1:finality.stallPauseRounds=24"):
            self.assertIn(word, init)
        self.assertIn("named exception (FIN-PLAN 7.0): The record's round is round 3", out)
        self.assertIn("starts nothing", out)
        for beyond in (6, 100):
            code, out, err = run_main(["plan", "recover", "--rounds", str(beyond)])
            self.assertEqual((code, out), (2, ""))
            self.assertIn("refused", err)

    def test_the_first_entry_of_the_other_runs_is_unchanged_by_the_settings_of_this_one(self):
        _, out, _ = run_main(["plan", "a1-devnet"])
        init = next(line for line in out.splitlines() if line.startswith("1. "))
        self.assertIn("--rounds-by-slot", init)
        self.assertNotIn("--milestone-entry", init)
        self.assertNotIn("--fields-from", init)

    def test_the_survivors_alone_are_below_the_threshold_and_with_the_registered_validators_reach_it(self):
        recipe = F.load(path("recover"))
        seats = {n["name"]: n["seats"] for n in recipe["topology"]["nodes"]}
        survivors = recipe["chain"]["release"]["counted"]["survivors"]
        self.assertEqual((sum(seats[x] for x in survivors), seats["B"] + seats["E"]), (35, 18))
        self.assertLess(35, 36)
        self.assertGreaterEqual(35 + len(recipe["chain"]["release"]["counted"]["registered"]), 36)
        for edit in (lambda r: r["chain"]["release"]["counted"].update(survivors=["A", "B", "C", "D"]),
                     lambda r: r["chain"]["release"]["counted"].update(registered=[])):
            with self.assertRaises(F.RecipeError) as raised:
                F.check_recover(broken_recover(edit))
            self.assertIn("threshold 36", str(raised.exception))

    def test_the_release_comes_after_the_stop_in_round_2_with_an_entry_reached_inside_the_round(self):
        recipe = F.load(path("recover"))
        release = next(s for s in recipe["steps"] if s["do"]["action"] == "release-step")
        self.assertEqual(release["at"], {"round": 2, "slot": 7})
        self.assertEqual(release["do"]["entryMargin"], {"min": 25, "max": 30})
        # from slot 60 the 35 live blocks of 53 slots give 30.4 blocks to the end of round 2: tip + 30 is reached
        self.assertEqual((2 * 53 - 60) * 35 // 53, 30)

        def later(r):
            next(s for s in r["steps"] if s["do"]["action"] == "release-step")["at"]["slot"] = 20

        def margin(r):
            next(s for s in r["steps"] if s["do"]["action"] == "release-step")["do"]["entryMargin"]["max"] = 40
            r["chain"]["release"]["entryMargin"]["max"] = 40

        def early(r):
            next(s for s in r["steps"] if s["do"]["action"] == "release-step")["at"] = {"round": 1, "slot": 52}

        for edit, text in ((later, "is not reached inside round 2"), (margin, "is not reached inside round 2"),
                           (early, "round 2, after the stop")):
            with self.assertRaises(F.RecipeError) as raised:
                F.check_recover(broken_recover(edit))
            self.assertIn(text, str(raised.exception))

    def test_the_anchor_is_the_tip_at_the_release_step_on_every_counted_relay(self):
        # docs/finality.md 14.2, Anchor bound: the release anchors at the tip of the halted chain when it is cut, and
        # recovery_check.py refuses an anchor below the facts' tip
        recipe = F.load(path("recover"))
        steps = recipe["steps"]
        note = next(s for s in steps if s["do"]["action"] == "note-anchor")
        release = next(s for s in steps if s["do"]["action"] == "release-step")
        self.assertEqual(note["at"], release["at"])
        self.assertLess(steps.index(note), steps.index(release))
        self.assertEqual(sorted(note["do"]["nodes"]), sorted(recipe["chain"]["release"]["counted"]["survivors"]))
        self.assertIn("tip at the release step", note["do"]["rule"])
        self.assertIn("tip at the release step", recipe["chain"]["release"]["record"]["anchor"])

        def at_the_stop(r):
            next(s for s in r["steps"] if s["do"]["action"] == "note-anchor")["at"] = {"round": 1, "slot": 52}

        def after_the_release(r):
            next(s for s in r["steps"] if s["do"]["action"] == "note-anchor")["at"] = {"round": 2, "slot": 8}

        def on_one_relay(r):
            next(s for s in r["steps"] if s["do"]["action"] == "note-anchor")["do"]["nodes"] = ["A"]

        for edit in (at_the_stop, after_the_release, on_one_relay):
            with self.assertRaises(F.RecipeError) as raised:
                F.check_recover(broken_recover(edit))
            self.assertIn("the anchor H is the tip at the release step", str(raised.exception))

    def test_the_record_is_round_3_set_id_2_and_the_lead_is_one_round(self):
        for edit, text in ((lambda r: r["chain"]["release"]["record"].update(round=2), "round 3 with set id 2"),
                           (lambda r: r["chain"]["release"]["record"].update(setId=1), "round 3 with set id 2"),
                           (lambda r: next(s for s in r["steps"] if s["do"]["action"] == "release-step")["do"].update(leadRounds=2),
                            "lead of the record's round"),
                           (lambda r: r["chain"]["milestones"].update({"finality.electionCheckRounds": 24}), "first entry sets")):
            with self.assertRaises(F.RecipeError) as raised:
                F.check_recover(broken_recover(edit))
            self.assertIn(text, str(raised.exception))

    def test_the_restarts_are_between_the_release_and_the_crossing_and_node_b_keeps_its_old_files(self):
        recipe = F.load(path("recover"))
        actions = [(s["do"]["action"], tuple(s["do"].get("nodes", [s["do"].get("node")]))) for s in recipe["steps"]]
        self.assertIn(("restart-relay", ("A", "C", "D", "E")), actions)
        self.assertIn(("restart-forger", ("A", "C", "D")), actions)
        self.assertNotIn(("restart-relay", ("B",)), actions)

        def drop_d(r):
            next(s for s in r["steps"] if s["do"]["action"] == "restart-relay" and len(s["do"]["nodes"]) == 4)["do"]["nodes"] = ["A", "C", "E"]

        def late(r):
            next(s for s in r["steps"] if s["do"]["action"] == "restart-forger")["at"] = {"round": 3, "slot": 1}

        def b(r):
            next(s for s in r["steps"] if s["do"]["action"] == "restart-forger")["do"]["nodes"] = ["A", "B", "C", "D"]

        for edit in (drop_d, late, b):
            with self.assertRaises(F.RecipeError) as raised:
                F.check_recover(broken_recover(edit))
            self.assertIn("restart after the release and before round 3", str(raised.exception))

    def test_the_new_validators_forger_starts_without_a_record_and_the_registrations_come_first(self):
        def keeps_record(r):
            next(s for s in r["steps"] if s["do"].get("firstStartWithoutRecord"))["do"]["firstStartWithoutRecord"] = False

        def after_stop(r):
            next(s for s in r["steps"] if s["do"]["action"] == "register-validators")["at"] = {"round": 2, "slot": 1}

        def two_resign(r):
            next(s for s in r["steps"] if s["do"]["action"] == "resign-validators")["do"]["count"] = 2

        for edit, text in ((keeps_record, "never-signed"), (after_stop, "registered in round 1"),
                           (two_resign, "three validators of node E resign")):
            with self.assertRaises(F.RecipeError) as raised:
                F.check_recover(broken_recover(edit))
            self.assertIn(text, str(raised.exception))

    def test_after_the_crossing_c_restarts_the_old_forger_starts_f_replays_and_d_restarts(self):
        recipe = F.load(path("recover"))
        after = [s for s in recipe["steps"] if s["at"]["round"] >= 3]
        self.assertEqual([s["do"]["action"] for s in after], ["restart-relay", "start-forger", "start-empty-relay", "restart-relay"])
        self.assertEqual([s["at"]["round"] for s in after], [3, 3, 4, 5])
        self.assertEqual(after[2]["do"]["database"], "empty")

        def full_database(r):
            next(s for s in r["steps"] if s["do"]["action"] == "start-empty-relay")["do"]["database"] = "synced"

        def wrong_relay(r):
            next(s for s in r["steps"] if s["do"].get("relay") == "A")["do"]["relay"] = "C"

        def unconditional(r):
            del r["steps"][-1]["do"]["when"]

        for edit, text in ((full_database, "relay F starts"), (wrong_relay, "attaches to relay A"),
                           (unconditional, "after the first finalization above H")):
            with self.assertRaises(F.RecipeError) as raised:
                F.check_recover(broken_recover(edit))
            self.assertIn(text, str(raised.exception))

    def test_the_checks_carry_each_pass_point_once(self):
        recipe = F.load(path("recover"))
        text = " ".join(c["what"] for c in recipe["checks"])
        for point in [f"P{i}:" for i in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13)]:
            self.assertIn(point, text)
        self.assertNotIn("P12:", text)
        for edit in (lambda r: r["checks"].pop(0), lambda r: r["checks"].append(dict(r["checks"][0]))):
            with self.assertRaises(F.RecipeError) as raised:
                F.check_recover(broken_recover(edit))
            self.assertIn("once", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
