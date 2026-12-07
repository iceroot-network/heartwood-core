"""The gate targets that run other groups' tests (`ac-targets.py`) and the mutation runner (`ac-mutants.py`), over
canned output: no cargo, nothing is built. Run with `python3 -B -m unittest tools/difftest/tests/test_ac_targets.py`
from the repository root (or `python3 -B tools/difftest/tests/test_ac_targets.py`).

Each target must fail on a missing binary, a short count, an unlisted property line and a missing mutant; and none
may pass on nothing.
"""

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(TOOLS, file))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


targets = load("ac_targets", "ac-targets.py")
mutants = load("ac_mutants", "ac-mutants.py")

LIST = """
# id | crate | args | milestone | kind | status
alpha | heartwood-state | --lib -- properties | 1 | cases | on
beta  | heartwood-state | --lib -- properties | 1 | cases | on
gone  | heartwood-state | --lib -- properties | 1 | exhaustive | on
later | heartwood-state | --lib -- properties | 2 | cases | on
idle  | heartwood-state | --lib -- properties | 1 | cases | off
"""

GOOD = """running 3 tests
L1-P alpha cases=10000 seed=7 failures=0
test properties::a ... ok
L1-P beta cases=10000 seed=7 failures=0
L1-P gone states=10 exhaustive
"""


def scratch():
    return tempfile.TemporaryDirectory(dir=os.environ.get("AC_TEST_SCRATCH") or None)


class L1p(unittest.TestCase):
    def rows(self):
        with scratch() as tmp:
            path = os.path.join(tmp, "list")
            with open(path, "w", encoding="utf-8") as f:
                f.write(LIST)
            return targets.l1p_rows(path)

    def check(self, text, ac=1, cases=10000, seed=7):
        return targets.check_l1p(self.rows(), ac, cases, seed, text)

    def test_a_complete_output_passes_and_prints_its_table(self):
        table, failures = self.check(GOOD)
        self.assertEqual(failures, [])
        self.assertEqual(len(table), 3)
        self.assertIn("states=10 exhaustive", table[2])

    def test_a_listed_property_without_a_line_fails(self):
        _, failures = self.check(GOOD.replace("L1-P beta cases=10000 seed=7 failures=0\n", ""))
        self.assertEqual(failures, ["L1-P beta: no line"])

    def test_a_short_count_a_wrong_seed_and_a_failure_fail(self):
        _, short = self.check(GOOD.replace("alpha cases=10000", "alpha cases=9999"))
        self.assertTrue(any("9999 cases, fewer than L1_CASES=10000" in f for f in short), short)
        _, seed = self.check(GOOD.replace("alpha cases=10000 seed=7", "alpha cases=10000 seed=8"))
        self.assertTrue(any("seed 8" in f for f in seed), seed)
        _, bad = self.check(GOOD.replace("alpha cases=10000 seed=7 failures=0", "alpha cases=10000 seed=7 failures=1"))
        self.assertTrue(any("1 failures" in f for f in bad), bad)

    def test_a_line_whose_id_is_not_in_the_list_fails_and_so_does_a_second_line(self):
        _, unlisted = self.check(GOOD + "L1-P stray cases=10000 seed=7 failures=0\n")
        self.assertEqual(unlisted, ["L1-P stray: a line whose id is not in the list"])
        _, twice = self.check(GOOD + "L1-P alpha cases=10000 seed=7 failures=0\n")
        self.assertTrue(any("2 lines" in f for f in twice), twice)

    def test_an_exhaustive_row_must_print_its_state_count(self):
        _, failures = self.check(GOOD.replace("L1-P gone states=10 exhaustive", "L1-P gone cases=10000 seed=7 failures=0"))
        self.assertTrue(any("printed no state count" in f for f in failures), failures)

    def test_a_missing_binary_leaves_every_property_without_a_line(self):
        _, failures = self.check("error: no test target named `ac1_properties` in `heartwood-transactions` package\n")
        self.assertEqual({f.split(":")[0] for f in failures}, {"L1-P alpha", "L1-P beta", "L1-P gone"})

    def test_rows_that_are_off_or_of_a_later_milestone_are_not_required(self):
        table, failures = self.check(GOOD, ac=1)
        self.assertEqual(failures, [])
        self.assertFalse(any("idle" in line or "later" in line for line in table))
        _, both = self.check(GOOD, ac=2)
        self.assertEqual(both, ["L1-P later: no line"])

    def test_with_no_row_on_it_is_not_runnable_and_never_passes(self):
        rows = [dict(r, status="off") for r in self.rows()]
        table, failures = targets.check_l1p(rows, 1, 10000, 7, GOOD)
        self.assertEqual(table, [])
        self.assertTrue(failures[0].startswith("NOT RUNNABLE"))


NEGATIVE_ROW = {"crate": "heartwood-crypto", "args": "--test ac_bodies", "floor": 2, "owner": "1a"}
RAN = "running 2 tests\ntest first ... ok\ntest second ... ok\n\ntest result: ok. 2 passed; 0 failed\n"


class Negative(unittest.TestCase):
    def test_a_count_at_the_floor_passes(self):
        ok, failed, _, failures = targets.check_negative(NEGATIVE_ROW, RAN)
        self.assertEqual((ok, failed, failures), (2, 0, []))

    def test_a_failing_test_a_count_under_the_floor_and_no_test_fail(self):
        _, failed, _, failing = targets.check_negative(NEGATIVE_ROW, RAN.replace("second ... ok", "second ... FAILED"))
        self.assertEqual(failed, 1)
        self.assertTrue(any("1 failing tests" in f for f in failing), failing)
        _, _, _, short = targets.check_negative(NEGATIVE_ROW, "running 1 test\ntest first ... ok\n")
        self.assertTrue(any("floor is 2" in f for f in short), short)
        _, _, _, none = targets.check_negative(NEGATIVE_ROW, "running 0 tests\n\ntest result: ok. 0 passed\n")
        self.assertTrue(any("no test ran" in f for f in none), none)

    def test_a_missing_binary_fails(self):
        _, _, _, failures = targets.check_negative(NEGATIVE_ROW, "error: no test target named `ac_bodies`\n")
        self.assertTrue(any("did not build or the target is missing" in f for f in failures), failures)

    def test_ignored_tests_do_not_count_towards_the_floor(self):
        _, _, ignored, failures = targets.check_negative(NEGATIVE_ROW, "test first ... ok\ntest second ... ignored\n")
        self.assertEqual(ignored, 1)
        self.assertTrue(any("floor is 2" in f for f in failures), failures)

    def test_a_line_may_carry_a_trailing_note_such_as_a_time_or_the_transitions_searched(self):
        rows = [
            {"id": "a", "crate": "c", "args": "x", "milestone": 1, "kind": "cases", "status": "on"},
            {"id": "b", "crate": "c", "args": "x", "milestone": 1, "kind": "exhaustive", "status": "on"},
        ]
        text = "L1-P a cases=10 seed=1 failures=0 (12 ms)\nL1-P b states=10 exhaustive transitions=30\n"
        self.assertEqual(targets.check_l1p(rows, 1, 10, 1, text)[1], [])

    def test_the_stored_list_parses_and_the_built_rows_are_on(self):
        rows = targets.negative_rows(os.path.join(TOOLS, "ac-negative.list"))
        on = targets.selected(rows, 1)
        self.assertTrue(on)
        floors = {(r["crate"], r["args"]): int(r["floor"]) for r in on}
        self.assertEqual(floors[("heartwood-crypto", "--test ac_genesis_builder")], 2)
        self.assertEqual(floors[("heartwood-blockchain", "--test ac1_genesis_reader")], 2)
        self.assertEqual(floors[("heartwood-blockchain", "--test ac1_activation")], 5)
        props = {r["id"]: r for r in targets.selected(targets.l1p_rows(os.path.join(TOOLS, "ac-l1p.list")), 1)}
        for pid in ("store_restart", "store_revert"):
            self.assertEqual((props[pid]["crate"], props[pid]["kind"]), ("heartwood-blockchain", "cases"))
        for r in targets.l1p_rows(os.path.join(TOOLS, "ac-l1p.list")):
            self.assertIn(r["kind"], ("cases", "exhaustive"))
            self.assertIn(r["status"], ("on", "off"))


def repo(tmp, files):
    def git(*args):
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.org", *args],
            cwd=tmp, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    git("init", "-q")
    for name, text in files.items():
        with open(os.path.join(tmp, name), "w", encoding="utf-8") as f:
            f.write(text)
    git("add", ".")
    git("commit", "-q", "-m", "scratch")


class Mutants(unittest.TestCase):
    def mutant(self, name, command, expected, old="good", new="bad", path="a.txt", ac=1):
        return (name, ac, "9z", path, old, new, command, expected)

    def test_each_outcome_is_told_from_the_output_not_the_exit_code(self):
        self.assertEqual(mutants.classify(0, "all passed", "guard"), "SURVIVED")
        self.assertEqual(mutants.classify(101, "test the_guard ... FAILED", "guard"), "KILLED")
        self.assertEqual(mutants.classify(101, "test other ... FAILED", "guard"), "UNEXPECTED")
        self.assertEqual(
            mutants.classify(101, "error[E0308]: mismatched types\ntest the_guard ... FAILED", "guard"), "UNEXPECTED")
        self.assertEqual(mutants.classify(101, "error: could not compile `x`", "guard"), "UNEXPECTED")
        # An empty text says any failing test kills; a passing test or a build error never does.
        self.assertEqual(mutants.classify(101, "test any ... FAILED", ""), "KILLED")
        self.assertEqual(mutants.classify(101, "test any ... ok", ""), "UNEXPECTED")

    def test_a_missing_file_a_missing_text_a_repeated_text_and_owed_lines_cannot_run(self):
        with scratch() as tmp:
            repo(tmp, {"a.txt": "good good\n", "b.txt": "good\n"})
            owed = ("o", 1, "1c", "b.txt", None, None, None, None)
            self.assertIn("owed by group 1c", mutants.locate(tmp, owed))
            self.assertIn("not in the tree", mutants.locate(tmp, self.mutant("m", ["true"], "t", path="zz.txt")))
            self.assertIn("2 times", mutants.locate(tmp, self.mutant("m", ["true"], "t")))
            self.assertIn("0 times", mutants.locate(tmp, self.mutant("m", ["true"], "t", old="absent", path="b.txt")))
            self.assertIsNone(mutants.locate(tmp, self.mutant("m", ["true"], "t", path="b.txt")))

    def test_a_mutant_is_run_in_the_tree_and_the_file_is_put_back(self):
        guard = ["sh", "-c", "grep -q good b.txt || { echo 'test the_guard ... FAILED'; exit 101; }"]
        with scratch() as tmp:
            repo(tmp, {"b.txt": "good\n"})
            killed = self.mutant("k", guard, "the_guard", path="b.txt")
            self.assertEqual(mutants.run_mutant(tmp, killed, []), "KILLED")
            with open(os.path.join(tmp, "b.txt"), encoding="utf-8") as f:
                self.assertEqual(f.read(), "good\n")
            survived = self.mutant("s", ["true"], "the_guard", path="b.txt")
            self.assertEqual(mutants.run_mutant(tmp, survived, []), "SURVIVED")
            broken = self.mutant("u", ["sh", "-c", "echo 'error[E0425]: cannot find'; exit 101"], "the_guard", path="b.txt")
            self.assertEqual(mutants.run_mutant(tmp, broken, []), "UNEXPECTED")
            with open(os.path.join(tmp, "b.txt"), encoding="utf-8") as f:
                self.assertEqual(f.read(), "good\n")

    def test_the_target_fails_when_a_listed_mutant_cannot_run_and_passes_on_nothing_never(self):
        env = dict(os.environ, CARGO_TARGET_DIR="x")
        with scratch() as tmp:
            repo(tmp, {"a.txt": "x\n"})
            done = subprocess.run([sys.executable, "-B", os.path.join(TOOLS, "ac-mutants.py"), tmp, "--ac", "1"],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env, check=False)
            self.assertEqual(done.returncode, 1, done.stdout)
            self.assertIn("NOT RUNNABLE", done.stdout)
            self.assertIn("every mutant of the milestone must be KILLED", done.stdout)
            none = subprocess.run([sys.executable, "-B", os.path.join(TOOLS, "ac-mutants.py"), tmp, "--ac", "1",
                                   "--only", "no-such-mutant"],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env, check=False)
            self.assertEqual(none.returncode, 1, none.stdout)

    def test_every_milestone_lists_mutants_and_every_group_that_owes_lines_is_named(self):
        for ac in (1, 2, 3, 4):
            self.assertTrue(mutants.selected(mutants.MUTANTS, ac))
        names = [m[0] for m in mutants.MUTANTS]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(len(mutants.selected(mutants.MUTANTS, 1)), 8)

    def test_no_mutant_is_owed_and_each_text_is_in_the_tree_exactly_once(self):
        repo_root = os.path.abspath(os.path.join(TOOLS, "..", ".."))
        for m in mutants.MUTANTS:
            self.assertFalse(None in m[4:], f"{m[0]} still owes its lines")
            self.assertIsNone(mutants.locate(repo_root, m), m[0])

    def test_the_vote_weight_mutant_is_the_escrow_counted_and_is_killed_by_the_state_test_that_names_it(self):
        found = [m for m in mutants.MUTANTS if m[0] == "escrow-counted-in-vote-weight"]
        self.assertEqual(len(found), 1)
        name, ac, group, path, old, new, command, expected = found[0]
        self.assertEqual((ac, group, path), (2, "2d", "packages/state/src/ledger.rs"))
        self.assertIn("account_changed", new)
        self.assertEqual(command, mutants.STATE_LIB)
        self.assertEqual(expected, "escrowed_units_carry_no_vote_weight")


if __name__ == "__main__":
    unittest.main()
