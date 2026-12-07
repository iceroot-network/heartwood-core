"""Tests of the escrow abstraction: the baseline holds, every mutation is caught, every witness is reachable, the
Quint mutations are current, the abstraction agrees with the rules model, and the export has the promised shape."""

import difflib
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import explore  # noqa: E402
import export  # noqa: E402
import model as M  # noqa: E402
import replay_check  # noqa: E402
import run_suite  # noqa: E402


def small(mutation="", locks=1, h=3, b=4):
    return M.Cfg(locks=explore.LOCK_SETS[locks], max_height=h, max_blocks=b, mutation=mutation)


class Search(unittest.TestCase):
    def test_baseline_has_no_violation_and_every_witness(self):
        r = explore.run(small())
        self.assertTrue(r["complete"])
        self.assertEqual(r["violations"], {})
        self.assertEqual(r["missing_witnesses"], [])
        self.assertGreater(r["distinct_states"], 10000)

    def test_every_mutation_is_caught_by_its_assertion(self):
        for m in M.ALL_MUTATIONS:
            r = explore.run(small(m), stop_when={run_suite.MAPPING[m]})
            self.assertIn(run_suite.MAPPING[m], r["violations"], m)

    def test_unauthorized_refund_counterexample_reaches_finalized_expiry(self):
        r = explore.run(small("refund_by_any_account"), stop_when={run_suite.MAPPING["refund_by_any_account"]})
        trace = r["violations"]["I7_refund_submitter_is_not_the_lock_sender"]
        self.assertEqual(sum(1 for e in trace if e[0] == "finalize"), 2)
        last = trace[-1]
        self.assertEqual(last[2][0], "refund")
        self.assertNotEqual(last[2][2], "A")
        self.assertGreaterEqual(last[3], 2)

    def test_two_locks_baseline_small(self):
        r = explore.run(M.Cfg(locks=explore.LOCK_SETS[2], max_height=3, max_blocks=3))
        self.assertEqual(r["violations"], {})

    def test_a_third_account_may_claim_for_the_recipient(self):
        r = explore.run(small())
        trace = r["witnesses"]["claim_valid_during_pause"]
        self.assertTrue(trace)


class Progress(unittest.TestCase):
    def test_baseline_holds_and_is_not_vacuous(self):
        import progress
        r = progress.run(5, "")
        self.assertEqual(r["violations"], 0)
        self.assertGreater(r["pending_and_valid_states"], 0)
        self.assertGreater(r["states_with_the_request_included"], 0)
        self.assertGreater(r["states_where_it_was_omitted_and_the_sender_refunded"], 0)

    def test_the_mutations_that_refuse_a_valid_claim_are_caught(self):
        import progress
        for m in ("claim_by_height", "claim_refused_in_pause", "fin_including_self"):
            self.assertGreater(progress.run(5, m)["violations"], 0, m)

    def test_enabledness_is_an_edge_also_at_the_bound(self):
        import progress
        cfg = progress.lock_cfg("")
        bound = (4, 0, 0, False, None, False)
        self.assertIn("include_claim", [ev for ev, _ in progress.step(cfg, bound, 4)])

    def test_vacuous_bounds_fail_the_run(self):
        out = subprocess.run([sys.executable, "-B", os.path.join(HERE, "explore.py"), "--max-height", "0", "--max-blocks", "0"],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 3, out.stdout[-300:])

    def test_all_finalized_heights_at_small_bounds(self):
        cfg = M.Cfg(locks=explore.LOCK_SETS[1], max_height=3, max_blocks=3, extremes=False)
        r = explore.run(cfg)
        self.assertEqual(r["violations"], {})


class Quint(unittest.TestCase):
    def test_mutation_files_are_current(self):
        out = subprocess.run([sys.executable, "-B", os.path.join(HERE, "make_mutations.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)

    def test_each_mutation_differs_from_the_base_in_one_place(self):
        base = open(os.path.join(HERE, "escrow.qnt")).read().splitlines()
        for name in M.MUTATIONS:
            mut = open(os.path.join(HERE, "mutations", name + ".qnt")).read().splitlines()[1:]
            ops = [o for o in difflib.SequenceMatcher(None, base, mut).get_opcodes() if o[0] != "equal"]
            self.assertTrue(ops, name)
            self.assertLessEqual(len(ops), 2, name)

    def test_bound_files_are_current(self):
        out = subprocess.run([sys.executable, "-B", os.path.join(HERE, "make_bounds.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)

    def test_each_bound_file_changes_only_the_bound_lines(self):
        base = open(os.path.join(HERE, "escrow.qnt")).read().splitlines()
        for name, expect in (("h8_l1", 1), ("h8_l2", 2)):
            text = open(os.path.join(HERE, "bounds", name + ".qnt")).read().splitlines()[1:]
            ops = [o for o in difflib.SequenceMatcher(None, base, text).get_opcodes() if o[0] != "equal"]
            self.assertEqual(len(ops), expect, name)
            self.assertTrue(all(o[0] == "replace" and o[2] - o[1] == 1 and o[4] - o[3] == 1 for o in ops), name)

    def test_two_branch_file_changes_the_bounds_and_adds_one_guard(self):
        import make_bounds
        base = open(os.path.join(HERE, "escrow.qnt")).read().splitlines()
        text = open(os.path.join(HERE, "bounds", "h8_b8_two_l1.qnt")).read().splitlines()[2:]
        ops = [o for o in difflib.SequenceMatcher(None, base, text).get_opcodes() if o[0] != "equal"]
        self.assertEqual([o[0] for o in ops], ["replace", "insert"])
        self.assertEqual(text[ops[0][3]:ops[0][4]], ["  pure val MAX_HEIGHT: int = 8", "  pure val MAX_BLOCKS: int = 8"])
        self.assertEqual(base[ops[1][1] - 1], make_bounds.BLOCK_GUARD.rstrip("\n"))
        guard = make_bounds.TWO_BRANCHES[len(make_bounds.BLOCK_GUARD):].splitlines()
        self.assertEqual(text[ops[1][3]:ops[1][4]], guard)


class Agreement(unittest.TestCase):
    def walks(self, seed=3, rounds=8):
        import random
        cfg = M.Cfg(locks=explore.LOCK_SETS[2], max_height=5, max_blocks=7)
        rng = random.Random(seed)
        stats = {"compared": 0, "agree": 0, "differences": [], "codes": {}, "payouts_checked": 0}
        for _ in range(rounds):
            for root in replay_check.random_walk(cfg, rng, 7):
                replay_check.check_state(cfg, root, rng, stats)
        return stats

    def test_abstraction_agrees_with_the_rules_model(self):
        stats = self.walks()
        self.assertEqual(stats["differences"], [])
        self.assertGreater(stats["compared"], 500)
        self.assertGreater(stats["payouts_checked"], 100)

    def test_a_wrong_payout_in_the_rules_model_is_noticed(self):
        from seedbed import apply as A, rules_escrow as R
        saved = dict(R.HANDLERS)
        try:
            for name in replay_check.CONCRETE_MUTATIONS:
                R.HANDLERS.update(saved)
                A.HANDLERS.update(saved)
                replay_check.apply_concrete_mutation(name)
                stats = self.walks(rounds=30)
                self.assertTrue(any("payout" in d for d in stats["differences"]), name)
        finally:
            R.HANDLERS.update(saved)
            A.HANDLERS.update(saved)


class Export(unittest.TestCase):
    def test_traces_have_the_promised_shape(self):
        import random
        cfg = M.Cfg(locks=explore.LOCK_SETS[2], max_height=6, max_blocks=10)
        t = export.walk(cfg, random.Random(1), 8)
        self.assertEqual(t["vars"], ["blocks", "finalized", "nextId"])
        self.assertEqual(len(t["states"]), 9)
        self.assertEqual(t["states"][0]["#meta"]["index"], 0)
        for c in t["handler_calls"]:
            self.assertEqual(c["expected"], "ok")
        for c in t["refused_calls"]:
            self.assertNotEqual(c["expected"], "ok")
        json.dumps(t)

    def test_walks_are_deterministic(self):
        import random
        cfg = M.Cfg(locks=explore.LOCK_SETS[2], max_height=6, max_blocks=10)
        a = json.dumps(export.walk(cfg, random.Random(5), 8), sort_keys=True)
        b = json.dumps(export.walk(cfg, random.Random(5), 8), sort_keys=True)
        self.assertEqual(a, b)


class PauseList(unittest.TestCase):
    """The kinds the escrow model admits during a pause are the asset kinds of the pause list that the finality draft pins
    (read as static data from the local branch fin-early), the list of the specification's table, and the list of the
    rules model."""

    ASSET_PREFIXES = ("htlc_", "time_lock", "asset_", "authority_", "swap")

    def fin_list(self):
        import ast
        r = subprocess.run(["git", "show", "fin-early:tools/finality-ref/finality_ref/stall.py"], capture_output=True, text=True,
                           cwd=os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
        if r.returncode:
            self.skipTest("branch fin-early is not available here: " + r.stderr.strip()[:80])
        for node in ast.walk(ast.parse(r.stdout)):
            if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "PAUSE_ALLOWED" for t in node.targets):
                return {e.value for e in node.value.args[0].elts}
        self.fail("PAUSE_ALLOWED not found")

    def test_the_four_lists_agree(self):
        root = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
        asset_kinds = {k for k in self.fin_list() if k.startswith(self.ASSET_PREFIXES)}
        self.assertEqual(asset_kinds, {"htlc_claim", "htlc_refund"})
        spec = open(os.path.join(root, "docs", "spec", "assets.md")).read()
        table = spec[spec.index("## 2. The operations"):spec.index("A type of this group is refused")]
        admitted = set()
        for line in table.splitlines():
            cells = [c.strip() for c in line.strip("|").split("|")]
            if len(cells) == 7 and cells[6] == "admitted":
                admitted.add(cells[1].strip("`").lower())
        self.assertEqual(admitted, asset_kinds)
        sys.path.insert(0, os.path.join(root, "tools", "seedbed-model"))
        from seedbed import params
        self.assertEqual(set(params.PAUSE_ADMITTED), asset_kinds)
        # the abstraction has two actions, a claim and a refund, and the pause changes the validity of neither
        cfg = small()
        for o in (True, False):
            for ok in (True, False):
                for expiry in (1, 3):
                    for fin in (0, 2, 4):
                        self.assertEqual(M.claim_valid(cfg, o, ok, expiry, fin, True, 3), M.claim_valid(cfg, o, ok, expiry, fin, False, 3))
