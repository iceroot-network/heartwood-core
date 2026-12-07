"""Tests of the calibration harness that need no Node: the chains are the same on every run, the long-stall
profile really outlasts the window, and the vendored files are the ones the checksum file names.

    python3 -m unittest discover -s tests -t .      (from this directory)
"""
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True

import calibrate  # noqa: E402
from finality_ref.params import scaled  # noqa: E402
from finality_ref.rng import Rng  # noqa: E402


class Corpus(unittest.TestCase):
    def test_the_first_chains_of_each_set_are_pinned(self):
        pins = {}
        for name in ("main", "extra", "iceroot", "small", "changes", "shadow"):
            pins[name] = [calibrate.chain_hash(calibrate.make_chain(name, i))[:12] for i in range(6)]
        again = {name: [calibrate.chain_hash(calibrate.make_chain(name, i))[:12] for i in range(6)] for name in pins}
        self.assertEqual(pins, again)
        digest = hashlib.sha256(json.dumps(pins, sort_keys=True).encode()).hexdigest()
        self.assertEqual(digest, PINNED)

    def test_the_main_set_has_six_profiles_in_equal_parts(self):
        seats, count, base, rounds, profiles = calibrate.SETS["main"]
        self.assertEqual((seats, count, base, len(profiles)), (101, 1000, 90000, 6))
        names = [calibrate.make_chain("main", i)["profile"] for i in range(12)]
        self.assertEqual(names[:6], names[6:])
        self.assertEqual(sorted(set(names)), sorted(["plain", "offline", "miss", "switch", "byzantine", "long stall"]))

    def test_the_long_stall_holds_the_prevoted_height_beyond_the_window(self):
        c = calibrate.make_chain("main", 5)
        self.assertEqual(c["profile"], "long stall")
        ours = calibrate.ref_side(c)
        reach = 3 * c["seats"] - 1
        self.assertGreater(ours["sticky"], 100)
        self.assertGreater(max(i + 1 - m for i, m in enumerate(ours["mhp"])), reach)
        self.assertGreater(ours["fin"][-1], 0)

    def test_the_other_profiles_never_hold_it_beyond_the_window(self):
        for i in range(5):
            self.assertEqual(calibrate.ref_side(calibrate.make_chain("main", i))["sticky"], 0)

    def test_a_seat_change_chain_replays_in_the_reference(self):
        c = calibrate.make_chain("changes", 0)
        self.assertGreater(len(c["changes"]), 3)
        ours = calibrate.ref_side(c)
        self.assertEqual(len(ours["fin"]), len(c["headers"]))
        self.assertGreater(ours["fin"][-1], 0)


class Vendor(unittest.TestCase):
    def test_the_vendored_files_match_their_checksums(self):
        d = os.path.join(HERE, "vendor", "lisk-bft-0.3.4")
        with open(os.path.join(d, "SHA256SUMS")) as fh:
            rows = [l.split() for l in fh if l.strip()]
        self.assertEqual(sorted(f for _, f in rows), ["bft.js", "constant.js", "finality_manager.js", "fork_choice_rule.js",
                                                      "header_contradicting.js", "package.json", "types.js"])
        for h, f in rows:
            with open(os.path.join(d, f), "rb") as fh:
                self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), h, f)

    def test_the_lock_file_pins_the_module_and_every_package_has_an_integrity(self):
        with open(os.path.join(HERE, "real-deps", "package-lock.json")) as fh:
            lock = json.load(fh)
        pk = lock["packages"]
        self.assertEqual(pk["node_modules/@liskhq/lisk-bft"]["version"], "0.3.4")
        self.assertEqual(pk["node_modules/@liskhq/lisk-bft"]["integrity"],
                         "sha512-AZfkB3mSmaxrirZqim5ydy7pLHy4r0Q+sYTZxae0rPm31qDgCyhSJ1pS+YDOdIP0orul1m1Pg25Xt1ntDIiPjA==")
        for k, v in pk.items():
            if k:
                self.assertTrue(v["integrity"].startswith("sha512-"), k)
                self.assertTrue(v["resolved"].startswith("https://registry.npmjs.org/"), k)


class StandbyLayout(unittest.TestCase):
    """The round layout of 101 active slots and 2 standby slots (the variant `figures --standby 2`); no Node needed."""

    def test_every_round_has_the_active_slots_and_each_standby_slot_once(self):
        kinds = calibrate.standby_layout(Rng(1), 101, 2, 10)
        self.assertEqual(len(kinds), 1030)
        for r in range(10):
            self.assertEqual(sorted(kinds[r * 103:(r + 1) * 103]), [0] * 101 + [1, 2])

    def test_the_layout_is_the_same_on_every_run_and_differs_between_seeds(self):
        a = calibrate.standby_layout(Rng(5), 101, 2, 10)
        self.assertEqual(a, calibrate.standby_layout(Rng(5), 101, 2, 10))
        self.assertNotEqual(a, calibrate.standby_layout(Rng(6), 101, 2, 10))

    def test_a_standby_slot_can_be_anywhere_in_the_round(self):
        seen = set()
        for i in range(300):
            kinds = calibrate.standby_layout(Rng(100 + i), 101, 2, 4)
            seen |= {j for j, k in enumerate(kinds[:103]) if k}
        self.assertTrue(min(seen) < 10 and max(seen) > 92 and len(seen) > 90)

    def test_no_standby_slots_gives_the_plain_timeline(self):
        p = scaled(7)
        from finality_ref import chains
        hs = [list(h) for h in chains.gen_headers(Rng(7000), p, {"rounds": 4})]
        kinds = calibrate.standby_layout(Rng(1), 7, 0, 4)
        tl, pos = calibrate.place_on_timeline(hs, 7, kinds)
        self.assertEqual([[v, m, 0] for v, m, _ in hs], tl)
        self.assertEqual(pos, list(range(len(hs) + 1)))

    def test_active_blocks_keep_their_order_and_their_last_forged_slot(self):
        n = 5
        p = scaled(n)
        from finality_ref import chains
        hs = [list(h) for h in chains.gen_headers(Rng(7001), p, {"rounds": 4})]
        kinds = calibrate.standby_layout(Rng(7), n, 2, 4)
        tl, pos = calibrate.place_on_timeline(hs, n, kinds)
        self.assertEqual(len(tl), 4 * 7)
        active = [(s, h) for s, (k, h) in enumerate(zip(kinds, tl), 1) if k == 0]
        self.assertEqual([h[0] for _, h in active], [h[0] for h in hs])
        self.assertEqual([s for s, _ in active], pos[1:])
        last = {}
        for s, h in enumerate(tl, 1):
            self.assertEqual(h[1], last.get(h[0], 0))   # every block names its producer's previous slot
            last[h[0]] = s
        self.assertEqual(sorted(set(h[0] for h, k in zip(tl, kinds) if k)), [5, 6])   # the standby producers

    def test_a_layout_that_does_not_fit_the_headers_is_refused(self):
        with self.assertRaises(ValueError):
            calibrate.place_on_timeline([[0, 0, 0]] * 3, 3, [0, 0, 1, 0, 0])

    def test_the_reference_on_the_timeline_changes_only_at_active_slots(self):
        kinds = [0, 1, 0, 0, 2, 0]
        pos = [0, 1, 3, 4, 6]
        self.assertEqual(calibrate.ref_on_timeline([0, 1, 1, 3], pos, kinds), [0, 0, 1, 1, 1, 4])
        self.assertEqual(calibrate.ref_on_timeline([0, 0, 0, 0], pos, kinds), [0] * 6)

    def test_lag_counts_the_blocks_after_a_height_until_a_height_at_or_above_it_is_final(self):
        fin = [0, 0, 1, 1, 3, 3, 6]
        self.assertEqual(calibrate.lag_at(fin, 1), 2)
        self.assertEqual(calibrate.lag_at(fin, 2), 3)    # height 2 is covered by the final height 3 at block 5
        self.assertEqual(calibrate.lag_at(fin, 4), 3)
        self.assertIsNone(calibrate.lag_at(fin, 7))

    def test_first_slot_and_first_active_slot_of_a_round_are_told_apart(self):
        rnd, rounds = 4, 10
        kinds = [0] * (rnd * rounds)
        for r in range(rounds):
            kinds[r * rnd] = 1          # the first slot of every round is a standby slot
        fin = [max(0, i + 1 - 10) for i in range(rnd * rounds)]   # height h is final 10 blocks after itself
        firsts, active, alls = calibrate.standby_lags(fin, kinds, rnd, rounds)
        self.assertEqual(firsts, [10] * 4)
        self.assertEqual(active, [10] * 4)
        self.assertEqual(len(alls), 4 * rnd)
        kinds2 = [0] * (rnd * rounds)
        for r in range(rounds):
            kinds2[r * rnd + 1] = 1
        self.assertEqual(calibrate.standby_lags(fin, kinds2, rnd, rounds)[1], [10] * 4)

    def test_the_proposals_expectation_is_the_same_by_the_sum_and_the_closed_form(self):
        exact, closed = calibrate.lip_expected_lag(101, 2, 68)
        self.assertEqual(exact, closed)
        self.assertAlmostEqual(float(exact), 154.7536, places=4)   # "155" at 103 slots a round
        exact0, closed0 = calibrate.lip_expected_lag(101, 0, 68)
        self.assertEqual(exact0, closed0)
        self.assertAlmostEqual(float(exact0), 151.7391, places=4)  # without standby slots: the plain run's 151.8
        e5, c5 = calibrate.lip_expected_lag(53, 0, 36)
        self.assertEqual(e5, c5)

    def test_the_tolerance_is_one_percent_of_155(self):
        t = calibrate.stat_row
        self.assertTrue(t([153.46] * 3 + [153.46])["within_tolerance"])
        self.assertFalse(t([153.40] * 2)["within_tolerance"])
        self.assertTrue(t([156.54] * 2)["within_tolerance"])
        self.assertFalse(t([156.60] * 2)["within_tolerance"])
        self.assertEqual(t([151.8, 151.8])["difference_from_155_percent"], -2.06)

    def test_both_edges_of_the_band_are_inside(self):
        t = calibrate.stat_row
        self.assertTrue(t([153.45] * 2)["within_tolerance"])
        self.assertTrue(t([156.55] * 2)["within_tolerance"])
        self.assertFalse(t([153.4499] * 2)["within_tolerance"])
        self.assertFalse(t([156.5501] * 2)["within_tolerance"])
        self.assertTrue(calibrate.within_band(153.45, 155, 1.0))
        self.assertTrue(calibrate.within_band(156.55, 155, 1.0))
        self.assertTrue(calibrate.within_band(155, 155, 1.0))

    def test_the_clean_check_covers_the_reference_as_well_as_the_tool(self):
        self.assertIn(".", calibrate.TREE_PATHS)
        self.assertIn("../finality-ref", calibrate.TREE_PATHS)
        for rel in calibrate.TREE_PATHS:
            self.assertTrue(os.path.isdir(os.path.join(calibrate.HERE, rel)), rel)
        seen = []

        def fake_run(args, **kw):
            seen.append(list(args))
            return mock.Mock(returncode=0, stderr="", stdout=" M tools/finality-ref/finality_ref/tally.py\n" if "status" in args else "abc\n")

        with mock.patch.object(calibrate.subprocess, "run", side_effect=fake_run):
            commit, clean = calibrate.tree_state()
        status = [a for a in seen if "status" in a][0]
        self.assertIn("../finality-ref", status)
        self.assertEqual(commit, "abc")
        self.assertFalse(clean)

    def test_the_variant_refuses_to_write_a_record_from_a_tree_with_uncommitted_changes(self):
        with mock.patch.object(calibrate, "tree_state", return_value=("0" * 40, False)), \
                mock.patch.object(calibrate, "lisk_fin", side_effect=AssertionError("must not run")), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(calibrate.cmd_figures_standby(2, os.devnull, 2, False), 3)
        self.assertIn("uncommitted", out.getvalue())


class Rejections(unittest.TestCase):
    """A chain the module refuses is not agreement: the run fails unless the profile is declared expected to reject.
    The chains are the harness's own abstract chains at 7 seats; the module's answer is the reference's own answer
    cut off at the first header whose previous forged height lies below the producer's latest block (what the
    module refuses), so no node and no altered byte is involved."""

    REASON = "headers below the producer's latest block are refused by the module"

    def tiny_set(self, declared):
        lowball = {"lowball": 300}
        if declared:
            lowball["expect_reject"] = self.REASON
        return {"tiny": (7, 6, 1000, 6, [("plain", {}), ("lowball", lowball)])}

    @staticmethod
    def first_refused(c):
        last = {}
        for i, (v, mhpf, _) in enumerate(c["headers"]):
            if mhpf < last.get(v, 0):
                return i
            last[v] = i + 1
        return None

    def fake_module(self, c):
        ours = calibrate.ref_side(c)
        cut = self.first_refused(c)
        if cut is None:
            return dict({k: ours[k] for k in calibrate.KEYS}, rejected=None)
        return dict({k: ours[k][:cut] for k in calibrate.KEYS}, rejected={"index": cut, "error": "BFTError: "})

    def accepting(self, c):
        ours = calibrate.ref_side(c)
        return dict({k: ours[k] for k in calibrate.KEYS}, rejected=None)

    def run_cmd(self, declared, mode="lisk_mhp", module=None):
        module = module or self.fake_module

        def worker(args):
            setname, idxs, m, muts = args
            return [calibrate.compare_one(c, module(c)) for c in (calibrate.make_chain(setname, i) for i in idxs)]

        class Pool:
            def __init__(self, n):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def map(self, f, xs):
                return [f(x) for x in xs]

        with tempfile.TemporaryDirectory() as d, \
                mock.patch.dict(calibrate.SETS, self.tiny_set(declared)), \
                mock.patch.object(calibrate, "worker", worker), \
                mock.patch.object(calibrate.multiprocessing, "Pool", Pool), \
                mock.patch.object(calibrate, "tool_versions", return_value={}), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            code = calibrate.cmd_chains(["tiny", mode, "--out", d])
            with open(os.path.join(d, "calibration-tiny-%s.json" % mode)) as fh:
                rec = json.load(fh)
        return code, rec, out.getvalue()

    def test_the_generator_gives_chains_the_module_refuses_only_in_the_lowball_profile(self):
        with mock.patch.dict(calibrate.SETS, self.tiny_set(False)):
            plain = [calibrate.make_chain("tiny", i) for i in (0, 2, 4)]
            low = [calibrate.make_chain("tiny", i) for i in (1, 3, 5)]
        self.assertTrue(all(self.first_refused(c) is None for c in plain))
        self.assertTrue(all(self.first_refused(c) is not None for c in low))

    def test_the_declaration_is_on_the_lowball_profiles_of_extra_only(self):
        declared = sorted(name for name, prof in calibrate.EXTRA_PROFILES if prof.get("expect_reject"))
        self.assertEqual(declared, ["lowball", "switch + lowball"])
        for name in ("main", "iceroot", "small", "changes", "shadow"):
            for entry in calibrate.SETS[name][4]:
                self.assertNotIn("expect_reject", entry[1], name)
        # the key is not a generator parameter: the chains do not change, they only carry the reason
        self.assertEqual(calibrate.make_chain("extra", 4)["expect_reject"], calibrate.LOWBALL_REASON)
        self.assertNotIn("expect_reject", calibrate.make_chain("extra", 0))

    def test_a_rejected_chain_in_a_set_that_is_not_declared_fails(self):
        code, rec, out = self.run_cmd(declared=False)
        self.assertEqual(code, 4)
        self.assertEqual(rec["chains_rejected"], 3)
        self.assertEqual(rec["unexpected_rejections"], 3)
        self.assertEqual(rec["total_diff"], {k: 0 for k in calibrate.KEYS})   # no difference on compared blocks, and still a failure
        self.assertIn("FAIL", out)
        self.assertIn("not declared expected to reject", out)

    def test_a_declared_expected_rejection_passes(self):
        code, rec, out = self.run_cmd(declared=True)
        self.assertEqual(code, 0)
        self.assertEqual((rec["chains_rejected"], rec["unexpected_rejections"], rec["expected_rejections_missing"]), (3, 0, 0))
        self.assertNotIn("FAIL", out)
        self.assertEqual(rec["summary"]["lowball"]["expect_reject"], self.REASON)

    def test_a_declared_chain_that_is_not_rejected_fails(self):
        code, rec, out = self.run_cmd(declared=True, module=self.accepting)
        self.assertEqual(code, 4)
        self.assertEqual((rec["chains_rejected"], rec["unexpected_rejections"], rec["expected_rejections_missing"]), (0, 0, 3))
        self.assertIn("declared expected to reject", out)
        self.assertIn("were not rejected", out)

    def test_a_declared_profile_is_not_expected_to_reject_in_the_mode_without_header_checks(self):
        code, rec, _ = self.run_cmd(declared=True, mode="unverified", module=self.accepting)
        self.assertEqual(code, 0)
        self.assertEqual(rec["expected_rejections_missing"], 0)

    def test_a_difference_on_a_compared_block_still_fails_first(self):
        def wrong(c):
            m = self.fake_module(c)
            m["fin"] = [x + 1 for x in m["fin"]]
            return m

        code, rec, _ = self.run_cmd(declared=True, module=wrong)
        self.assertEqual(code, 2)
        self.assertGreater(rec["total_diff"]["fin"], 0)

    def test_the_counts_add_up(self):
        code, rec, out = self.run_cmd(declared=True)
        s = rec["summary"]
        with mock.patch.dict(calibrate.SETS, self.tiny_set(True)):
            chains = [calibrate.make_chain("tiny", i) for i in range(6)]
        cuts = [self.first_refused(c) for c in chains]
        for name, idx in (("plain", (0, 2, 4)), ("lowball", (1, 3, 5))):
            gen = sum(len(chains[i]["headers"]) for i in idx)
            comp = sum(len(chains[i]["headers"]) if cuts[i] is None else cuts[i] for i in idx)
            self.assertEqual((s[name]["chains"], s[name]["blocks_generated"], s[name]["blocks_compared"]), (3, gen, comp))
            self.assertEqual(s[name]["blocks"], comp)                                     # the first records' field is kept
            self.assertEqual(s[name]["blocks_not_compared"], gen - comp)
        self.assertEqual(s["plain"]["chains_rejected"], 0)
        self.assertIsNone(s["plain"]["rejection_height_min"])
        self.assertEqual(s["lowball"]["chains_rejected"], 3)
        heights = [cuts[i] + 1 for i in (1, 3, 5)]                       # the height of the refused header
        self.assertEqual((s["lowball"]["rejection_height_min"], s["lowball"]["rejection_height_max"]), (min(heights), max(heights)))
        self.assertEqual(rec["blocks_generated"], sum(v["blocks_generated"] for v in s.values()))
        self.assertEqual(rec["blocks_compared"], sum(v["blocks_compared"] for v in s.values()))
        self.assertEqual(rec["blocks"], rec["blocks_compared"])
        self.assertEqual(rec["chains_rejected"], 3)
        self.assertGreater(rec["blocks_generated"], rec["blocks_compared"])
        self.assertIn("generated", out)
        self.assertIn("compared", out)

    def test_a_different_error_class_in_a_declared_profile_fails(self):
        def other(error):
            def module(c):
                m = self.fake_module(c)
                if m["rejected"]:
                    m["rejected"] = dict(m["rejected"], error=error)
                return m
            return module

        for error in ("TypeError: harness bug", "BFTInvalidAttributeError: Wrong maxHeightPrevoted", "Error: ", "bftError: "):
            code, rec, out = self.run_cmd(declared=True, module=other(error))
            self.assertEqual(code, 4, error)
            self.assertEqual((rec["chains_rejected"], rec["unexpected_rejections"], rec["expected_rejections_missing"]), (3, 3, 0), error)
            self.assertIn("not the declared one", out)

    def test_a_refusal_at_a_header_that_does_not_break_rule_3_fails_in_a_declared_profile(self):
        def early(c):
            ours = calibrate.ref_side(c)
            if not c.get("expect_reject"):
                return dict({k: ours[k] for k in calibrate.KEYS}, rejected=None)
            cut = self.first_refused(c) - 1       # the header before the first lowball one does not break rule 3
            assert cut > 0 and not calibrate.breaks_rule3(c, cut)
            return dict({k: ours[k][:cut] for k in calibrate.KEYS}, rejected={"index": cut, "error": "BFTError: "})

        code, rec, _ = self.run_cmd(declared=True, module=early)
        self.assertEqual(code, 4)
        self.assertEqual(rec["unexpected_rejections"], 3)
        self.assertTrue(all(r is not None for r in [rec["summary"]["lowball"]["rejection_height_min"]]))

    def test_breaks_rule_3_is_the_header_below_the_producers_latest_block(self):
        c = {"headers": [[1, 0, 0], [2, 0, 0], [1, 1, 0], [1, 1, 0], [2, 0, 0]]}
        self.assertFalse(calibrate.breaks_rule3(c, 2))    # producer 1 forged height 1, names 1
        self.assertTrue(calibrate.breaks_rule3(c, 3))     # producer 1 forged height 3 meanwhile, names 1
        self.assertTrue(calibrate.breaks_rule3(c, 4))     # producer 2 forged height 2, names 0
        self.assertFalse(calibrate.breaks_rule3(c, 0))
        with mock.patch.dict(calibrate.SETS, self.tiny_set(True)):
            low = calibrate.make_chain("tiny", 1)
        self.assertTrue(calibrate.breaks_rule3(low, self.first_refused(low)))

    def test_the_declared_refusal_is_the_bft_error_of_the_contradiction_check(self):
        with open(os.path.join(HERE, "vendor", "lisk-bft-0.3.4", "finality_manager.js")) as fh:
            lines = fh.read().splitlines()
        self.assertIn("areHeadersContradicting", lines[192])
        self.assertIn("BFTError()", lines[193])
        self.assertIn("BFTInvalidAttributeError", lines[186])    # the wrong prevoted height is another class
        self.assertTrue(calibrate.EXPECTED_ERROR.startswith("BFTError"))
        self.assertNotIn("BFTInvalidAttributeError", calibrate.LOWBALL_REASON)
        self.assertIn("BFTError", calibrate.LOWBALL_REASON)

    def test_a_git_failure_is_not_a_clean_tree(self):
        failed = mock.Mock(returncode=128, stdout="", stderr="fatal: not a git repository")
        with mock.patch.object(calibrate.subprocess, "run", return_value=failed), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(calibrate.tree_state(), ("", False))
        self.assertIn("git failed", err.getvalue())
        with mock.patch.object(calibrate.subprocess, "run", side_effect=OSError("no git")), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(calibrate.tree_state(), ("", False))
        ok_but_empty = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(calibrate.subprocess, "run", return_value=ok_but_empty), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(calibrate.tree_state(), ("", False))

    def test_a_git_failure_stops_the_runs_with_exit_3_and_writes_no_record(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(calibrate, "tree_state", return_value=("", False)), \
                mock.patch.object(calibrate.multiprocessing, "Pool", side_effect=AssertionError("must not run")), \
                mock.patch.object(calibrate, "lisk_fin", side_effect=AssertionError("must not run")), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(calibrate.cmd_chains(["main", "lisk_mhp", "--out", d]), 3)
            self.assertEqual(calibrate.cmd_figures_standby(2, d, 2, True), 3)   # even with --allow-dirty
            self.assertEqual(os.listdir(d), [])
        self.assertIn("git failed", out.getvalue())

    def test_the_summary_script_prints_the_per_profile_counts(self):
        code, rec, _ = self.run_cmd(declared=True)
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "calibration-tiny-lisk_mhp.json"), "w") as fh:
                json.dump(dict(rec, tools={"tool_commit": "abc12345" + "0" * 32}), fh)
            subprocess.run([sys.executable, os.path.join(HERE, "summary.py"), d], capture_output=True, text=True, check=True)
            with open(os.path.join(d, "SUMMARY.txt")) as fh:
                text = fh.read()
        self.assertIn("Blocks per profile, compared and generated", text)
        self.assertRegex(text, r"tiny\s+lisk_mhp\s+lowball\s+3\s+\d+\s+\d+\s+3\s+\d+-\d+\s+declared")


@unittest.skipUnless(os.environ.get("LISK_DEPS"), "needs LISK_DEPS (setup-real.sh) and node")
class StandbyAgainstTheModule(unittest.TestCase):
    """The module run with standby delegates that are not consensus participants against the reference on the timeline."""

    def test_the_finalized_sequences_agree_for_standby_slots_at_three_sizes(self):
        from finality_ref import chains
        for n in (7, 13, 101):
            p = scaled(n)
            cs, expected = [], []
            for i in range(3):
                hs = [list(h) for h in chains.gen_headers(Rng(7000 + i), p, {"rounds": 10})]
                kinds = calibrate.standby_layout(Rng(calibrate.STANDBY_SEED_BASE + i), n, 2, 10)
                tl, pos = calibrate.place_on_timeline(hs, n, kinds)
                cs.append({"seats": n + 2, "threshold": p.threshold, "standby": 2, "headers": tl})
                expected.append(calibrate.ref_on_timeline(calibrate.ref_side({"seats": n, "threshold": p.threshold, "headers": hs})["fin"], pos, kinds))
            self.assertEqual(calibrate.lisk_fin(cs), expected, n)

    def test_the_standby_blocks_are_what_makes_the_difference(self):
        # the same timeline run without marking the two producers as standby: their blocks then vote and the lag shrinks
        from finality_ref import chains
        n = 13
        p = scaled(n)
        hs = [list(h) for h in chains.gen_headers(Rng(7002), p, {"rounds": 10})]
        kinds = calibrate.standby_layout(Rng(calibrate.STANDBY_SEED_BASE + 2), n, 2, 10)
        tl, pos = calibrate.place_on_timeline(hs, n, kinds)
        chain = {"seats": n + 2, "threshold": p.threshold, "headers": tl}
        voting = calibrate.lisk_fin([chain])[0]
        silent = calibrate.lisk_fin([dict(chain, standby=2)])[0]
        self.assertNotEqual(voting, silent)
        self.assertGreater(sum(voting), sum(silent))


PINNED = "bbd3fa449058b154f5133de3648521c5751a6db1a411ab0552a0a0df1b4f1b18"

if __name__ == "__main__":
    unittest.main()
