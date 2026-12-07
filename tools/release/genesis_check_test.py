#!/usr/bin/env python3
"""Tests of genesis_check.py. Every fixture is a small milestones.json written here; the cases change one value of
the first entry (the transaction formats, the transaction byte limit) or the shape of the file, and the later entries
are never judged by the tool (the loader guards those)."""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import genesis_check as G  # noqa: E402


def first(**changes):
    out = {"height": 1, "activeValidators": 53, "block.maxTransactions": 150, "block.maxPayload": 4194304,
           "block.maxTransactionBytes": 32768, "transaction.formats": [1], "finality.rulesFrom": True}
    out.update(changes)
    return out


def without(entry, *keys):
    return {k: v for k, v in entry.items() if k not in keys}


class Case(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.dir = self._dir.name

    def tearDown(self):
        self._dir.cleanup()

    def write(self, doc, name="milestones.json", raw=False):
        path = os.path.join(self.dir, name)
        with open(path, "w") as f:
            f.write(doc if raw else json.dumps(doc))
        return path

    def run_tool(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = G.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def refused(self, doc, *words, **kw):
        code, out, err = self.run_tool(self.write(doc, **kw))
        self.assertEqual(code, 2, (out, err))
        self.assertEqual(out, "")
        self.assertEqual(len(err.strip().splitlines()), 1, err)
        for w in words:
            self.assertIn(w, err)
        return err


class Accepts(Case):
    def test_default_rules_in_the_first_entry(self):
        code, out, err = self.run_tool(self.write({"milestones": [first()]}))
        self.assertEqual((code, err), (0, ""))
        self.assertIn("ok", out)
        self.assertEqual(len(out.strip().splitlines()), 1)

    def test_omitted_keys_are_the_defaults(self):
        e = without(first(), "block.maxTransactionBytes", "transaction.formats")
        code, out, err = self.run_tool(self.write({"milestones": [e]}))
        self.assertEqual(code, 0, err)
        self.assertIn("default", out)

    def test_a_lower_limit_is_accepted(self):
        self.assertEqual(self.run_tool(self.write({"milestones": [first(**{"block.maxTransactionBytes": 16384})]}))[0], 0)

    def test_the_limit_exactly_at_the_bound(self):
        self.assertEqual(self.run_tool(self.write({"milestones": [first(**{"block.maxTransactionBytes": 32768})]}))[0], 0)

    def test_later_entries_are_not_judged(self):
        later = {"height": 100, "transaction.formats": [1, 2], "block.maxTransactionBytes": 65536}
        self.assertEqual(self.run_tool(self.write({"milestones": [first(), later]}))[0], 0)

    def test_a_directory_with_milestones_json(self):
        self.write({"milestones": [first()]})
        self.assertEqual(self.run_tool(self.dir)[0], 0)


class Refuses(Case):
    def test_limit_above_the_bound(self):
        err = self.refused({"milestones": [first(**{"block.maxTransactionBytes": 32769})]},
                           "block.maxTransactionBytes", "32769", "32768")

    def test_limit_far_above_the_bound(self):
        self.refused({"milestones": [first(**{"block.maxTransactionBytes": 4194304})]}, "block.maxTransactionBytes")

    def test_formats_with_a_second_format(self):
        self.refused({"milestones": [first(**{"transaction.formats": [1, 2]})]}, "transaction.formats", "[1, 2]")

    def test_formats_without_the_first_format(self):
        self.refused({"milestones": [first(**{"transaction.formats": [2]})]}, "transaction.formats")

    def test_formats_empty(self):
        self.refused({"milestones": [first(**{"transaction.formats": []})]}, "transaction.formats")

    def test_formats_before_limit_when_both_break(self):
        self.refused({"milestones": [first(**{"transaction.formats": [1, 2], "block.maxTransactionBytes": 99999})]},
                     "transaction.formats")

    def test_limit_is_not_an_integer(self):
        for bad in ("32768", 32768.0, True, None, [32768]):
            with self.subTest(bad=bad):
                self.refused({"milestones": [first(**{"block.maxTransactionBytes": bad})]}, "block.maxTransactionBytes")

    def test_limit_is_zero_or_negative(self):
        for bad in (0, -1):
            with self.subTest(bad=bad):
                self.refused({"milestones": [first(**{"block.maxTransactionBytes": bad})]}, "block.maxTransactionBytes")

    def test_formats_hold_a_boolean_or_text(self):
        for bad in ([True], ["1"], 1, "1"):
            with self.subTest(bad=bad):
                self.refused({"milestones": [first(**{"transaction.formats": bad})]}, "transaction.formats")

    def test_no_first_entry(self):
        self.refused({"milestones": []}, "first milestone entry")

    def test_no_milestones_key(self):
        self.refused({"other": [first()]}, "milestones")

    def test_first_entry_is_not_an_object(self):
        self.refused({"milestones": [[1]]}, "first milestone entry")

    def test_a_bare_list_is_not_the_file(self):
        self.refused([first()], "milestones")

    def test_a_duplicate_key_is_refused(self):
        raw = ('{"milestones": [{"height": 1, "block.maxTransactionBytes": 99999, '
               '"block.maxTransactionBytes": 32768}]}')
        self.refused(raw, "duplicate", raw=True)

    def test_explicit_mode_wants_both_keys(self):
        e = without(first(), "block.maxTransactionBytes")
        code, out, err = self.run_tool("--explicit", self.write({"milestones": [e]}))
        self.assertEqual(code, 2)
        self.assertIn("block.maxTransactionBytes", err)
        e = without(first(), "transaction.formats")
        code, out, err = self.run_tool("--explicit", self.write({"milestones": [e]}))
        self.assertEqual(code, 2)
        self.assertIn("transaction.formats", err)
        self.assertEqual(self.run_tool("--explicit", self.write({"milestones": [first()]}))[0], 0)


class Unreadable(Case):
    def test_missing_file(self):
        code, out, err = self.run_tool(os.path.join(self.dir, "nope.json"))
        self.assertEqual((code, out), (1, ""))
        self.assertIn("nope.json", err)

    def test_directory_without_the_file(self):
        self.assertEqual(self.run_tool(self.dir)[0], 1)

    def test_not_json(self):
        code, out, err = self.run_tool(self.write("{not json", raw=True))
        self.assertEqual(code, 1)
        self.assertIn("not valid JSON", err)

    def test_usage(self):
        code, out, err = self.run_tool()
        self.assertEqual(code, 1)
        self.assertIn("usage", err)


class Command(Case):
    def test_exit_codes_through_the_script(self):
        script = os.path.join(HERE, "genesis_check.py")
        good = self.write({"milestones": [first()]}, "good.json")
        bad = self.write({"milestones": [first(**{"block.maxTransactionBytes": 32769})]}, "bad.json")
        run = lambda p: subprocess.run([sys.executable, "-I", "-B", script, p], capture_output=True, text=True)
        self.assertEqual(run(good).returncode, 0)
        r = run(bad)
        self.assertEqual(r.returncode, 2)
        self.assertIn("32769", r.stderr)


if __name__ == "__main__":
    unittest.main()
