"""Tests of the run recorder and of the run lists (no model checker is needed: the tools are stand-ins).

    python3 -m unittest discover -s tools/finality-model/quint -p 'test_*.py'

* the record of a stopped run: written by --record-stopped, refuses to overwrite, needs a reason;
* a run ended by SIGTERM sent to the runner: the tool's whole process group ends and a record with outcome
  "stopped" is written, with the reason from stop-reason.txt and the last length fully checked;
* a temporal run: the property is passed to the tool as --temporal, the tool's one question is answered, the
  record names the property;
* the run lists: unique ids, known outcomes, every model file present;
* the copies of the reference rules (`forgeSign`, `prefer`) in the follow-up models are the text of the originals;
* the wrappers repeat every state variable of their model in the step that does nothing;
* the committed sources carry no decision labels and no host name (public text).
"""
import glob
import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
RUNNER = os.path.join(HERE, "run_quint.py")


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


def read(path):
    with open(path) as f:
        return f.read()


def stand_ins(bin_dir, fifo, pidfile):
    """quint, apalache-mc and java as small shell scripts; `quint verify` reports one step, tells the test, then waits."""
    scripts = {
        "quint": '#!/bin/sh\nif [ "$1" = "--version" ]; then echo 0.0.0; exit 0; fi\n'
                 'echo "Step 1: picking a transition"\necho $$ > "%s"\necho started > "%s"\nexec sleep 300\n' % (pidfile, fifo),
        "apalache-mc": '#!/bin/sh\necho "stand-in"\necho 0.0.0\n',
        "java": '#!/bin/sh\necho \'openjdk version "0.0"\' >&2\n',
    }
    for name, text in scripts.items():
        p = os.path.join(bin_dir, name)
        write(p, text)
        os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)


class Recorder(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.runs = os.path.join(self.tmp.name, "runs")
        os.makedirs(self.runs)
        self.bin = os.path.join(self.tmp.name, "bin")
        os.makedirs(self.bin)
        self.fifo = os.path.join(self.tmp.name, "fifo")
        self.pidfile = os.path.join(self.tmp.name, "tool.pid")
        os.mkfifo(self.fifo)
        stand_ins(self.bin, self.fifo, self.pidfile)
        self.env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], FINALITY_RUNS_DIR=self.runs)

    def tearDown(self):
        self.tmp.cleanup()

    def record(self, rid):
        return json.loads(read(os.path.join(self.runs, rid, "record.json")))

    def test_record_stopped_fields_and_refusals(self):
        args = ["--record-stopped", "--id", "t-stopped", "--model", "m5", "--params", "N=4", "H=8", "--invariants", "inv8",
                "--steps", "8", "--expect", "pass"]
        r = subprocess.run([sys.executable, "-I", RUNNER] + args + ["--stop-reason", "too slow", "--stop-seconds", "240.4",
                           "--stop-checked", "3"], env=self.env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        rec = self.record("t-stopped")
        self.assertEqual(rec["outcome"], "stopped")
        self.assertFalse(rec["as_expected"])
        self.assertEqual((rec["stop_reason"], rec["seconds"], rec["checked_to_step"]), ("too slow", 240.4, 3))
        self.assertTrue(rec["record_written_after_the_run"])
        self.assertEqual(rec["params"]["MUT"], "none")
        again = subprocess.run([sys.executable, "-I", RUNNER] + args + ["--stop-reason", "x"], env=self.env, capture_output=True, text=True)
        self.assertNotEqual(again.returncode, 0)                      # an existing record is never replaced
        none = subprocess.run([sys.executable, "-I", RUNNER] + args[:2] + ["t-other"] + args[3:], env=self.env, capture_output=True, text=True)
        self.assertNotEqual(none.returncode, 0)                       # a reason is required
        self.assertFalse(os.path.exists(os.path.join(self.runs, "t-other", "record.json")))

    def test_sigterm_ends_the_tool_and_writes_a_stopped_record(self):
        os.makedirs(os.path.join(self.runs, "t-sig"))
        write(os.path.join(self.runs, "t-sig", "stop-reason.txt"), "ended by the test\nsecond line\n")
        signal.alarm(60)                                              # failsafe: the handshake below blocks
        try:
            p = subprocess.Popen([sys.executable, "-I", RUNNER, "--id", "t-sig", "--model", "m5", "--params", "N=4",
                                  "--invariants", "inv8", "--steps", "8", "--expect", "pass", "--timeout", "600"],
                                 env=self.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            with open(self.fifo) as f:                                # blocks until the stand-in tool has started
                self.assertEqual(f.read().strip(), "started")
            tool_pid = int(read(self.pidfile))
            p.send_signal(signal.SIGTERM)                             # to the runner, by the pid this test started
            out, _ = p.communicate(timeout=60)
        finally:
            signal.alarm(0)
        self.assertEqual(p.returncode, 1, out)                        # not as expected
        rec = self.record("t-sig")
        self.assertEqual(rec["outcome"], "stopped")
        self.assertEqual(rec["stop_reason"], "ended by the test")
        self.assertEqual(rec["stop_signal"], "SIGTERM")
        self.assertEqual(rec["checked_to_step"], 1)
        self.assertFalse(rec["as_expected"])
        self.assertFalse(os.path.exists("/proc/%d" % tool_pid), "the tool must be gone")


class Temporal(unittest.TestCase):
    def test_temporal_property_and_prompt(self):
        with tempfile.TemporaryDirectory() as tmp:
            runs, bindir = os.path.join(tmp, "runs"), os.path.join(tmp, "bin")
            os.makedirs(runs)
            os.makedirs(bindir)
            args_file, answer_file = os.path.join(tmp, "args"), os.path.join(tmp, "answer")
            stand_ins(bindir, os.path.join(tmp, "unused"), os.path.join(tmp, "unused"))
            q = os.path.join(bindir, "quint")
            write(q, '#!/bin/sh\nif [ "$1" = "--version" ]; then echo 0.0.0; exit 0; fi\n'
                     'echo "$@" > "%s"\nread ans\necho "$ans" > "%s"\necho "[ok] No violation found (1ms)."\n' % (args_file, answer_file))
            env = dict(os.environ, PATH=bindir + os.pathsep + os.environ["PATH"], FINALITY_RUNS_DIR=runs)
            r = subprocess.run([sys.executable, "-I", RUNNER, "--id", "t-temporal", "--model", "m5", "--params", "N=4",
                                "--temporal", "lv6", "--steps", "3", "--expect", "pass"], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            rec = json.loads(read(os.path.join(runs, "t-temporal", "record.json")))
            self.assertEqual((rec["outcome"], rec["temporal"], rec["invariants"]), ("pass", "lv6", []))
            args = read(args_file).split()
            self.assertIn("--temporal", args)
            self.assertEqual(args[args.index("--temporal") + 1], "lv6")
            self.assertNotIn("--invariants", args)
            self.assertEqual(read(answer_file).strip(), "y")
            none = subprocess.run([sys.executable, "-I", RUNNER, "--id", "t-none", "--model", "m5", "--steps", "3", "--expect", "pass"],
                                  env=env, capture_output=True, text=True)
            self.assertNotEqual(none.returncode, 0)                   # a property or an invariant is required


class Hashes(unittest.TestCase):
    def test_record_hashes_every_imported_file(self):
        sys.path.insert(0, HERE)
        import run_quint
        # a wrapper pins the file that holds the rules, and that file pins the tally
        self.assertEqual(run_quint.model_files("m5r_f"), ["m5r.qnt", "m5r_f.qnt", "tally.qnt"])
        self.assertEqual(run_quint.model_files("m4hn_t"), ["m4hn.qnt", "m4hn_t.qnt"])
        self.assertEqual(run_quint.model_files("m4t"), ["m4.qnt", "m4t.qnt"])
        self.assertEqual(run_quint.model_files("m1x"), ["m1x.qnt", "tally.qnt"])
        with tempfile.TemporaryDirectory() as tmp:               # a chain of three files, and a cycle-free repeat
            write(os.path.join(tmp, "a.qnt"), 'module a {\n  import b(X = 1).* from "./b"\n  import c as k from "./c"\n}\n')
            write(os.path.join(tmp, "b.qnt"), 'module b {\n  import c(Y = 2).* from "./c"\n}\n')
            write(os.path.join(tmp, "c.qnt"), 'module c {\n}\n')
            self.assertEqual(run_quint.model_files("a", tmp), ["a.qnt", "b.qnt", "c.qnt"])

    def test_every_model_file_of_a_run_list_resolves(self):
        sys.path.insert(0, HERE)
        import run_quint
        import queue_b
        import queue_f
        for kind, rows in list(queue_b.EXTRA.values()) + list(queue_f.EXTRA.values()):
            for row in rows:
                for f in run_quint.model_files(row[1]):
                    self.assertTrue(os.path.exists(os.path.join(HERE, f)), (row[0], f))


class Lists(unittest.TestCase):
    def test_run_lists(self):
        sys.path.insert(0, HERE)
        import queue_b
        import queue_f
        ids = []
        for kind, rows in list(queue_b.EXTRA.values()) + list(queue_f.EXTRA.values()):
            for row in rows:
                ids.append(row[0])
                self.assertTrue(os.path.exists(os.path.join(HERE, row[1] + ".qnt")), row[0])
                self.assertIn(row[7] if kind == "apalache" else row[8], ("pass", "violation"), row[0])
        self.assertEqual(len(ids), len(set(ids)), "run ids are unique")

    def test_checked_names_are_defined(self):
        """Every invariant or temporal property a follow-up row checks is defined in its model or a file it imports."""
        sys.path.insert(0, HERE)
        import run_quint
        import queue_f
        for kind, rows in queue_f.EXTRA.values():
            for row in rows:
                text = "".join(read(os.path.join(HERE, f)) for f in run_quint.model_files(row[1]))
                names = row[4].split()
                if names[0].startswith(("temporal:", "tlc:")):
                    names = [names[0].split(":", 1)[1]]
                for n in names:
                    self.assertTrue(re.search(r"(?m)^\s*(?:pure\s+)?(?:val|def|temporal)\s+%s\b" % re.escape(n), text), (row[0], n))

    def test_return_entry_runs_the_production_rules(self):
        """The return entry of the response model builds its tally with forgeSign and applyBlock, not with literals."""
        text = read(os.path.join(HERE, "m5r.qnt"))
        body = text[text.index("action startRet"):text.index("action init:")]
        self.assertIn("forgeSign(", body)
        self.assertIn("applyBlock(", body)
        for name in ("initRet", "initRetSmall", "initRetShapes"):
            self.assertRegex(text, r"action %s: bool = \{[^}]*startRet\(" % name, name)
        self.assertRegex(text, r"action init: bool = if \(REC\) initRec else initRet")
        self.assertRegex(text, r"action initSmall: bool = if \(REC\) initSmallRec else initRetSmall")
        self.assertRegex(text, r"action initShapes: bool = if \(REC\) initShapesRec else initRetShapes")

    def test_expiry_model_starts_at_the_anchor(self):
        """The expiry scenario starts from the tally's initial state with no signing record, and ends its first phase by a block."""
        text = read(os.path.join(HERE, "m1x.qnt"))
        init = text[text.index("action init"):text.index("action produce")]
        self.assertIn("core' = initCore", init)
        self.assertIn("recP' = 0.to(N - 1).mapBy(v => false)", init)
        self.assertNotIn("pv: ", init)
        self.assertIn("toStall = phase == 1 and ap.c.exp >= E", text)

    def test_m4_wrapper_repeats_every_variable(self):
        model = read(os.path.join(HERE, "m4.qnt"))
        wrapper = read(os.path.join(HERE, "m4t.qnt"))
        idle = wrapper[wrapper.index("action idle"):wrapper.index("action step")]
        names = re.findall(r"^  var (\w+):", model, re.M)
        self.assertGreater(len(names), 30)
        for v in names:
            self.assertIn("b::%s' = b::%s," % (v, v), idle, v)

    def test_sources_are_public_text(self):
        bad = re.compile(r"\bD\d{2}\b")
        for f in glob.glob(os.path.join(HERE, "*.py")) + glob.glob(os.path.join(HERE, "*.qnt")):
            if os.path.basename(f) == os.path.basename(__file__):
                continue
            for n, line in enumerate(read(f).splitlines(), 1):
                self.assertIsNone(bad.search(line), "%s:%d" % (os.path.basename(f), n))

    def test_copied_rules_equal_the_originals(self):
        def block(path, name):
            text = read(os.path.join(HERE, path))
            i = text.index("pure def %s(" % name)
            j = text.index("\n\n", i)
            return "\n".join(l for l in text[i:j].splitlines() if not l.strip().startswith("//"))
        self.assertEqual(block("m5.qnt", "forgeSign"), block("m5r.qnt", "forgeSign"))
        self.assertEqual(block("m5.qnt", "forgeSign"), block("m1x.qnt", "forgeSign"))
        self.assertEqual(block("m4h.qnt", "prefer"), block("m4hn.qnt", "prefer"))
        self.assertEqual(block("m4.qnt", "prefer"), block("m4hn.qnt", "prefer"))

    def test_temporal_wrappers_stutter_on_every_variable(self):
        for model, wrapper in (("m4hn", "m4hn_t"),):
            names = re.findall(r"^  var (\w+):", read(os.path.join(HERE, model + ".qnt")), re.M)
            text = read(os.path.join(HERE, wrapper + ".qnt"))
            line = [l for l in text.splitlines() if l.startswith("    all { b::") and "last' = 0 }" in l][0]
            for v in names:
                self.assertIn("b::%s' = b::%s," % (v, v), line, (wrapper, v))


class Lv3Lists(unittest.TestCase):
    def test_lv3_run_lists(self):
        """The LV-3 runs: unique ids (also against the other lists), the model files resolve, every checked name is a
        temporal property of the wrapper, the wrapper stutters on the whole state, and every row names a known outcome."""
        sys.path.insert(0, HERE)
        import run_quint
        import queue_b
        import queue_f
        import queue_g
        ids = [r[0] for kind, rows in list(queue_b.EXTRA.values()) + list(queue_f.EXTRA.values()) for r in rows]
        text = "".join(read(os.path.join(HERE, f)) for f in run_quint.model_files("lv3t"))
        self.assertEqual(run_quint.model_files("lv3t"), ["lv3.qnt", "lv3t.qnt"])
        for kind, rows in queue_g.EXTRA.values():
            for row in rows:
                self.assertNotIn(row[0], ids)
                ids.append(row[0])
                self.assertTrue(row[4].startswith("tlc:"), row[0])
                self.assertRegex(text, r"(?m)^\s*temporal\s+%s\b" % re.escape(row[4][4:]))
                self.assertIn(row[7], ("pass", "violation"), row[0])
                self.assertIn(row[3], ("none", "demote_with_child", "no_demotion"), row[0])
        self.assertEqual(len(ids), len(set(ids)))
        model = read(os.path.join(HERE, "lv3.qnt"))
        wrapper = read(os.path.join(HERE, "lv3t.qnt"))
        self.assertEqual(re.findall(r"^  var (\w+):", model, re.M), ["s"])
        self.assertIn("action idle: bool = b::s' = b::s", wrapper)
        for c in re.findall(r"^  const (\w+):", model, re.M):
            self.assertRegex(wrapper, r"%s = %s\b" % (c, c))


if __name__ == "__main__":
    unittest.main()
