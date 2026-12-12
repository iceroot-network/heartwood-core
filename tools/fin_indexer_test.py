#!/usr/bin/env python3
"""Tests of tools/fin_indexer.py. They start no devnet, no node and no real indexer: the node binary, the HTTP
answers and the clock are the gate launcher's test stand-in (tools/gate_devnet_test.py), and the only real
processes are `sleep` programs the tests start themselves and stop at once.

    python3 -W error -B tools/fin_indexer_test.py
"""

import contextlib
import io
import os
import shutil
import stat
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import fin_indexer as F  # noqa: E402
import gate_devnet as g  # noqa: E402
import gate_devnet_test as gt  # noqa: E402


def read_tree(directory):
    """Every file below `directory` with its bytes, by path from it."""
    found = {}
    for root, _, files in os.walk(directory):
        for name in files:
            path = os.path.join(root, name)
            with open(path, "rb") as handle:
                found[os.path.relpath(path, directory)] = handle.read()
    return found


class IndexerStep(unittest.TestCase):
    def setUp(self):
        self.assertNotEqual(os.environ.get("ID_DEVNET_GO"), "yes", "these tests must not run with ID_DEVNET_GO=yes")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fake = gt.Fake()
        self.addCleanup(self.fake.reap)
        self.env = gt.test_env(self.tmp.name)
        # the node binary: any executable file (the stand-in runs nothing)
        self.heartwood = os.path.join(self.tmp.name, "heartwood")
        with open(self.heartwood, "w", encoding="utf-8") as handle:
            handle.write("#!/bin/true\n")
        os.chmod(self.heartwood, 0o700)
        # a devnet the stand-in made, in a run directory of its own
        self.run_dir = os.path.join(self.tmp.name, "run")
        self.devnet = os.path.join(self.run_dir, "devnet")
        os.makedirs(os.path.join(self.run_dir, "home"), mode=0o700)  # the run's private home, as the launcher makes it
        self.prefix = self.env["GATE_PREFIX"]
        self.fake.run([self.heartwood, "devnet", "--dir", self.devnet, "init", "--address-prefix", self.prefix])

    def up(self, **kwargs):
        lines = []
        port = F.up(self.devnet, self.heartwood, system=self.fake, env=self.env, out=lines.append, **kwargs)
        return port, lines

    def state(self):
        return F.read_state(F.DevnetRun(self.devnet))

    def stop(self):
        state = self.state()
        if state:
            g.stop_recorded(state["process"], g.System())

    def test_up_builds_the_launchers_tree_starts_its_command_and_prints_the_address(self):
        self.addCleanup(self.stop)
        port, lines = self.up()
        self.assertEqual(lines, [f"indexer 127.0.0.1:{port}"])
        low, high = self.env["GATE_PORT_RANGE"].split("-")
        self.assertTrue(int(low) <= port <= int(high))
        # the tree is the one the launcher's own builder writes, file for file: the same call into a directory of its own
        other = os.path.join(self.tmp.name, "other")
        cfg = F.config_of(self.devnet, self.heartwood, *g.read_manifest(self.devnet), self.env)
        devnet = self.devnet

        class Reference(g.Run):
            """A run directory of its own that reads the same devnet."""

            @property
            def devnet(self):
                return devnet

        reference = Reference(other)
        os.makedirs(other)
        manifest, nodes = g.read_manifest(self.devnet)
        g.write_indexer_tree(cfg, reference, manifest, nodes, port)
        # (the node key is made by the node binary, which the stand-in only imitates, in both runs)
        ours = {k: v for k, v in read_tree(os.path.join(self.run_dir, "indexer")).items() if k != os.path.join("config", "node-key.json")}
        theirs = read_tree(os.path.join(other, "indexer"))
        self.assertEqual(ours, theirs)
        # the commands are the launcher's: the node key, then the indexer, on the indexer token and the devnet network
        self.assertEqual(self.fake.calls[-2], g.node_key_argv(cfg))
        self.assertEqual(self.fake.calls[-1], ["spawn", *g.indexer_argv(cfg)])
        self.assertEqual(cfg.prefix, self.prefix)
        # the record: private, the process alive, the address and the chain
        state = self.state()
        self.assertTrue(g.alive(state["process"]))
        self.assertEqual((state["port"], state["url"], state["genesis_hash"]), (port, f"http://127.0.0.1:{port}/api", gt.GENESIS))
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.run_dir, F.STATE_FILE)).st_mode), 0o600)

    def test_up_waits_for_the_indexer_to_reach_its_relay_and_stops_it_if_it_does_not(self):
        self.fake.indexer_sees_relay = False
        with self.assertRaises(g.GateError) as raised:
            self.up()
        self.assertIn("did not follow its relay", str(raised.exception))
        state = self.state()
        self.assertFalse(g.alive(state["process"]), "a failed start leaves no indexer running")

    def test_up_refuses_an_indexer_that_serves_another_chain(self):
        self.fake.genesis = "cd" * 32
        with self.assertRaises(g.GateError) as raised:
            self.up()
        self.assertIn("another chain", str(raised.exception))
        self.assertFalse(g.alive(self.state()["process"]))

    def test_up_refuses_a_halted_indexer(self):
        self.fake.indexer_state = "halted"
        with self.assertRaises(g.GateError) as raised:
            self.up()
        self.assertIn("halted", str(raised.exception))
        self.assertFalse(g.alive(self.state()["process"]))

    def test_a_port_can_be_named_and_a_port_in_use_is_refused_before_anything_is_written(self):
        import socket
        holder = socket.socket()
        self.addCleanup(holder.close)
        holder.bind(("127.0.0.1", 0))
        taken = holder.getsockname()[1]
        with self.assertRaises(g.GateError) as raised:
            self.up(port=taken)
        self.assertIn("is in use", str(raised.exception))
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "indexer")))
        # a free port is the one the tree and the answer use
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        free = probe.getsockname()[1]
        probe.close()
        self.addCleanup(self.stop)
        port, lines = self.up(port=free)
        self.assertEqual((port, lines), (free, [f"indexer 127.0.0.1:{free}"]))
        config = os.path.join(self.run_dir, "indexer", "config")
        served = gt.load(os.path.join(config, "app.json"))["indexer"]["plugins"][-1]
        self.assertEqual(served["options"]["server"]["http"]["port"], free)

    def test_a_second_up_is_refused_while_the_first_indexer_runs(self):
        self.addCleanup(self.stop)
        self.up()
        calls = len(self.fake.calls)
        with self.assertRaises(g.GateError) as raised:
            self.up()
        self.assertIn("is running", str(raised.exception))
        self.assertEqual(len(self.fake.calls), calls, "nothing was run")

    def test_an_indexer_tree_of_another_chain_is_not_reused(self):
        self.addCleanup(self.stop)
        self.up()
        F.down(self.devnet, system=self.fake, out=lambda line: None)
        key = os.path.join(self.run_dir, "indexer", "config", "node-key.json")
        store = os.path.join(self.run_dir, "indexer", "data", "chain.sqlite")
        g.write_private(key, "original identity")
        g.write_private(store, "indexed blocks")
        calls = len(self.fake.calls)
        self.up(port=self.state()["port"])
        self.assertEqual(len(self.fake.calls) - calls, 1, "only start the indexer")
        self.assertEqual(self.fake.calls[-1][0], "spawn")
        for path, expected in [(key, "original identity"), (store, "indexed blocks")]:
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(handle.read(), expected)
        F.down(self.devnet, system=self.fake, out=lambda line: None)
        # a devnet made again over the same directory (another chain): the old tree would be read by its indexer
        again = gt.Fake()
        self.addCleanup(again.reap)
        again.genesis = "cd" * 32
        shutil.rmtree(self.devnet)  # the test's own directory: what `init --force` replaces
        again.run([self.heartwood, "devnet", "--dir", self.devnet, "init", "--address-prefix", self.prefix])
        manifest, _ = g.read_manifest(self.devnet)
        self.assertEqual(manifest["genesisHash"], "cd" * 32)
        calls = len(again.calls)
        with self.assertRaises(g.GateError) as raised:
            F.up(self.devnet, self.heartwood, system=again, env=self.env, out=lambda line: None)
        self.assertIn("not this chain's indexer tree", str(raised.exception))
        self.assertEqual(len(again.calls), calls, "nothing was run")

    def test_an_indexer_address_another_process_holds_is_refused_before_anything_is_written(self):
        import socket
        holder = socket.socket()
        self.addCleanup(holder.close)
        holder.bind((f"{self.prefix}.9", g.P2P_PORT))
        with self.assertRaises(g.GateError) as raised:
            self.up()
        self.assertIn("is in use", str(raised.exception))
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "indexer")))
        self.assertEqual([c for c in self.fake.calls if c[:1] == ["spawn"]], [])

    def test_a_failure_to_write_the_record_stops_the_indexer_it_started(self):
        from unittest import mock
        real = F.write_state
        calls = []

        def write(run, state):
            calls.append(state)
            if state["process"] is not None:
                raise OSError("disk full")
            real(run, state)

        with mock.patch.object(F, "write_state", side_effect=write):
            with self.assertRaises(OSError):
                self.up()
        self.assertEqual(len(calls), 2, "the chain's record first, then the process's")
        self.assertEqual(len(self.fake.spawned), 1)
        started = self.fake.spawned[0]
        self.assertFalse(g.alive(g.record_process(started.pid)), "an indexer was left running with no record")

    def test_a_failed_start_before_the_process_leaves_a_record_that_lets_the_same_chain_try_again(self):
        self.addCleanup(self.stop)
        fake = self.fake
        real = fake.run

        def run(argv, env=None, timeout=300):
            if argv[1:3] == ["config", "node-key"] and fake.key_fails:
                fake.calls.append(list(argv))
                return 1, "no key"
            return real(argv, env=env, timeout=timeout)

        fake.key_fails = True
        fake.run = run
        with self.assertRaises(g.GateError) as raised:
            self.up()
        self.assertIn("node key could not be made", str(raised.exception))
        self.assertEqual(fake.spawned, [], "no process was started")
        # the tree was written, and the record names the chain it was written for: the same chain tries again
        self.assertTrue(os.path.isdir(os.path.join(self.run_dir, "indexer")))
        self.assertIsNone(self.state()["process"])
        self.assertEqual(self.state()["genesis_hash"], gt.GENESIS)
        lines = []
        self.assertEqual(F.status(self.devnet, system=fake, out=lines.append), 1)
        self.assertEqual(lines, ["no indexer was started for this run"])
        with self.assertRaises(g.GateError) as raised:
            F.down(self.devnet, system=fake, out=lambda line: None)
        self.assertIn("no indexer was started", str(raised.exception))
        fake.key_fails = False
        port, out = self.up()
        self.assertEqual(out, [f"indexer 127.0.0.1:{port}"])
        self.assertTrue(g.alive(self.state()["process"]))

    def test_a_failed_start_does_not_open_the_run_directory_to_another_chain(self):
        fake = self.fake
        real = fake.run

        def run(argv, env=None, timeout=300):
            if argv[1:3] == ["config", "node-key"]:
                return 1, "no key"
            return real(argv, env=env, timeout=timeout)

        fake.run = run
        with self.assertRaises(g.GateError):
            self.up()
        again = gt.Fake()
        self.addCleanup(again.reap)
        again.genesis = "cd" * 32
        shutil.rmtree(self.devnet)
        again.run([self.heartwood, "devnet", "--dir", self.devnet, "init", "--address-prefix", self.prefix])
        with self.assertRaises(g.GateError) as raised:
            F.up(self.devnet, self.heartwood, system=again, env=self.env, out=lambda line: None)
        self.assertIn("not this chain's indexer tree", str(raised.exception))

    def test_up_writes_only_into_a_run_directory_of_its_own(self):
        def refused(devnet):
            with self.assertRaises(g.GateError) as raised:
                F.up(devnet, self.heartwood, system=self.fake, env=self.env, out=lambda line: None)
            self.assertIn("run directory of its own", str(raised.exception))

        # a devnet directory in a directory that is not a run's (no private home beside it): the usual `--dir ~/devnet`
        other = os.path.join(self.tmp.name, "elsewhere")
        os.makedirs(other)
        shutil.copytree(self.devnet, os.path.join(other, "devnet"))
        with open(os.path.join(other, "notes.txt"), "w", encoding="utf-8") as handle:
            handle.write("a person's file")
        before = read_tree(other)
        refused(os.path.join(other, "devnet"))
        self.assertEqual(read_tree(other), before, "nothing was written beside the devnet")
        self.assertEqual(os.listdir(other).count("indexer") + os.listdir(other).count("logs"), 0)
        # a devnet directory under another name
        renamed = os.path.join(self.run_dir, "chain")
        shutil.copytree(self.devnet, renamed)
        refused(renamed)
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "indexer")))
        # the person's own home directory, even when it holds a `home` entry
        os.makedirs(os.path.join(other, "home"))
        previous = os.environ.get("HOME")
        os.environ["HOME"] = other
        self.addCleanup(lambda: os.environ.__setitem__("HOME", previous) if previous is not None else os.environ.pop("HOME", None))
        refused(os.path.join(other, "devnet"))
        # a run directory holding the evidence, the scripts and the pid files of a staged run is a run directory
        for name in ("evidence", "slotctl.py", "watchdog.pid"):
            path = os.path.join(self.run_dir, name)
            os.makedirs(path) if name == "evidence" else open(path, "w", encoding="utf-8").close()
        self.addCleanup(self.stop)
        self.up()

    def test_down_stops_the_recorded_process_and_nothing_else(self):
        self.up()
        bystander = self.fake.spawn(["sleep", "300"], {}, os.devnull)
        record = self.state()["process"]
        lines = []
        self.assertEqual(F.down(self.devnet, system=self.fake, out=lines.append), 0)
        self.assertFalse(g.alive(record))
        self.assertTrue(g.alive(g.record_process(bystander)), "another process was signalled")
        self.assertIn("stopped", lines[0])
        # a second down finds it already gone
        again = []
        F.down(self.devnet, system=self.fake, out=again.append)
        self.assertIn("not running", again[0])

    def test_down_and_status_without_a_start_say_so(self):
        with self.assertRaises(g.GateError) as raised:
            F.down(self.devnet, system=self.fake, out=lambda line: None)
        self.assertIn("no indexer was started", str(raised.exception))
        lines = []
        self.assertEqual(F.status(self.devnet, system=self.fake, out=lines.append), 1)
        self.assertEqual(lines, ["no indexer was started for this run"])

    def test_status_reports_the_indexer_while_it_runs(self):
        self.addCleanup(self.stop)
        port, _ = self.up()
        lines = []
        self.assertEqual(F.status(self.devnet, system=self.fake, out=lines.append), 0)
        self.assertIn(f"indexer 127.0.0.1:{port}: state following", lines[0])

    def test_nothing_is_written_when_the_inputs_are_refused(self):
        missing = os.path.join(self.tmp.name, "missing")
        for devnet, heartwood in ((missing, self.heartwood), (self.devnet, missing), (self.devnet, self.tmp.name)):
            with self.assertRaises(g.GateError):
                F.up(devnet, heartwood, system=self.fake, env=self.env, out=lambda line: None)
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "indexer")))
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, F.STATE_FILE)))
        plain = os.path.join(self.tmp.name, "plain")
        with open(plain, "w", encoding="utf-8") as handle:
            handle.write("not executable")
        os.chmod(plain, 0o600)
        with self.assertRaises(g.GateError) as raised:
            F.up(self.devnet, plain, system=self.fake, env=self.env, out=lambda line: None)
        self.assertIn("not an executable file", str(raised.exception))
        self.assertEqual([c for c in self.fake.calls if c[:1] == ["spawn"]], [])

    def test_a_devnet_that_devnet_init_did_not_make_is_refused(self):
        # node A must be at the .11 of its prefix, which `devnet init` gives it
        manifest, nodes = g.read_manifest(self.devnet)
        nodes[1]["address"] = "127.9.9.50"
        with self.assertRaises(g.GateError) as raised:
            F.config_of(self.devnet, self.heartwood, manifest, nodes, self.env)
        self.assertIn("not at the .11", str(raised.exception))

    def test_plan_prints_the_steps_and_starts_and_writes_nothing(self):
        before = read_tree(self.run_dir)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = F.main(["plan", self.devnet])
        self.assertEqual((code, err.getvalue()), (0, ""))
        self.assertIn("node A only", out.getvalue())
        self.assertIn("config node-key --token indexer --network devnet", out.getvalue())
        self.assertIn("indexer run --token indexer --network devnet", out.getvalue())
        self.assertEqual(read_tree(self.run_dir), before)
        self.assertEqual(self.fake.spawned, [])

    def test_the_command_line_names_a_missing_devnet(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = F.main(["down", os.path.join(self.tmp.name, "nowhere")])
        self.assertEqual((code, out.getvalue()), (2, ""))
        self.assertIn("no devnet.json", err.getvalue())

    def test_the_recipe_plan_names_this_program_and_it_is_the_launchers_builder_that_builds(self):
        # the recipe's plan prints the commands of this program, and this program has no builder of its own
        import fin_recipes as R
        recipe = R.load(os.path.join(R.RECIPE_DIR, "a1-devnet.json"))
        lines = "\n".join(R.plan_lines(recipe, {}))
        self.assertIn("tools/fin_indexer.py up $FIN_RUNS/a1-devnet/devnet --heartwood $FIN_HEARTWOOD", lines)
        self.assertIn("tools/fin_indexer.py down $FIN_RUNS/a1-devnet/devnet", lines)
        self.assertIs(F.g, g)
        with open(os.path.join(HERE, "fin_indexer.py"), encoding="utf-8") as handle:
            source = handle.read()
        self.assertNotIn("def write_indexer_tree", source)
        self.assertNotIn("copytree", source)


if __name__ == "__main__":
    unittest.main()
