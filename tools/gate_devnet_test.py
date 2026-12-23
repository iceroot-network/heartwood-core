#!/usr/bin/env python3
"""Tests of tools/gate_devnet.py. They start no devnet, no node, no indexer and no endpoint.

The command-line tests run the script itself (plan, and the refusals). The orchestration tests call
the launcher's own methods with a stand-in for the node binary, the HTTP answers and the clock; the
only real processes are `sleep` programs the tests start themselves. ID_DEVNET_GO is never set here.

    python3 -B tools/gate_devnet_test.py
"""

import contextlib
import hashlib
import io
import json
import os
import random
import re
import shlex
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gate_devnet as g  # noqa: E402

SCRIPT = os.path.join(HERE, "gate_devnet.py")
GENESIS = "ab" * 32
CHAIN_ID = 4242


REPO = os.path.dirname(HERE)
INDEXER_ROUTES_SOURCE = os.path.join(REPO, "packages", "indexer", "src", "routes", "mod.rs")


def indexer_routes():
    """The paths the indexer serves under its base path, read from the table in its own source.

    The table declares network-scoped requests with `post!` and `paged!`. The stream uses GET.
    Nothing here is a guess of the launcher's: if the source changes, this changes with it."""
    text = read(INDEXER_ROUTES_SOURCE)
    table = text[text.index("pub const ROUTES"):text.index("pub const RELAY_ONLY")]
    paths = re.findall(r'(?:post|paged)!\(\s*"(/[a-z0-9/_-]+)"', table)
    assert len(paths) >= 15 and "/indexer/status" in paths, paths
    return set(paths)


def read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def load(path):
    return json.loads(read(path))


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def script(args, env):
    """Run the script with exactly `env` (plus PATH); the exit code and its two outputs."""
    base = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    base.update(env)
    done = subprocess.run([sys.executable, "-B", SCRIPT, *args], env=base, capture_output=True, text=True, check=False)
    return done.returncode, done.stdout, done.stderr


class FakeIndexer:
    """A real HTTP server on loopback that answers as the indexer's server does: POST under /api, only the routes of its
    table (read from its source), the content type and the network identifier checked, a 404 on any other path."""

    def __init__(self, chain_id=CHAIN_ID, genesis=GENESIS):
        import http.server
        import threading

        outer = self
        self.requests = []
        self.answer = {
            "chain_id": chain_id, "genesis_hash": genesis, "ceremony_id": "ef" * 32,
            "indexed_block_identifier": {"index": 7, "hash": "cd" * 32}, "state": "following",
            "relay": {"tip_index": 8, "synced": True}, "software_version": "0.1.0",
        }

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, status, body):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}")
                outer.requests.append((self.path, self.headers.get("Content-Type"), body))
                route = self.path[len("/api"):] if self.path.startswith("/api/") else None
                if route is None or route not in indexer_routes():
                    return self.reply(404, {"code": 404, "message": "Route not found", "retriable": False})
                if self.headers.get("Content-Type") != "application/json":
                    return self.reply(415, {"code": 415})
                if body != {"network_identifier": {"blockchain": "iceroot", "network": "iceroot-devnet"}}:
                    return self.reply(400, {"code": 400})
                self.reply(200, outer.answer)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/api"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Quiet:
    """An output that keeps what is said."""

    def __init__(self):
        self.text = ""

    def write(self, chunk):
        self.text += chunk

    def flush(self):
        pass


FAKE_FUNDERS = ["tice1fundera", "tice1funderb", "tice1funderc"]


def fixture_name(number):
    """The name of fixture validator `number`, from the public seed fixture."""
    return g.fixture_validator_name(number)


def fake_validator_address(name):
    return "tice1" + name


class Fake(g.System):
    """A stand-in for the system: a clock that jumps, canned HTTP answers, recorded commands."""

    def __init__(self, epoch_delay=120, chain_id=CHAIN_ID, genesis=GENESIS):
        self.t = time.time()
        self.epoch = self.t + epoch_delay
        self.chain_id, self.genesis = chain_id, genesis
        self.calls = []
        self.spawned = []
        self.bad = []
        self.foreign = set()
        self.fail_posts = False
        self.fail_hosts = set()
        self.tip_override = None
        self.fail_forger_stop = False
        self.indexer_state = "following"
        self.indexer_sees_relay = True
        self.indexer_port = None
        self.endpoint_asked = []
        self.ignore_donation_flag = False  # a node binary that does not take the flag: the default recipients
        self.donate_to_funder = None  # a funder (0, 1 or 2) put among the recipients

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds
        time.sleep(min(seconds, 0.003))

    def tip(self):
        if self.tip_override is not None:
            return self.tip_override
        return max(1, int((self.t - self.epoch) // 8) + 1)

    def post(self, url, body, timeout=4.0, headers=None):
        if self.fail_posts or any(host in url for host in self.fail_hosts):
            raise g.GateError(f"{url}: refused")
        if self.indexer_port and f"://127.0.0.1:{self.indexer_port}/" in url:
            return self.indexer_post(url, body)
        if "://127.0.0.1:" in url:  # the endpoint stand-in: a relay's routes behind a token
            self.endpoint_asked.append(dict(headers or {}))
            if not (headers or {}).get("Authorization", "").startswith("Bearer "):
                raise g.GateError(f"{url}: HTTP 401")
        if url.endswith("/network/list"):
            return {"network_identifiers": [{"blockchain": "iceroot", "network": "iceroot-devnet"}]}
        assert url.endswith("/network/status"), url
        assert "network_identifier" in body
        return {
            "current_block_identifier": {"index": max(self.tip(), 1), "hash": "cd" * 32},
            "genesis_block_identifier": {"index": 1, "hash": self.genesis},
            "sync_status": {"synced": True},
            "metadata": {"chain_id": self.chain_id},
        }

    def indexer_post(self, url, body):
        """The indexer answers on its own routes only (the table in its source), and 404 on any other path."""
        route = url[url.index("/api") + 4:]
        if route not in indexer_routes():
            raise g.GateError(f"{url}: HTTP 404")
        assert route == "/indexer/status", route
        assert body == {"network_identifier": {"blockchain": "iceroot", "network": "iceroot-devnet"}}, body
        answer = {
            "chain_id": self.chain_id, "genesis_hash": self.genesis, "ceremony_id": "ef" * 32,
            "indexed_block_identifier": {"index": max(self.tip() - 1, 1), "hash": "cd" * 32},
            "state": self.indexer_state, "software_version": "0.1.0",
        }
        if self.indexer_sees_relay:
            answer["relay"] = {"tip_index": max(self.tip(), 1), "synced": True}
        return answer

    def run(self, argv, env=None, timeout=300):
        self.calls.append(list(argv))
        words = argv[1:]
        if self.fail_forger_stop and words[-2:] == ["--role", "forger"]:
            return 1, "no such role"
        if words[:1] == ["devnet"]:
            root = words[words.index("--dir") + 1]
            rest = words[words.index("--dir") + 2 :]
            if rest[0] == "init":
                prefix = rest[rest.index("--address-prefix") + 1]
                milestones = self.milestones_text(rest)
                nodes = []
                for k in range(1, g.NODES + 1):
                    nodes.append({"node": k, "address": f"{prefix}.{10 + k}", "nodeId": f"{k:02x}" * 32})
                    crypto = os.path.join(root, f"node{k}", "config", "crypto")
                    os.makedirs(crypto)
                    for name in ("network.json", "milestones.json", "genesisBlock.json", "exceptions.json"):
                        with open(os.path.join(crypto, name), "w", encoding="utf-8") as handle:
                            handle.write(milestones if name == "milestones.json" else "{}")
                self.write_genesis_dir(root, milestones)
                manifest = {"epoch": g.utc(self.epoch), "genesisHash": self.genesis, "nodes": nodes}
                with open(os.path.join(root, "devnet.json"), "w", encoding="utf-8") as handle:
                    json.dump(manifest, handle)
        if words[:2] == ["config", "node-key"]:
            app = load(os.path.join(env["HEARTWOOD_PATH_CONFIG"], "app.json"))
            served = [e for e in app["indexer"]["plugins"] if e["package"] == "heartwood-indexer"][0]
            self.indexer_port = served["options"]["server"]["http"]["port"]
            path = os.path.join(env["HEARTWOOD_PATH_CONFIG"], "node-key.json")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("{}")
            os.chmod(path, 0o600)
        return 0, ""

    def milestones_text(self, init_words):
        """The milestones file the generator writes: the donations go where `--donation-validators` says (or, as the
        default development chain does, to the plain accounts 1 and 2), unless the stand-in is told to ignore the flag."""
        if "--donation-validators" in init_words and not self.ignore_donation_flag:
            pair = [int(n) for n in init_words[init_words.index("--donation-validators") + 1].split(",")]
            recipients = [fake_validator_address(g_name) for g_name in (fixture_name(n) for n in pair)]
        else:
            recipients = [FAKE_FUNDERS[1], FAKE_FUNDERS[2]]
        if self.donate_to_funder is not None:
            recipients = [FAKE_FUNDERS[self.donate_to_funder], recipients[0]]
        entry = {"height": 1, "donations": [{"address": a, "basisPoints": 500} for a in sorted(recipients)]}
        return json.dumps({"milestones": [entry]}, indent=4) + "\n"

    def write_genesis_dir(self, root, milestones):
        crypto = os.path.join(root, "genesis", "crypto")
        os.makedirs(crypto)
        with open(os.path.join(crypto, "milestones.json"), "w", encoding="utf-8") as handle:
            handle.write(milestones)
        names = [fixture_name(n) for n in range(53)]
        wallets = {"warning": "DEVNET ONLY",
                   "accounts": [{"index": i, "address": a} for i, a in enumerate(FAKE_FUNDERS)],
                   "validators": [{"name": n, "address": fake_validator_address(n)} for n in names]}
        with open(os.path.join(root, "genesis", "wallets.json"), "w", encoding="utf-8") as handle:
            json.dump(wallets, handle)

    def spawn(self, argv, env, log_path):
        self.calls.append(["spawn", *argv])
        process = subprocess.Popen(["sleep", "300"], start_new_session=True, stdout=subprocess.DEVNULL)  # noqa: S603,S607
        self.spawned.append(process)
        return process.pid

    def listeners(self, ports):
        return list(self.bad)

    def foreign_listeners(self):
        return set(self.foreign)

    def reap(self):
        for process in self.spawned:
            if process.poll() is None:
                process.kill()
            process.wait()


def alive_record(record):
    return g.alive(record)


def test_env(directory, **extra):
    prefix = f"127.{random.randint(60, 120)}.{random.randint(1, 250)}"
    env = {
        "GATE_RUNS": os.path.join(directory, "runs"), "GATE_HEARTWOOD": "/bin/true", "GATE_PREFIX": prefix,
        "GATE_PORT_RANGE": f"{random.randint(40000, 60000)}-{random.randint(60001, 60400)}",
    }
    env.update(extra)
    return env


class Cli(unittest.TestCase):
    def setUp(self):
        self.assertNotEqual(os.environ.get("ID_DEVNET_GO"), "yes", "these tests must not run with ID_DEVNET_GO=yes")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = test_env(self.tmp.name)

    def runs_untouched(self):
        self.assertFalse(os.path.exists(self.env["GATE_RUNS"]), "the command wrote a run directory")

    def test_the_plan_prints_every_command_and_starts_and_writes_nothing(self):
        self.env["GATE_ENDPOINT_CMD"] = "off"
        code, out, err = script(["plan"], self.env)
        self.assertEqual(code, 0, err)
        cfg = g.Config(self.env)
        for needle in (
            shlex.join(g.init_argv(cfg, "RUN/devnet")),
            shlex.join(g.devnet_argv(cfg, "RUN/devnet", ["start"])),
            shlex.join(g.node_key_argv(cfg)),
            shlex.join(g.indexer_argv(cfg)),
            "stop --role forger",
            "endpoint: NOT STARTED",
            "0600",
            "5 nodes, 53 validators, 2 rounds, the forgers stop at height 106",
        ):
            self.assertIn(needle, out)
        self.assertIn("--validators 5 --relays 0", out)
        self.runs_untouched()

    def test_the_plan_names_the_endpoint_command_when_one_is_configured(self):
        self.env["GATE_ENDPOINT_CMD"] = "front --listen {host}:{port} --relays {relays} --indexer {indexer} --token-file {token_file}"
        code, out, err = script(["plan"], self.env)
        self.assertEqual(code, 0, err)
        self.assertIn("front --listen 127.0.0.1:", out)
        self.assertIn("--token-file RUN/endpoint.token", out)
        self.assertNotIn("NOT STARTED", out)

    def test_a_placeholder_the_endpoint_slot_does_not_know_is_refused(self):
        self.env["GATE_ENDPOINT_CMD"] = "front {secret}"
        code, _, err = script(["plan"], self.env)
        self.assertEqual(code, 2)
        self.assertIn("placeholder", err)

    def test_a_non_loopback_bind_or_prefix_is_refused(self):
        for name, value in (
            ("GATE_BIND", "0.0.0.0"), ("GATE_BIND", "10.0.0.5"), ("GATE_BIND", "::"), ("GATE_BIND", "127.0.0.2"),
            ("GATE_BIND", "example.test"), ("GATE_PREFIX", "10.1.2"), ("GATE_PREFIX", "192.168.0"), ("GATE_PREFIX", "127.0"),
        ):
            for command in ("plan", "up"):
                env = dict(self.env, ID_DEVNET_GO="no", **{name: value})
                code, _, err = script([command], env)
                self.assertEqual(code, 2, (name, value, command))
                self.assertRegex(err, "loopback|127.0.0.1|prefix|not an address", (name, value))
        self.runs_untouched()

    def test_up_is_refused_without_the_go_variable(self):
        for go in (None, "", "no", "YES", "1", "true"):
            env = dict(self.env)
            if go is not None:
                env["ID_DEVNET_GO"] = go
            code, _, err = script(["up"], env)
            self.assertEqual(code, 2, go)
            self.assertIn("ID_DEVNET_GO=yes", err)
        self.runs_untouched()

    def test_more_than_two_rounds_is_refused_and_no_exception_is_named(self):
        for rounds in ("3", "5", "50", "-1", "0", "two"):
            for command in ("plan", "up"):
                code, _, err = script([command], dict(self.env, GATE_ROUNDS=rounds))
                self.assertEqual(code, 2, (rounds, command))
                self.assertRegex(err, "GATE_ROUNDS")
                self.assertNotIn("exception", err.lower())
        self.runs_untouched()
        code, out, err = script(["plan"], dict(self.env, GATE_ROUNDS="1"))
        self.assertEqual(code, 0, err)
        self.assertIn("1 rounds, the forgers stop at height 53", out)

    def test_status_env_and_down_without_a_run_say_so(self):
        for command in ("status", "env", "down"):
            code, _, err = script([command], self.env)
            self.assertEqual(code, 2)
            self.assertIn("no run at", err)

    def test_digits_that_are_not_ascii_are_a_refusal_not_a_traceback(self):
        for name, value in (("GATE_PREFIX", "\u0661\u0662\u0667.0.0"), ("GATE_PORT_RANGE", "\u0662\u0668\u0666\u0667\u0660-\u0662\u0668\u0666\u0669\u0669")):
            code, _, err = script(["plan"], dict(self.env, **{name: value}))
            self.assertEqual(code, 2, name)
            self.assertNotIn("Traceback", err)
            self.assertIn(name, err)

    def test_the_forward_line_is_quoted_for_a_shell(self):
        code, out, err = script(["forward"], dict(self.env, GATE_SSH_TARGET="ops@host test"))
        self.assertEqual(code, 0, err)
        words = shlex.split([l for l in out.splitlines() if l.startswith("ssh ")][0])
        self.assertEqual(words[-1], "ops@host test")

    def test_a_run_name_is_a_plain_name(self):
        for name in ("../x", "a/b", "current", "-x", "", " a", "a" * 65, "n\u00e4me"):
            if name == "":
                continue
            code, _, err = script(["plan"], dict(self.env, GATE_RUN_NAME=name))
            self.assertEqual(code, 2, name)
            self.assertIn("GATE_RUN_NAME", err)
        code, _, err = script(["plan"], dict(self.env, GATE_RUN_NAME="gate-20261107T0900Z"))
        self.assertEqual(code, 0, err)

    def test_the_forward_line_is_printed_and_nothing_is_run(self):
        code, out, err = script(["forward"], dict(self.env, GATE_SSH_TARGET="ops@host.test", GATE_PREFIX="127.0.0"))
        self.assertEqual(code, 0, err)
        line = [l for l in out.splitlines() if l.startswith("ssh ")][0]
        self.assertIn("-L 127.0.0.1:39001:127.0.0.11:27669", line)
        self.assertIn("-L 127.0.0.1:39005:127.0.0.15:27669", line)
        self.assertIn("-L 127.0.0.1:39010:127.0.0.1:INDEXER_PORT", line)
        self.assertTrue(line.endswith("ops@host.test"))
        self.assertIn("ExitOnForwardFailure=yes", line)
        self.assertIn("runs nothing", out)
        self.runs_untouched()


class Units(unittest.TestCase):
    def test_listeners_that_are_not_on_loopback_are_found_in_the_socket_table(self):
        head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        row = "   0: {a}:{p} 00000000:0000 {st} 00000000:00000000 00:00000000 00000000  1000        0 1 1 0 0 0\n"
        # 127.0.0.11:27669 (0100000B... little endian 0B00007F), 0.0.0.0:27669, a listener on another port
        text = head + row.format(a="0B00007F", p="6C15", st="0A") + row.format(a="00000000", p="6C15", st="0A")
        text += row.format(a="00000000", p="1F90", st="0A") + row.format(a="0100A8C0", p="6C15", st="01")
        self.assertEqual(g.parse_listeners(text, {27669}), [("0.0.0.0", 27669)])
        text6 = head + row.format(a="00000000000000000000000001000000", p="6C15", st="0A")
        self.assertEqual(g.parse_listeners(text6, {27669}), [])
        text6 = head + row.format(a="00000000000000000000000000000000", p="6C15", st="0A")
        self.assertEqual(g.parse_listeners(text6, {27669}), [("::", 27669)])
        self.assertEqual(g.parse_listeners(text, None), [("0.0.0.0", 27669), ("0.0.0.0", 8080)])

    def test_a_recorded_process_is_stopped_and_an_unrelated_one_is_left_alone(self):
        mine = subprocess.Popen(["sleep", "300"], start_new_session=True)  # noqa: S603,S607
        other = subprocess.Popen(["sleep", "300"], start_new_session=True)  # noqa: S603,S607
        self.addCleanup(lambda: [p.kill() or p.wait() for p in (mine, other) if p.poll() is None])
        record = g.record_process(mine.pid)
        self.assertTrue(g.alive(record))
        result = g.stop_recorded(record, g.System())
        self.assertIn(result, ("stopped", "killed"))
        mine.wait(timeout=5)
        self.assertIsNone(other.poll(), "a process that was not recorded was signalled")
        self.assertEqual(g.stop_recorded(record, g.System()), "not running")

    def test_a_pid_with_another_start_time_is_never_signalled(self):
        victim = subprocess.Popen(["sleep", "300"], start_new_session=True)  # noqa: S603,S607
        self.addCleanup(lambda: victim.poll() is not None or (victim.kill(), victim.wait()))
        stale = {"pid": victim.pid, "start": "1"}
        self.assertFalse(g.alive(stale))
        self.assertEqual(g.stop_recorded(stale, g.System()), "not running")
        self.assertIsNone(victim.poll())

    def test_a_pid_recorded_in_an_earlier_boot_is_never_signalled(self):
        victim = subprocess.Popen(["sleep", "300"], start_new_session=True)  # noqa: S603,S607
        self.addCleanup(lambda: victim.poll() is not None or (victim.kill(), victim.wait()))
        record = g.record_process(victim.pid)
        self.assertEqual(record["boot"], g.boot_id())
        self.assertEqual(record["comm"], "sleep")
        self.assertTrue(g.alive(record))
        old_boot = dict(record, boot="00000000-0000-0000-0000-000000000000")  # the same PID and start time
        self.assertFalse(g.alive(old_boot))
        self.assertEqual(g.stop_recorded(old_boot, g.System()), "not running")
        self.assertIsNone(victim.poll())

    def test_the_signal_goes_to_the_process_the_check_saw(self):
        mine = subprocess.Popen(["sleep", "300"], start_new_session=True)  # noqa: S603,S607
        self.addCleanup(lambda: mine.poll() is not None or (mine.kill(), mine.wait()))
        record = g.record_process(mine.pid)
        with mock.patch.object(os, "kill", side_effect=AssertionError("a plain kill by PID was used")):
            self.assertIn(g.stop_recorded(record, g.System()), ("stopped", "killed"))
        mine.wait(timeout=5)
        with self.assertRaises(ProcessLookupError):
            g.send_signal(record, signal.SIGTERM)  # gone: nothing is signalled

    def test_the_indexer_tree_holds_the_profile_the_one_peer_and_private_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = g.Config({"GATE_RUNS": tmp, "GATE_PREFIX": "127.5.6"})
            run = g.Run(os.path.join(tmp, "r"))
            fake = Fake()
            os.makedirs(run.dir)
            fake.run([cfg.heartwood, "devnet", "--dir", run.devnet, "init", "--address-prefix", cfg.prefix])
            manifest, nodes = g.read_manifest(run.devnet)
            g.write_indexer_tree(cfg, run, manifest, nodes, 28675)
            config = os.path.join(run.indexer_dir, "config")
            app = load(os.path.join(config, "app.json"))
            self.assertEqual(app["indexer"]["plugins"][-1], {"package": "heartwood-indexer", "options": {"server": {"http": {"host": "127.0.0.1", "port": 28675}}}})
            peers = load(os.path.join(config, "peers.json"))["list"]
            self.assertEqual(peers, [{"ip": "127.5.6.11", "port": 27668, "nodeId": "01" * 32}])
            self.assertEqual(load(os.path.join(config, "config.json")), {"token": "indexer", "network": "devnet"})
            self.assertEqual(sorted(os.listdir(os.path.join(config, "crypto"))), ["exceptions.json", "genesisBlock.json", "milestones.json", "network.json"])
            for name in ("", "config", "data", "cache", "log", "temp"):
                self.assertEqual(mode(os.path.join(run.indexer_dir, name)), 0o700)
            for name in ("app.json", "peers.json", "config.json", ".env"):
                self.assertEqual(mode(os.path.join(config, name)), 0o600)
            env_text = read(os.path.join(config, ".env"))
            self.assertIn("HEARTWOOD_P2P_HOST=127.5.6.9", env_text)
            self.assertNotIn("node-key.json", os.listdir(config), "the node key is made by the node binary, not copied")
            env = g.indexer_env(run, cfg, base={})
            self.assertEqual(env["HEARTWOOD_PATH_CONFIG"], config)
            self.assertEqual(env["HEARTWOOD_P2P_PORT"], "27668")

    # -- the indexer's peering: what the node's own code needs of the tree -----------------------------------

    def indexer_tree(self, prefix="127.5.6"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cfg = g.Config({"GATE_RUNS": tmp.name, "GATE_PREFIX": prefix})
        run = g.Run(os.path.join(tmp.name, "r"))
        os.makedirs(run.dir)
        Fake().run([cfg.heartwood, "devnet", "--dir", run.devnet, "init", "--address-prefix", cfg.prefix])
        manifest, nodes = g.read_manifest(run.devnet)
        g.write_indexer_tree(cfg, run, manifest, nodes, 28675)
        config = os.path.join(run.indexer_dir, "config")
        p2p = [e for e in load(os.path.join(config, "app.json"))["indexer"]["plugins"] if e["package"] == "heartwood-p2p"][0]["options"]
        env = dict(line.split("=", 1) for line in read(os.path.join(config, ".env")).splitlines() if "=" in line and not line.startswith("#"))
        return cfg, nodes, p2p, env, load(os.path.join(config, "peers.json"))

    def test_the_indexer_tree_keeps_the_followers_retry_on_because_boot_asks_the_seed_once(self):
        # The premises, read from the node's source (if one changes, this test says so):
        # 1. the relay answers every request with 499 "App is not ready" until its own boot has ended;
        self.assertRegex(read(os.path.join(REPO, "packages/p2p/src/server/plugins/mod.rs")), r"if !parts\.node\.is_booted\(\) \{\s*return Err\(ServerRefusal::not_ready\(\)\)")
        # 2. with skipDiscovery the boot accepts the seeds once and starts no status loop that would ask again;
        monitor = read(os.path.join(REPO, "packages/p2p/src/monitor.rs"))
        boot = monitor[monitor.index("pub async fn boot("):monitor.index("pub async fn update_network_status")]
        self.assertRegex(boot, r"self\.populate_seed_peers\(\)\.await\?;\s*if self\.p\.options\.skip_discovery \{\s*warning!")
        self.assertIn("self.update_network_status(true).await;", boot.split("} else {")[1])
        # 3. the follower accepts the seeds again (every second while idle, and when not synced) only while the peers
        #    are fewer than the minimum reach, and ignoreMinimumNetworkReach makes the minimum count as reached.
        actions = read(os.path.join(REPO, "packages/blockchain/src/follower/actions.rs"))
        self.assertEqual(len(re.findall(r"if !self\.p\.network\.has_minimum_peers\(\) \{\s*self\.p\.network\.refresh\(Refresh::Reseed\)\.await;", actions)), 2)
        has_minimum = monitor[monitor.index("pub fn has_minimum_peers"):]
        self.assertRegex(has_minimum[:600], r"(?s)if self\.p\.options\.ignore_minimum_network_reach \{.*?return true;\s*\}\s*self\.p\.repository\.len\(\) >= self\.p\.options\.minimum_network_reach")
        #    The variable that sets the minimum is the one the node's configuration maps (the one that takes effect).
        self.assertIn('("HEARTWOOD_P2P_MIN_NETWORK_REACH", "minimumNetworkReach")', read(os.path.join(REPO, "packages/core/src/options.rs")))
        # 4. every seed acceptance first forgets the peer already held at that address, so a seed that is already held is
        #    dropped and asked again: a minimum above the number of seeds would make the indexer churn its relay each second.
        seeds = monitor[monitor.index("pub async fn populate_seed_peers"):]
        self.assertIn("self.p.repository.forget(ip);", seeds[:1500])
        # So the tree: no ignoreMinimumNetworkReach, and a minimum reach of exactly the number of seeds it lists.
        _, _, p2p, env, peers = self.indexer_tree()
        self.assertNotIn("ignoreMinimumNetworkReach", p2p)
        self.assertTrue(p2p.get("skipDiscovery") is True)
        reach = env.get("HEARTWOOD_P2P_MIN_NETWORK_REACH", "")
        self.assertEqual(reach, str(len(peers["list"])))
        self.assertEqual(reach, "1")

    def test_the_indexer_tree_meets_the_devnet_guard_and_the_one_relay_rule_of_the_node(self):
        # The options are ones the p2p package reads (the list the node's configuration holds), plus the devnet block.
        config = read(os.path.join(REPO, "packages/core/src/config.rs"))
        line = [l for l in config.splitlines() if "Package::P2p => (" in l and '"server"' in l][0]
        known = set(re.findall(r'"([A-Za-z]+)"', line.split("&[", 1)[1]))
        cfg, nodes, p2p, env, peers = self.indexer_tree()
        self.assertEqual(set(p2p) - known, {"devnet"}, "an option the node would warn it does not read")
        self.assertIn('known.contains(&key.as_str()) || devnet(key)', config)
        # The devnet block and remoteAccess are written as the devnet library writes them for its own nodes.
        files = read(os.path.join(REPO, "packages/cli/src/devnet/files.rs"))
        self.assertIn('json!({ "remoteAccess": access, "devnet": devnet })', files)
        self.assertIn('json!({ "addressing": "alias", "address": address })', files)
        address = cfg.indexer_address()
        self.assertEqual(p2p["devnet"], {"addressing": "alias", "address": address})
        # The guard (packages/p2p/src/devnet.rs `guard`): a devnet network, a 127/8 address that is the listener's host,
        # remoteAccess non-empty and loopback only. Its refusals are in the source:
        guard = read(os.path.join(REPO, "packages/p2p/src/devnet.rs"))
        for text in ("is not a devnet", "is not in 127.0.0.0/8", "the server listens on", "remoteAccess must list loopback addresses only, and at least one"):
            self.assertIn(text, guard)
        self.assertRegex(read(os.path.join(REPO, "packages/kernel/src/network.rs")), r'name == "devnet" \|\| name\.starts_with\("devnet-"\)')
        self.assertTrue(g.NETWORK == "devnet" or g.NETWORK.startswith("devnet-"))
        self.assertEqual(env["HEARTWOOD_P2P_HOST"], address)
        self.assertTrue(p2p["remoteAccess"] and all(g.ipaddress.ip_address(a).is_loopback for a in p2p["remoteAccess"]))
        # A candidate is a 127/8 address other than the node's own and the remoteAccess ones (`is_candidate`): node 1 is.
        self.assertIn("candidate != *address", guard)
        self.assertIn("!remote_access.contains(&candidate)", guard)
        relay = peers["list"][0]["ip"]
        self.assertNotEqual(relay, address)
        self.assertNotIn(relay, p2p["remoteAccess"])
        # The role's rule (`check_one_relay`): exactly one entry, with its node id, and no seed source.
        self.assertIn("[only] if only.node_id.is_some() && peers.sources.is_empty() => Ok(())", read(os.path.join(REPO, "packages/core/src/app/indexer.rs")))
        self.assertEqual(list(peers), ["list"])
        self.assertEqual(len(peers["list"]), 1)
        # ... node 1's peer-to-peer address and port, from the devnet library's own constants.
        self.assertIn("pub const P2P_PORT: u16 = 27668;", read(os.path.join(REPO, "packages/cli/src/devnet/mod.rs")))
        self.assertEqual(peers["list"][0], {"ip": nodes[1]["address"], "port": g.P2P_PORT, "nodeId": nodes[1]["nodeId"]})
        self.assertEqual(env["HEARTWOOD_P2P_PORT"], str(g.P2P_PORT))

    def test_the_indexer_table_includes_plain_and_paged_requests(self):
        served = indexer_routes()
        self.assertIn("/indexer/status", served)
        self.assertIn("/search/transactions", served)
        self.assertIn("/name/list", served)
        self.assertNotIn("/name", served)

    def test_the_readiness_check_asks_only_routes_the_indexer_serves(self):
        served = indexer_routes()
        self.assertIn(g.INDEXER_STATUS_ROUTE, served)
        fake = Fake()
        fake.indexer_port = 28675
        chain = g.read_chain(fake, "http://127.0.0.11:27669/api")
        index = g.read_indexer(fake, "http://127.0.0.1:28675/api", chain["network"])
        self.assertEqual((index["chain_id"], index["genesis_hash"], index["state"]), (CHAIN_ID, GENESIS, "following"))
        self.assertGreaterEqual(index["relay_tip"], index["tip"])
        # The fake indexer here answers its own routes only, so the relay's routes are a 404 on it (the real indexer also serves them).
        with self.assertRaises(g.GateError) as caught:
            g.read_chain(fake, "http://127.0.0.1:28675/api")
        self.assertIn("HTTP 404", str(caught.exception))

    def test_the_readiness_check_over_http_against_a_server_that_answers_like_the_indexer(self):
        indexer = FakeIndexer()
        self.addCleanup(indexer.close)
        system = g.System()
        network = {"blockchain": "iceroot", "network": "iceroot-devnet"}
        index = g.read_indexer(system, indexer.url, network)
        self.assertEqual((index["chain_id"], index["genesis_hash"], index["tip"], index["relay_tip"], index["state"]), (CHAIN_ID, GENESIS, 7, 8, "following"))
        self.assertEqual(indexer.requests, [("/api/indexer/status", "application/json", {"network_identifier": network})])
        # The check on the relay's route meets a 404 from this fake, which answers its own routes only.
        with self.assertRaises(g.GateError) as caught:
            g.read_chain(system, indexer.url)
        self.assertIn("/api/network/list: HTTP 404", str(caught.exception))
        # Before its first contact with the relay the answer has no `relay`, and the tip may be missing too.
        del indexer.answer["relay"], indexer.answer["indexed_block_identifier"]
        index = g.read_indexer(system, indexer.url, network)
        self.assertEqual((index["relay_tip"], index["tip"]), (None, 0))

    def test_a_redirect_from_the_server_is_an_error_and_the_bearer_header_goes_nowhere_else(self):
        import http.server
        import threading
        seen = []

        class Landing(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):  # noqa: N802
                seen.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            do_POST = do_GET  # noqa: N815

        landing = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Landing)

        class Redirecting(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):  # noqa: N802
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{landing.server_address[1]}/elsewhere")
                self.send_header("Content-Length", "0")
                self.end_headers()

        front = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Redirecting)
        for server in (landing, front):
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            self.addCleanup(lambda s=server: (s.shutdown(), s.server_close()))
        with self.assertRaisesRegex(g.GateError, "HTTP 302"):
            g.System().post(f"http://127.0.0.1:{front.server_address[1]}/api/network/list", {}, headers={"Authorization": "Bearer " + "c3" * 32})
        self.assertEqual(seen, [], "the redirect was followed")

    def test_indexer_answers_of_a_wrong_form_are_refused(self):
        indexer = FakeIndexer()
        self.addCleanup(indexer.close)
        network = {"blockchain": "iceroot", "network": "iceroot-devnet"}
        good = dict(indexer.answer)
        for change in (
            {"genesis_hash": "AB" * 32}, {"genesis_hash": "ab" * 31}, {"state": "running"}, {"chain_id": True},
            {"chain_id": "4242"}, {"indexed_block_identifier": {"index": "7"}}, {"relay": {"tip_index": None}}, {"relay": 5},
        ):
            with self.subTest(change=change):
                indexer.answer = dict(good, **change)
                with self.assertRaises(g.GateError):
                    g.read_indexer(g.System(), indexer.url, network)
        indexer.answer = {k: v for k, v in good.items() if k != "state"}
        with self.assertRaises(g.GateError):
            g.read_indexer(g.System(), indexer.url, network)

    def test_the_http_calls_never_go_through_a_proxy_named_in_the_environment(self):
        # a fresh interpreter whose environment names a proxy, so the opener is built under it
        code = (
            "import sys, urllib.request as u; sys.path.insert(0, sys.argv[1]); import gate_devnet as g\n"
            "default = u.build_opener()\n"
            "has = lambda o: any(getattr(h, 'proxies', None) for h in o.handlers if isinstance(h, u.ProxyHandler))\n"
            "print(has(default), has(g.NO_PROXY))"
        )
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "http_proxy": "http://proxy.test:3128", "HTTP_PROXY": "http://proxy.test:3128"}
        done = subprocess.run([sys.executable, "-I", "-B", "-c", code, HERE], env=env, capture_output=True, text=True, check=False)
        self.assertEqual(done.stdout.strip(), "True False", done.stderr)

    def test_chain_answers_of_a_wrong_form_are_refused(self):
        fake = Fake()
        for bad in ("short", "AB" * 32, "zz" * 32, 7):
            fake.genesis = bad
            with self.assertRaises(g.GateError):
                g.read_chain(fake, "http://127.0.0.1:1/api")


class Orchestration(unittest.TestCase):
    """`up`, `env`, the watcher and `down` against stand-ins."""

    def setUp(self):
        self.assertNotEqual(os.environ.get("ID_DEVNET_GO"), "yes")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fake = Fake()
        self.addCleanup(self.fake.reap)

    def launcher(self, **extra):
        cfg = g.Config(test_env(self.tmp.name, **extra))
        out = Quiet()
        return g.Launcher(cfg, self.fake, out), out

    def test_the_whole_bring_up_asks_the_indexer_only_on_routes_it_serves(self):
        served = indexer_routes()
        asked = []
        original = self.fake.indexer_post
        self.fake.indexer_post = lambda url, body: (asked.append(url[url.index("/api") + 4:]), original(url, body))[1]
        launcher, _ = self.launcher(GATE_ENDPOINT_CMD="off")
        run = launcher.up()
        launcher.down(run)
        self.assertTrue(asked)
        self.assertEqual(set(asked) - served, set())

    def test_the_indexer_in_a_state_that_cannot_recover_stops_the_bring_up(self):
        for state in ("halted", "chain_mismatch"):
            with self.subTest(state=state):
                self.fake.indexer_state = state
                launcher, _ = self.launcher(GATE_ENDPOINT_CMD="off")
                with self.assertRaises(g.GateError) as caught:
                    launcher.up()
                self.assertIn(state, str(caught.exception))

    def test_the_indexer_is_not_caught_up_until_it_has_reached_its_relay(self):
        self.fake.indexer_sees_relay = False
        launcher, _ = self.launcher(GATE_ENDPOINT_CMD="off")
        with self.assertRaises(g.GateError) as caught:
            launcher.up()
        self.assertIn("has not reached its relay", str(caught.exception))

    def test_a_run_comes_up_with_a_private_token_file_and_an_environment_file_read_from_the_chain(self):
        launcher, out = self.launcher(GATE_ENDPOINT_CMD="sleep 300")
        run = launcher.up()
        self.assertEqual(run.state["status"], "up")
        self.assertEqual(mode(run.token_file), 0o600)
        token = read(run.token_file).strip()
        self.assertEqual(len(token), 64)
        self.assertNotIn(token, out.text, "the token was printed")
        for name in os.listdir(run.logs):
            self.assertNotIn(token, read(os.path.join(run.logs, name)))
        self.assertNotIn(token, json.dumps(run.state))
        self.assertEqual(mode(run.env_file), 0o600)
        lines = dict(l.split("=", 1) for l in read(run.env_file).splitlines() if l and not l.startswith("#"))
        cfg = launcher.cfg
        self.assertEqual(lines["ICEROOT_E2E_CHAIN_ID"], str(CHAIN_ID))
        self.assertEqual(lines["ICEROOT_E2E_GENESIS_HASH"], GENESIS)
        self.assertEqual(lines["ICEROOT_E2E_RELAY"], f"http://{cfg.prefix}.11:27669/api")
        others = lines["ICEROOT_E2E_OTHER_RELAYS"].split(",")
        self.assertEqual(others, [f"http://{cfg.prefix}.{10 + k}:27669/api" for k in range(2, 6)])
        self.assertEqual(lines["ICEROOT_E2E_INDEXER"], run.state["indexer_url"])
        self.assertTrue(lines["ICEROOT_E2E_INDEXER"].startswith("http://127.0.0.1:"))
        self.assertEqual(lines["ICEROOT_E2E_ROUNDS"], "2")
        self.assertEqual(lines["ICEROOT_E2E_SLOT_SECONDS"], "8")
        self.assertEqual(lines["ICEROOT_E2E_SLOTS_PER_ROUND"], "53")
        self.assertEqual(lines["ICEROOT_E2E_MAX_HEIGHT"], "107")
        self.assertEqual(lines["ICEROOT_E2E_ENDPOINT"], run.state["endpoint_url"])
        self.assertEqual(lines["ICEROOT_E2E_ENDPOINT_TOKEN"], token)
        self.assertTrue(os.path.isfile(lines["ICEROOT_E2E_PHRASE_FILE"]) or lines["ICEROOT_E2E_PHRASE_FILE"].startswith("test/"))
        self.assertIn("make sdk-3b-e2e E2E_ENV=" + run.env_file + " E2E_STRICT=1", out.text)
        for needle in ("ICEROOT_E2E_GO_DIR=<sdk-go checkout>", "SDK_RUST_DIR=<sdk-rust checkout>", "E2E_ARTIFACTS=<results directory>", "also needs the Go checkout"):
            self.assertIn(needle, out.text)
        # every process of the run is recorded with its start time
        for name in ("indexer", "endpoint", "watch", "deadline"):
            self.assertTrue(g.alive(run.state["processes"][name]), name)

    def test_without_an_endpoint_the_environment_file_leaves_it_out_and_the_run_says_so(self):
        for number, off in enumerate(("off", "", "  ")):
            with self.subTest(setting=off):
                self.fake.endpoint_asked.clear()
                launcher, out = self.launcher(GATE_ENDPOINT_CMD=off, GATE_RUN_NAME=f"none{number}")
                run = launcher.up()
                text = read(run.env_file)
                self.assertNotIn("ICEROOT_E2E_ENDPOINT", text)
                self.assertIn("endpoint is NOT STARTED", out.text)
                self.assertNotIn("E2E_STRICT", out.text)
                self.assertEqual(mode(run.token_file), 0o600)
                self.assertNotIn("endpoint", run.state["processes"])
                self.assertEqual(self.fake.endpoint_asked, [])
                launcher.down(run)

    def test_the_default_endpoint_is_the_stand_in_on_loopback_and_is_asked_once_with_its_token(self):
        launcher, out = self.launcher()
        run = launcher.up()
        spawned = [call for call in self.fake.calls if call[0] == "spawn" and any(w.endswith("gate_endpoint.py") for w in call)]
        self.assertEqual(len(spawned), 1)
        argv = spawned[0][1:]
        cfg = launcher.cfg
        self.assertEqual(argv[1:3], ["-B", g.ENDPOINT_PROGRAM])
        self.assertEqual(argv[3:], [
            "--host", "127.0.0.1", "--port", str(run.state["ports"]["endpoint"]),
            "--relay", f"http://{cfg.prefix}.11:27669/api", "--token-file", run.token_file,
        ])
        token = read(run.token_file).strip()
        self.assertNotIn(token, " ".join(argv), "the token is not on the command line")
        self.assertEqual(run.state["endpoint_url"], f"http://127.0.0.1:{run.state['ports']['endpoint']}/api")
        self.assertTrue(self.fake.endpoint_asked)
        self.assertTrue(all(h == {"Authorization": f"Bearer {token}"} for h in self.fake.endpoint_asked))
        lines = dict(l.split("=", 1) for l in read(run.env_file).splitlines() if l and not l.startswith("#"))
        self.assertEqual(lines["ICEROOT_E2E_ENDPOINT"], run.state["endpoint_url"])
        self.assertEqual(lines["ICEROOT_E2E_ENDPOINT_TOKEN"], token)
        for text in (out.text, json.dumps(run.state), *[read(os.path.join(run.logs, n)) for n in os.listdir(run.logs)]):
            self.assertNotIn(token, text)
        out.text = ""
        launcher.status(run)
        self.assertIn("endpoint tip:", out.text)
        self.assertNotIn(token, out.text)
        self.assertIn("endpoint", run.state["processes"])
        launcher.down(run)
        self.assertFalse(alive_record(run.state["processes"]["endpoint"]))

    def test_an_endpoint_that_refuses_its_own_token_stops_the_bring_up(self):
        launcher, _ = self.launcher()
        real = self.fake.post

        def refusing(url, body, timeout=4.0, headers=None):
            if headers:
                raise g.GateError(f"{url}: HTTP 401")
            return real(url, body, timeout, headers)

        self.fake.post = refusing
        with self.assertRaisesRegex(g.GateError, "the endpoint stand-in answers with its token: not reached"):
            launcher.up()
        self.assertIn("stopped", [load(os.path.join(launcher.cfg.runs, d, "state.json"))["status"] for d in os.listdir(launcher.cfg.runs) if d != "current"])

    def test_the_stand_in_is_named_as_such_wherever_the_default_endpoint_is_named_and_a_custom_command_keeps_the_neutral_word(self):
        launcher, out = self.launcher(GATE_RUN_NAME="named")
        run = launcher.up()
        self.assertIn("(the test stand-in for the gate run)", [l for l in out.text.splitlines() if l.startswith("  endpoint :")][0])
        self.assertIn("the test stand-in for the gate run, not the testnet's endpoint", read(run.env_file))
        self.assertEqual(launcher.cfg.endpoint_word, "the endpoint stand-in")
        launcher.down(run)
        launcher, out = self.launcher(GATE_ENDPOINT_CMD="sleep 300", GATE_RUN_NAME="custom")
        run = launcher.up()
        self.assertNotIn("stand-in", [l for l in out.text.splitlines() if l.startswith("  endpoint :")][0])
        self.assertNotIn("stand-in", read(run.env_file))
        self.assertEqual(launcher.cfg.endpoint_word, "the endpoint")
        launcher.down(run)

    def test_both_headers_say_the_chromium_leg_of_case_16_is_refused_by_the_stand_in_and_not_judged(self):
        for name in ("gate_devnet.py", "gate_endpoint.py"):
            with self.subTest(name=name):
                text = " ".join(read(os.path.join(HERE, name)).split())
                self.assertIn("Chromium", text)
                self.assertRegex(text, r"chunked.*(400|Transfer-Encoding).*not judged for Chromium|Transfer-Encoding.*400.*not judged for Chromium")

    # -- the donations of the gate chain ---------------------------------------------------------

    @staticmethod
    def started(fake):
        """Whether the devnet's `start` was run or the indexer was spawned (the deadline helper is spawned first, always)."""
        return bool([c for c in fake.calls if (c[1:2] == ["devnet"] and "start" in c) or (c[:1] == ["spawn"] and "indexer" in c)])

    def test_init_names_the_last_two_fixture_validators_which_are_neither_funders_nor_declaring_validators(self):
        self.assertEqual(g.DONATION_VALIDATORS, (51, 52))
        self.assertEqual([fixture_name(n) for n in g.DONATION_VALIDATORS], ["validatorbz", "validatorca"])
        # the legs fund from the plain accounts 0, 1 and 2 and declare terms from fixture validators 0 and 1
        self.assertFalse(set(g.DONATION_VALIDATORS) & {0, 1})
        self.assertTrue(all(0 <= n < g.SEATS for n in g.DONATION_VALIDATORS))
        launcher, _ = self.launcher()
        argv = g.init_argv(launcher.cfg, "RUN/devnet")
        at = argv.index("--donation-validators")
        self.assertEqual(argv[at + 1], "51,52")
        self.assertIn("--force", argv[at + 2:])
        printed = "\n".join(g.plan_lines(launcher.cfg))
        self.assertIn("--donation-validators 51,52", printed)

    def test_the_run_record_and_the_up_block_name_the_milestones_hash_read_from_the_generated_files(self):
        launcher, out = self.launcher(GATE_ENDPOINT_CMD="off")
        run = launcher.up()
        digest = hashlib.sha256(open(os.path.join(run.devnet, "genesis", "crypto", "milestones.json"), "rb").read()).hexdigest()
        self.assertEqual(run.state["chain"]["milestones_sha256"], digest)
        self.assertEqual(run.state["chain"]["genesis_hash"], GENESIS)
        self.assertEqual(run.state["donations"]["milestones_sha256"], digest)
        self.assertEqual(run.state["donations"]["validators"], ["validatorbz", "validatorca"])
        self.assertEqual(run.state["donations"]["recipients"], sorted(fake_validator_address(n) for n in ("validatorbz", "validatorca")))
        # the same record is on disk
        self.assertEqual(g.find_run(launcher.cfg).state["chain"]["milestones_sha256"], digest)
        for needle in (f"genesis {GENESIS}", f"milestones: sha256 {digest}", "donations : to the accounts of validatorbz and validatorca",
                       "none of the three funder accounts"):
            self.assertIn(needle, out.text)
        launcher.down(run)

    def test_a_donation_recipient_that_is_a_funder_stops_the_bring_up_before_anything_is_started(self):
        for funder in (0, 1, 2):
            with self.subTest(funder=funder):
                fake = Fake()
                self.addCleanup(fake.reap)
                fake.donate_to_funder = funder
                env = test_env(self.tmp.name, GATE_ENDPOINT_CMD="off", GATE_RUN_NAME=f"funder-{funder}")
                launcher = g.Launcher(g.Config(env), fake, Quiet())
                with self.assertRaisesRegex(g.GateError, f"the account .*account {funder}"):
                    launcher.up()
                run = g.find_run(launcher.cfg)
                self.assertEqual(run.state["status"], "stopped")
                self.assertIn("failure", run.state)
                self.assertFalse(run.state.get("devnet_started"))
                self.assertFalse(self.started(fake), "the devnet or the indexer was started")

    def test_a_node_binary_that_ignores_the_flag_gives_the_default_recipients_and_is_refused(self):
        self.fake.ignore_donation_flag = True
        launcher, _ = self.launcher(GATE_ENDPOINT_CMD="off")
        with self.assertRaisesRegex(g.GateError, "genesis-1 \\(account 1"):
            launcher.up()
        self.assertFalse(self.started(self.fake), "the devnet or the indexer was started")

    def test_recipients_that_are_not_the_two_validators_are_refused_even_when_no_funder_is_among_them(self):
        other = [fake_validator_address(fixture_name(n)) for n in (3, 4)]
        entry = {"height": 1, "donations": [{"address": a, "basisPoints": 500} for a in sorted(other)]}
        text = json.dumps({"milestones": [entry]}, indent=4) + "\n"
        launcher, _ = self.launcher(GATE_ENDPOINT_CMD="off")
        with mock.patch.object(self.fake, "milestones_text", return_value=text):
            with self.assertRaisesRegex(g.GateError, "not to the accounts of validatorbz, validatorca"):
                launcher.up()

    def test_launcher_stand_in_a_node_that_holds_another_milestones_file_is_refused(self):
        launcher, _ = self.launcher(GATE_ENDPOINT_CMD="off")
        real = self.fake.run

        def run(argv, env=None, timeout=300):
            result = real(argv, env, timeout)
            if argv[1:2] == ["devnet"] and "init" in argv:
                root = argv[argv.index("--dir") + 1]
                with open(os.path.join(root, "node3", "config", "crypto", "milestones.json"), "a", encoding="utf-8") as handle:
                    handle.write(" ")
            return result

        with mock.patch.object(self.fake, "run", side_effect=run):
            with self.assertRaisesRegex(g.GateError, "node 3 holds a milestones file"):
                launcher.up()

    def test_launcher_stand_in_a_milestones_file_changed_between_init_and_start_is_refused(self):
        # Every copy changes alike, so the nodes still agree with the chain's file: only the comparison
        # with what `init` recorded can refuse it.
        launcher, _ = self.launcher(GATE_ENDPOINT_CMD="off")
        real = self.fake.run

        def run(argv, env=None, timeout=300):
            result = real(argv, env, timeout)
            if argv[1:2] == ["devnet"] and "start" in argv:
                root = argv[argv.index("--dir") + 1]
                paths = [os.path.join(root, "genesis", "crypto", "milestones.json")]
                paths += [os.path.join(root, f"node{k}", "config", "crypto", "milestones.json") for k in range(1, g.NODES + 1)]
                for path in paths:
                    with open(path, "a", encoding="utf-8") as handle:
                        handle.write(" ")
            return result

        with mock.patch.object(self.fake, "run", side_effect=run):
            with self.assertRaisesRegex(g.GateError, "changed between `init` and `start`"):
                launcher.up()

    def test_the_devnet_commands_run_with_a_home_directory_of_the_runs_own(self):
        # A forger keeps its host-wide lock under ~/.local/share/<token>: the machine's home may not be
        # writable (on the gate server it is not), so every devnet command sees a home inside the run.
        launcher, _ = self.launcher(GATE_ENDPOINT_CMD="off")
        real = self.fake.run
        seen = []

        def run(argv, env=None, timeout=300):
            if argv[1:2] == ["devnet"]:
                seen.append((argv[argv.index("--dir") + 2], (env or {}).get("HOME")))
            return real(argv, env, timeout)

        with mock.patch.object(self.fake, "run", side_effect=run):
            run_ = launcher.up()
            launcher.down(run_)
        verbs = [verb for verb, _ in seen]
        self.assertIn("init", verbs)
        self.assertIn("start", verbs)
        self.assertIn("stop", verbs)
        for verb, home in seen:
            self.assertEqual(home, os.path.join(run_.dir, "home"), verb)
            self.assertNotEqual(home, os.environ.get("HOME"), verb)
        self.assertEqual(os.stat(os.path.join(run_.dir, "home")).st_mode & 0o777, 0o700)

    def test_launcher_stand_in_a_manifest_that_records_another_genesis_hash_than_the_running_chain_is_refused(self):
        self.fake.genesis = "cd" * 32
        real_run = self.fake.run

        def run(argv, env=None, timeout=300):
            result = real_run(argv, env, timeout)
            if argv[1:2] == ["devnet"] and "init" in argv:
                root = argv[argv.index("--dir") + 1]
                path = os.path.join(root, "devnet.json")
                manifest = load(path)
                manifest["genesisHash"] = GENESIS
                with open(path, "w", encoding="utf-8") as handle:
                    json.dump(manifest, handle)
            return result

        launcher, _ = self.launcher(GATE_ENDPOINT_CMD="off")
        with mock.patch.object(self.fake, "run", side_effect=run):
            with self.assertRaisesRegex(g.GateError, "devnet.json records the genesis hash"):
                launcher.up()

    def test_the_test_command_loads_the_launcher_s_tests_and_the_stand_in_s(self):
        import unittest
        loaded = []

        class Runner:
            def __init__(self, *args, **kwargs):
                pass

            def run(self, suite):
                return mock.Mock(wasSuccessful=lambda: True)

        with mock.patch.object(unittest.defaultTestLoader, "loadTestsFromName", side_effect=lambda name: loaded.append(name) or unittest.TestSuite()), \
                mock.patch.object(unittest, "TextTestRunner", Runner):
            self.assertEqual(g.main(["test"]), 0)
        self.assertEqual(loaded, ["gate_devnet_test", "gate_endpoint_test"])

    def test_an_endpoint_process_that_ended_stops_the_bring_up_at_once(self):
        launcher, _ = self.launcher()
        real_spawn = self.fake.spawn

        def dying(argv, env, log_path):
            pid = real_spawn(argv, env, log_path)
            if any(w.endswith("gate_endpoint.py") for w in argv):
                self.fake.spawned[-1].kill()
                self.fake.spawned[-1].wait()
            return pid

        self.fake.spawn = dying
        with self.assertRaisesRegex(g.GateError, "the endpoint stand-in process ended"):
            launcher.up()

    def test_the_forwarded_environment_names_the_local_end_of_each_forward(self):
        launcher, _ = self.launcher(GATE_ENDPOINT_CMD="sleep 300")
        run = launcher.up()
        path, endpoint = launcher.write_env(run, forwarded=True)
        self.assertTrue(endpoint)
        self.assertEqual(mode(path), 0o600)
        lines = dict(l.split("=", 1) for l in read(path).splitlines() if l and not l.startswith("#"))
        self.assertEqual(lines["ICEROOT_E2E_RELAY"], "http://127.0.0.1:39001/api")
        self.assertEqual(lines["ICEROOT_E2E_OTHER_RELAYS"], ",".join(f"http://127.0.0.1:{39000 + k}/api" for k in range(2, 6)))
        self.assertEqual(lines["ICEROOT_E2E_INDEXER"], "http://127.0.0.1:39010/api")
        self.assertEqual(lines["ICEROOT_E2E_ENDPOINT"], "http://127.0.0.1:39011/api")
        self.assertEqual(lines["ICEROOT_E2E_PHRASE_FILE"], "test/vectors/id/devnet-fixtures/devnet-phrase.txt")
        self.assertEqual(lines["ICEROOT_E2E_GENESIS_HASH"], GENESIS)

    def test_a_listener_off_loopback_stops_the_bring_up(self):
        self.fake.bad = [("0.0.0.0", 27669)]
        launcher, out = self.launcher()
        with self.assertRaisesRegex(g.GateError, "not on loopback"):
            launcher.up()
        run = g.find_run(launcher.cfg)
        self.assertEqual(run.state["status"], "stopped")
        self.assertTrue(run.state["stopped_at"])

    def test_a_failure_is_named_and_everything_the_run_started_is_stopped(self):
        self.fake.fail_posts = True
        launcher, out = self.launcher(GATE_ENDPOINT_CMD="sleep 300")
        with self.assertRaisesRegex(g.GateError, "node 1 at height 3: not reached"):
            launcher.up()
        self.assertIn("FAILED: node 1 at height 3", out.text)
        run = g.find_run(launcher.cfg)
        self.assertEqual(run.state["status"], "stopped")
        self.assertIn("failure", run.state)
        for name in ("indexer", "endpoint"):
            self.assertFalse(g.alive(run.state["processes"][name]), name)
        stops = [c for c in self.fake.calls if c[1:2] == ["devnet"] and "stop" in c]
        self.assertTrue(stops, "the devnet was not stopped")

    def test_the_indexer_ending_early_fails_the_wait_at_once(self):
        launcher, _ = self.launcher()
        real_spawn = self.fake.spawn

        def dying(argv, env, log_path):
            pid = real_spawn(argv, env, log_path)
            if "indexer" in argv:
                self.fake.spawned[-1].kill()
                self.fake.spawned[-1].wait()
            return pid

        self.fake.spawn = dying
        with self.assertRaisesRegex(g.GateError, "the indexer process ended"):
            launcher.up()

    def test_a_run_without_a_stop_record_blocks_the_next_up_until_it_is_stopped(self):
        launcher, _ = self.launcher()
        run = launcher.up()
        # a second up on the same host is refused: the first has no stop record
        with self.assertRaisesRegex(g.GateError, "no stop record"):
            launcher.preflight()
        launcher.down(run)
        self.assertTrue(run.state["stopped_at"])
        launcher.preflight()
        launcher.down(run)  # a second stop is a no-op

    def test_a_state_file_that_cannot_be_read_counts_as_no_stop_record(self):
        launcher, _ = self.launcher()
        broken = os.path.join(launcher.cfg.runs, "20260101T000000Z-1")
        os.makedirs(broken)
        with open(os.path.join(broken, "state.json"), "w", encoding="utf-8") as handle:
            handle.write("{")
        with self.assertRaisesRegex(g.GateError, "no stop record"):
            launcher.preflight()

    def test_down_stops_recorded_processes_only_and_the_devnet_by_its_own_stop(self):
        launcher, _ = self.launcher(GATE_ENDPOINT_CMD="sleep 300")
        run = launcher.up()
        outsider = subprocess.Popen(["sleep", "300"], start_new_session=True)  # noqa: S603,S607
        self.addCleanup(lambda: outsider.poll() is not None or (outsider.kill(), outsider.wait()))
        launcher.down(run)
        for name in ("indexer", "endpoint", "watch", "deadline"):
            self.assertFalse(g.alive(run.state["processes"][name]), name)
        self.assertIsNone(outsider.poll(), "a process the run did not start was signalled")
        self.assertEqual(run.state["status"], "stopped")
        self.assertEqual(self.fake.calls[-1][1:], ["devnet", "--dir", run.devnet, "stop"])

    def test_the_watcher_stops_the_forgers_at_the_last_height_then_everything_after_the_grace(self):
        launcher, out = self.launcher(GATE_GRACE_SECONDS="60", GATE_EPOCH_DELAY="30")
        self.fake.epoch = self.fake.t + 30
        run = launcher.up()
        calls_before = len(self.fake.calls)
        self.fake.tip_override = None
        result = launcher.watch(run, poll=2.0)
        self.assertEqual(result, "bound")
        later = self.fake.calls[calls_before:]
        commands = [c[1:] for c in later if c[1:2] == ["devnet"]]
        self.assertEqual([c[3:] for c in commands], [["stop", "--role", "forger"], ["stop"]])
        run.load()
        self.assertGreaterEqual(run.state["forgers_stopped_tip"], 106)
        self.assertLessEqual(run.state["forgers_stopped_tip"], 107)
        self.assertEqual(run.state["status"], "stopped")
        self.assertIn("the bound was reached", out.text)
        self.assertLessEqual(run.state["seconds"], 30 + 106 * 8 + 60 + 120)

    def test_the_hard_time_limit_stops_a_chain_that_stalls(self):
        launcher, out = self.launcher(GATE_EPOCH_DELAY="30")
        self.fake.epoch = self.fake.t + 30
        run = launcher.up()
        self.fake.tip_override = 50  # the chain stalls, and the watcher is late (a poll longer than the whole run)
        result = launcher.watch(run, poll=2000.0)
        self.assertEqual(result, "hard limit")
        self.assertEqual(run.state["status"], "stopped")
        self.assertNotIn(["devnet", "--dir", run.devnet, "stop", "--role", "forger"], [c[1:] for c in self.fake.calls])

    def test_when_the_forgers_cannot_be_stopped_at_the_bound_everything_is_stopped(self):
        launcher, out = self.launcher(GATE_EPOCH_DELAY="30")
        self.fake.epoch = self.fake.t + 30
        run = launcher.up()
        self.fake.fail_forger_stop = True
        result = launcher.watch(run, poll=2.0)
        self.assertEqual(result, "forgers not stopped")
        self.assertEqual(run.state["status"], "stopped")
        self.assertEqual(run.state["stop_reason"], "the forgers could not be stopped at the bound")
        self.assertEqual(self.fake.calls[-1][1:], ["devnet", "--dir", run.devnet, "stop"])

    def test_hold_mode_is_the_watcher_in_the_same_process_and_never_signals_itself(self):
        launcher, out = self.launcher(GATE_GRACE_SECONDS="30", GATE_EPOCH_DELAY="30")
        self.fake.epoch = self.fake.t + 30
        run = launcher.up(hold=True)
        run.load()
        self.assertEqual(run.state["status"], "stopped")
        self.assertEqual(run.state["processes"]["watch"]["pid"], os.getpid())
        self.assertIn("holding", out.text)
        self.assertFalse(any(c[0] == "spawn" and "watch" in c for c in self.fake.calls), "a watcher process was started")

    # -- an error of any kind during the bring-up stops what the run started ----------------------

    def assert_cleaned_up(self, launcher, expect_devnet_stop=True):
        run = g.find_run(launcher.cfg)
        self.assertEqual(run.state["status"], "stopped")
        self.assertTrue(run.state["stopped_at"])
        for name, record in run.state["processes"].items():
            if name != "launcher":  # the test process itself
                self.assertFalse(g.alive(record), name)
        stops = [c for c in self.fake.calls if c[1:2] == ["devnet"] and c[-1:] == ["stop"]]
        self.assertEqual(bool(stops), expect_devnet_stop)
        return run

    def test_an_oserror_after_the_devnet_started_stops_the_devnet_and_the_indexer(self):
        launcher, out = self.launcher(GATE_ENDPOINT_CMD="sleep 300")
        real_spawn = self.fake.spawn

        def failing(argv, env, log_path):
            if argv[:1] == ["sleep"]:  # the endpoint: the indexer is already running
                raise OSError("no such file")
            return real_spawn(argv, env, log_path)

        self.fake.spawn = failing
        with self.assertRaises(OSError):
            launcher.up()
        run = self.assert_cleaned_up(launcher)
        self.assertIn("OSError: no such file", run.state["failure"])
        self.assertTrue(g.proc_start(self.fake.spawned[0].pid) is None or self.fake.spawned[0].poll() is not None)

    def test_a_keyboard_interrupt_during_the_bring_up_stops_everything(self):
        self.fake.fail_posts = True  # the waits sleep
        launcher, _ = self.launcher()
        calls = []

        def interrupt(seconds):
            calls.append(seconds)
            if len(calls) == 1:
                raise KeyboardInterrupt

        self.fake.sleep = interrupt
        with self.assertRaises(KeyboardInterrupt):
            launcher.up()
        self.assertGreaterEqual(len(calls), 1)
        self.assert_cleaned_up(launcher)

    def test_a_stop_signal_during_the_bring_up_stops_everything_and_restores_the_handlers(self):
        self.fake.fail_posts = True
        launcher, out = self.launcher()
        before = {n: signal.getsignal(n) for n in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)}

        def terminated(seconds):
            os.kill(os.getpid(), signal.SIGTERM)  # the launcher's own process: a test of the handler, no other pid

        self.fake.sleep = terminated
        with self.assertRaisesRegex(g.Interrupted, "signal SIGTERM"):
            launcher.up()
        run = self.assert_cleaned_up(launcher)
        self.assertIn("signal SIGTERM", run.state["failure"])
        self.assertEqual({n: signal.getsignal(n) for n in before}, before)

    def test_an_error_that_is_not_a_refusal_ends_the_command_line_with_one_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = test_env(tmp)
            with mock.patch.object(g, "take_ports", side_effect=RuntimeError("boom")):
                err = Quiet()
                with mock.patch.object(sys, "stderr", err):
                    self.assertEqual(g.main(["plan"], env), 2)
            self.assertEqual(err.text.count("\n"), 1)
            self.assertIn("unexpected RuntimeError: boom", err.text)

    def test_a_down_during_the_bring_up_is_never_overwritten_and_starts_nothing_more(self):
        launcher, out = self.launcher(GATE_ENDPOINT_CMD="sleep 300")
        other, _ = self.launcher()
        real_run = self.fake.run

        def run_with_a_down(argv, env=None, timeout=300):
            result = real_run(argv, env, timeout)
            if argv[1:3] == ["config", "node-key"]:  # between the node key and the start of the indexer
                other.down(g.find_run(other.cfg), reason="requested from outside")
            return result

        self.fake.run = run_with_a_down
        with self.assertRaisesRegex(g.Interrupted, "stopped by a `down`"):
            launcher.up()
        run = g.find_run(launcher.cfg)
        self.assertEqual(run.state["status"], "stopped")
        self.assertEqual(run.state["stop_reason"], "requested from outside")
        self.assertTrue(run.state["stopped_at"])
        self.assertIsNone(run.state.get("failure"))
        started = [c for c in self.fake.calls if c[0] == "spawn" and ("indexer" in c or "sleep" in c)]
        self.assertEqual(started, [], "a process was started after the stop")
        self.assertIn("stopped by a `down` during the bring-up", out.text)

    def test_the_run_records_the_launcher_and_a_down_never_signals_its_own_caller(self):
        launcher, _ = self.launcher()
        run = launcher.up()
        self.assertEqual(run.state["processes"]["launcher"]["pid"], os.getpid())
        launcher.down(run)  # this very process is the recorded launcher: it must survive its own down
        self.assertEqual(run.state["status"], "stopped")

    def test_a_watcher_that_dies_leaves_the_deadline_process_to_stop_the_run_at_the_hard_limit(self):
        launcher, _ = self.launcher(GATE_EPOCH_DELAY="30")
        self.fake.epoch = self.fake.t + 30
        run = launcher.up()
        record = run.state["processes"]["watch"]
        g.stop_recorded(record, g.System())  # the watcher is gone (a kill, a crash)
        self.assertFalse(g.alive(record))
        self.assertTrue(g.alive(run.state["processes"]["deadline"]))
        self.assertEqual(run.state["status"], "up")
        self.fake.t = run.state["hard_epoch"] - 10
        self.assertEqual(launcher.deadline(run, poll=5.0), "hard limit")
        run.load()
        self.assertEqual(run.state["status"], "stopped")
        self.assertIn("hard time limit", run.state["stop_reason"])
        self.assertFalse(g.alive(run.state["processes"]["deadline"]))
        self.assertLessEqual(run.state["hard_epoch"], self.fake.epoch + 106 * 8 + 300)

    def test_a_deadline_process_leaves_a_run_that_is_already_stopped_alone(self):
        launcher, _ = self.launcher()
        run = launcher.up()
        launcher.down(run)
        calls = len(self.fake.calls)
        self.fake.t = run.state["hard_epoch"] + 50
        self.assertEqual(launcher.deadline(run), "the run is stopped")
        self.assertEqual(len(self.fake.calls), calls)

    def test_a_watcher_that_fails_unexpectedly_stops_the_whole_run(self):
        launcher, out = self.launcher(GATE_EPOCH_DELAY="30")
        self.fake.epoch = self.fake.t + 30
        run = launcher.up()

        def broken(url, body, timeout=4.0):
            raise RuntimeError("unexpected answer")

        self.fake.post = broken
        self.assertEqual(launcher.watch(run, poll=2.0), "watcher error")
        run.load()
        self.assertEqual(run.state["status"], "stopped")
        self.assertIn("watcher error: RuntimeError: unexpected answer", run.state["stop_reason"])
        self.assertEqual(self.fake.calls[-1][1:], ["devnet", "--dir", run.devnet, "stop"])

    def test_a_watcher_asked_to_end_by_a_down_in_progress_does_not_stop_the_run_twice(self):
        launcher, _ = self.launcher(GATE_EPOCH_DELAY="30")
        self.fake.epoch = self.fake.t + 30
        run = launcher.up()
        other, _ = self.launcher()
        real_sleep = self.fake.sleep

        def down_then_signal(seconds):
            self.fake.sleep = real_sleep  # once
            other.down(g.find_run(other.cfg), reason="requested from outside")
            os.kill(os.getpid(), signal.SIGTERM)  # what the outside down sends the watcher

        self.fake.sleep = down_then_signal
        stops = len([c for c in self.fake.calls if c[-1:] == ["stop"]])
        self.assertEqual(launcher.watch(run, poll=2.0), "the run was stopped from outside")
        self.assertEqual(len([c for c in self.fake.calls if c[-1:] == ["stop"]]), stops + 1)

    def test_one_unreachable_relay_does_not_keep_the_watcher_from_stopping_the_forgers_at_the_bound(self):
        launcher, _ = self.launcher(GATE_EPOCH_DELAY="30")
        self.fake.epoch = self.fake.t + 30
        run = launcher.up()
        self.fake.fail_hosts = {f"{launcher.cfg.prefix}.11:"}  # node 1's relay hangs; the other four answer
        self.assertEqual(launcher.watch(run, poll=2.0), "bound")
        run.load()
        self.assertEqual(run.state["forgers_stopped_by"], "tip")
        self.assertGreaterEqual(run.state["forgers_stopped_tip"], 106)
        self.assertLessEqual(run.state["forgers_stopped_tip"], 107)

    def test_the_forgers_are_stopped_by_the_clock_when_no_relay_answers(self):
        launcher, _ = self.launcher(GATE_EPOCH_DELAY="30")
        self.fake.epoch = self.fake.t + 30
        run = launcher.up()
        self.assertEqual(run.state["forger_stop_epoch"], run.state["epoch_epoch"] + 105 * 8)
        self.fake.fail_posts = True  # every relay is silent: no tip is ever read
        self.assertEqual(launcher.watch(run, poll=2.0), "bound")
        run.load()
        self.assertEqual(run.state["forgers_stopped_by"], "time")
        self.assertIsNone(run.state["forgers_stopped_tip"])
        stopped = time.mktime(time.strptime(run.state["forgers_stopped_at"], "%Y-%m-%dT%H:%M:%SZ")) - time.timezone
        self.assertGreaterEqual(stopped, run.state["forger_stop_epoch"])
        self.assertLess(stopped, run.state["forger_stop_epoch"] + 8)

    def test_the_forgers_stop_and_the_grace_fit_inside_the_hard_limit(self):
        for grace in ("241", "900"):
            with self.assertRaisesRegex(g.GateError, "GATE_GRACE_SECONDS"):
                g.Config({"GATE_GRACE_SECONDS": grace})
        cfg = g.Config({"GATE_GRACE_SECONDS": "240"})
        self.assertLess((cfg.end_height - 1) * g.BLOCK_SECONDS + 8 + cfg.grace, cfg.end_height * g.BLOCK_SECONDS + g.HARD_SLACK)

    def test_up_is_refused_when_no_directory_for_the_runs_is_chosen(self):
        launcher = g.Launcher(g.Config({"GATE_HEARTWOOD": "/bin/true"}), self.fake, Quiet())
        with self.assertRaisesRegex(g.GateError, "neither GATE_RUNS nor CARGO_TARGET_DIR"):
            launcher.preflight()
        for env in ({"CARGO_TARGET_DIR": self.tmp.name}, {"GATE_RUNS": self.tmp.name}):
            self.assertTrue(g.Config(env).runs_chosen)

    def test_the_directory_of_the_runs_is_made_private_and_a_shared_one_is_refused(self):
        launcher, _ = self.launcher()
        launcher.preflight()
        self.assertEqual(mode(launcher.cfg.runs), 0o700)
        os.chmod(launcher.cfg.runs, 0o775)
        with self.assertRaisesRegex(g.GateError, "not private"):
            launcher.preflight()
        os.chmod(launcher.cfg.runs, 0o700)
        launcher.preflight()

    def test_a_run_whose_directory_or_state_file_others_can_write_is_not_trusted_by_down(self):
        launcher, _ = self.launcher()
        run = launcher.up()
        self.assertEqual(g.find_run(launcher.cfg).state["run"], run.state["run"])
        for path in (run.dir, run.state_path):
            old = mode(path)
            os.chmod(path, old | 0o020)
            with self.assertRaisesRegex(g.GateError, "not private"):
                g.find_run(launcher.cfg)
            os.chmod(path, old)
        launcher.down(run)

    def test_down_also_checks_that_the_peer_to_peer_ports_are_free(self):
        launcher, _ = self.launcher()
        run = launcher.up()
        for address in (f"{launcher.cfg.prefix}.12", launcher.cfg.indexer_address()):
            holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            holder.bind((address, g.P2P_PORT))
            holder.listen(1)
            try:
                with self.assertRaisesRegex(g.GateError, f"{address}:{g.P2P_PORT} is still listening"):
                    launcher.down(run)
                self.assertEqual(run.state["status"], "stop-failed")
                self.assertFalse(run.state["stopped_at"])
            finally:
                holder.close()
        launcher.down(run)
        self.assertEqual(run.state["status"], "stopped")

    def test_a_process_of_the_run_that_listens_off_loopback_on_any_port_stops_the_bring_up(self):
        launcher, _ = self.launcher(GATE_ENDPOINT_CMD="sleep 300")
        real_spawn = self.fake.spawn

        def spawn_and_listen(argv, env, log_path):
            pid = real_spawn(argv, env, log_path)
            if argv[:1] == ["sleep"]:  # the endpoint slot opens a port of its own, on every address
                self.fake.foreign.add(("0.0.0.0", 31337))
            return pid

        self.fake.spawn = spawn_and_listen
        with self.assertRaisesRegex(g.GateError, "a new listener appeared off loopback since the start: 0.0.0.0:31337"):
            launcher.up()
        self.assertEqual(g.find_run(launcher.cfg).state["status"], "stopped")

    def test_a_listener_that_was_there_before_the_start_is_not_blamed_on_the_run(self):
        self.fake.foreign = {("0.0.0.0", 22)}
        launcher, _ = self.launcher()
        self.assertEqual(launcher.up().state["status"], "up")

    def test_a_run_can_be_given_its_name_and_an_existing_name_is_refused(self):
        launcher, _ = self.launcher(GATE_RUN_NAME="gate-one")
        run = launcher.up()
        self.assertEqual(run.state["run"], "gate-one")
        self.assertEqual(os.path.basename(run.dir), "gate-one")
        self.assertEqual(g.find_run(launcher.cfg, "gate-one").dir, run.dir)
        launcher.down(run)
        with self.assertRaisesRegex(g.GateError, "a run named gate-one exists already"):
            launcher.preflight()

    def test_the_short_run_bound_is_two_rounds_of_fifty_three(self):
        cfg = g.Config({"GATE_ROUNDS": "2"})
        self.assertEqual((cfg.end_height, cfg.sdk_max_height), (106, 107))
        self.assertEqual(g.Config({"GATE_ROUNDS": "1"}).end_height, 53)


    # -- the binary of a recorded run ----------------------------------------------------------

    def binary(self, name):
        """An executable of its own under the test directory (a copy of /bin/true), the path an operator would give."""
        directory = os.path.join(self.tmp.name, name)
        os.makedirs(directory)
        path = os.path.join(directory, "heartwood")
        with open("/bin/true", "rb") as source, open(path, "wb") as target:
            target.write(source.read())
        os.chmod(path, 0o755)
        return path

    def later_launcher(self, first, **extra):
        """A launcher of a later command on the same host: the runs directory and the ports of `first`, and nothing else
        (no GATE_HEARTWOOD unless `extra` gives one, no CARGO_TARGET_DIR)."""
        env = {name: first.cfg_env[name] for name in ("GATE_RUNS", "GATE_PREFIX", "GATE_PORT_RANGE")}
        env.update(extra)
        out = Quiet()
        return g.Launcher(g.Config(env), self.fake, out), out

    def started_with(self, binary):
        env = test_env(self.tmp.name, GATE_HEARTWOOD=binary, GATE_ENDPOINT_CMD="off")
        launcher = g.Launcher(g.Config(env), self.fake, Quiet())
        launcher.cfg_env = env
        run = launcher.up()
        self.assertEqual(run.state["heartwood"], binary)
        return launcher, run

    def last_stop(self):
        stops = [c for c in self.fake.calls if c[1:2] == ["devnet"] and c[-1] == "stop"]
        self.assertTrue(stops, "the devnet was not stopped")
        return stops[-1]

    def test_down_stops_a_run_with_the_binary_that_started_it_without_any_variable(self):
        binary = self.binary("custom")
        first, run = self.started_with(binary)
        later, _ = self.later_launcher(first)
        self.assertNotEqual(later.cfg.heartwood, binary)  # the default would have been used before
        later.down(g.find_run(later.cfg))
        self.assertEqual(self.last_stop()[0], binary)
        self.assertEqual(g.find_run(later.cfg).state["status"], "stopped")

    def test_the_command_line_down_uses_the_recorded_binary_too(self):
        binary = self.binary("custom")
        first, run = self.started_with(binary)
        env = {name: first.cfg_env[name] for name in ("GATE_RUNS", "GATE_PREFIX", "GATE_PORT_RANGE")}
        with mock.patch.object(g, "System", lambda: self.fake), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(g.main(["--run", run.dir, "down"], env), 0)
        self.assertEqual(self.last_stop()[0], binary)

    def test_the_recorded_binary_wins_over_a_different_one_named_at_down(self):
        binary, other = self.binary("custom"), self.binary("other")
        first, run = self.started_with(binary)
        later, _ = self.later_launcher(first, GATE_HEARTWOOD=other)
        self.assertEqual(later.cfg.heartwood, other)
        later.down(g.find_run(later.cfg))
        self.assertEqual(self.last_stop()[0], binary)
        self.assertNotIn(other, [c[0] for c in self.fake.calls if c[1:2] == ["devnet"]])

    def test_the_forgers_are_stopped_with_the_recorded_binary_by_a_launcher_that_was_not_given_it(self):
        binary = self.binary("custom")
        first, run = self.started_with(binary)
        later, _ = self.later_launcher(first)
        later.stop_forgers(g.find_run(later.cfg))
        self.assertEqual(self.fake.calls[-1][0], binary)
        self.assertEqual(self.fake.calls[-1][-2:], ["--role", "forger"])
        later.down(g.find_run(later.cfg))

    def test_a_run_recorded_without_a_binary_is_stopped_with_the_one_the_environment_names(self):
        binary, other = self.binary("custom"), self.binary("other")
        first, run = self.started_with(binary)
        del run.state["heartwood"]  # a run of an earlier version of the launcher
        run.save()
        later, out = self.later_launcher(first, GATE_HEARTWOOD=other)
        later.down(g.find_run(later.cfg))
        self.assertEqual(self.last_stop()[0], other)
        self.assertNotIn("executable file", out.text)

    def test_a_recorded_binary_that_is_gone_falls_back_and_says_so(self):
        binary, other = self.binary("custom"), self.binary("other")
        first, run = self.started_with(binary)
        os.unlink(binary)
        later, out = self.later_launcher(first, GATE_HEARTWOOD=other)
        later.down(g.find_run(later.cfg))
        self.assertEqual(self.last_stop()[0], other)
        self.assertIn(f"the binary this run was started with ({binary}) is not an executable file; using {other}", out.text)

    def test_a_recorded_binary_that_is_there_but_not_executable_falls_back_and_says_so(self):
        binary, other = self.binary("custom"), self.binary("other")
        first, run = self.started_with(binary)
        os.chmod(binary, 0o644)
        later, out = self.later_launcher(first, GATE_HEARTWOOD=other)
        later.down(g.find_run(later.cfg))
        self.assertEqual(self.last_stop()[0], other)
        self.assertIn(f"the binary this run was started with ({binary}) is not an executable file; using {other}", out.text)
        self.assertNotIn("not there", out.text)

    def test_a_launcher_that_handled_a_run_with_a_recorded_binary_does_not_pass_it_to_a_run_without_one(self):
        binary, other = self.binary("custom"), self.binary("other")
        first, run = self.started_with(binary)
        first.down(run)
        second, older = self.started_with(self.binary("second"))
        del older.state["heartwood"]  # a run of an earlier version of the launcher
        older.save()
        later, _ = self.later_launcher(first, GATE_HEARTWOOD=other)
        later.stop_forgers(g.find_run(later.cfg, run.dir))
        self.assertEqual(self.fake.calls[-1][0], binary)
        later.stop_forgers(g.find_run(later.cfg, older.dir))
        self.assertEqual(self.fake.calls[-1][0], other)
        self.assertEqual(later.cfg.heartwood, other)

    def test_a_stop_that_fails_for_a_missing_binary_names_the_path_it_used(self):
        binary = self.binary("custom")
        first, run = self.started_with(binary)
        os.unlink(binary)
        real_run = self.fake.run
        self.fake.run = lambda argv, env=None, timeout=300: (127, f"No such file or directory: {argv[0]!r}") if not os.path.exists(argv[0]) else real_run(argv, env, timeout)
        later, out = self.later_launcher(first)  # nothing else to fall back to: the default under ./target
        missing = later.cfg.heartwood
        with self.assertRaises(g.GateError) as caught:
            later.down(g.find_run(later.cfg))
        self.assertIn(f"devnet stop failed (exit 127) with {missing}", str(caught.exception))
        self.assertIn(f"({binary}) is not an executable file; using {missing}", out.text)
        self.assertEqual(g.find_run(later.cfg).state["status"], "stop-failed")
        # the operator names a binary that exists and the run stops
        self.fake.run = real_run
        again, _ = self.later_launcher(first, GATE_HEARTWOOD=self.binary("rebuilt"))
        again.down(g.find_run(again.cfg))
        self.assertEqual(g.find_run(again.cfg).state["status"], "stopped")


if __name__ == "__main__":
    unittest.main(verbosity=2)
