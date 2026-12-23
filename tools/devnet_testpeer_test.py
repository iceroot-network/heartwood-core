#!/usr/bin/env python3
"""Tests of tools/devnet_testpeer.py, over a devnet tree of plain files in a temporary directory (the manifest and each
node's files as `heartwood devnet init` writes them, cut by the real partition tool), relays' APIs played by loopback
HTTP servers that answer in the shapes of the API's examples, a `sleep` child in place of the relay, and a socket table
and a relay log written as the kernel and the node write them. No node is started.

    python3 -W error -B tools/devnet_testpeer_test.py
"""

import http.server
import io
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import devnet_partition  # noqa: E402
import devnet_testpeer as P  # noqa: E402

PREFIX = "127.77.0"


def address(k):
    return f"{PREFIX}.{10 + k}"


def node_id(k):
    return f"{k:02x}" * 32


class Tree:
    """A five-node devnet tree whose relays each name `node<k>/partition.deny`."""

    def __init__(self, nodes=5):
        self.root = tempfile.mkdtemp(prefix="devnet-testpeer-")
        entries = []
        for k in range(1, nodes + 1):
            node = self.node(k)
            for name in ("config/crypto", "data/database", "data/run", "data/forger", "log", "cache", "temp"):
                os.makedirs(os.path.join(node, name))
            devnet = {"addressing": "alias", "address": address(k), "denyFile": self.deny(k)}
            p2p = {"package": "heartwood-p2p", "options": {"remoteAccess": [address(k)], "devnet": devnet,
                                                           "minimumValidatorReach": 1}}
            api = {"package": "heartwood-api", "options": {"server": {"http": {"host": address(k), "port": 27669}}}}
            app = {"core": {"plugins": []},
                   "relay": {"plugins": [{"package": "heartwood-logger"}, p2p, {"package": "heartwood-blockchain"}, api]},
                   "forger": {"plugins": [{"package": "heartwood-logger"}]}}
            self.write(k, "config/app.json", json.dumps(app))
            self.write(k, "config/.env", f"# A devnet node\nHEARTWOOD_LOG_LEVEL=debug\nHEARTWOOD_P2P_HOST={address(k)}\n"
                                         "HEARTWOOD_P2P_PORT=27668\n")
            others = [{"ip": address(j), "port": 27668, "nodeId": node_id(j)} for j in range(1, nodes + 1) if j != k]
            self.write(k, "config/peers.json", json.dumps({"list": others}))
            self.write(k, "config/config.json", json.dumps({"token": f"node{k}", "network": "devnet"}))
            self.write(k, "config/node-key.json", "the node key of node %d" % k)
            self.write(k, "config/validators.json", "the validators' keys of node %d" % k)
            self.write(k, "config/genesis-manifest.json", "{}")
            self.write(k, "config/crypto/milestones.json", "[]")
            self.write(k, "data/database/blockchain.db", "the store of node %d" % k)
            self.write(k, "data/finality-anchor.json", "{}")
            self.write(k, "data/run/relay.pid", "4242\n")
            self.write(k, "data/forger/signing-record.json", "{}")
            entries.append({"node": k, "address": address(k), "forgerAddress": address(k), "nodeId": node_id(k)})
        manifest = {"format": 1, "network": "devnet", "addressPrefix": PREFIX, "core": False, "nodes": entries}
        with open(os.path.join(self.root, "devnet.json"), "w", encoding="utf-8") as handle:
            json.dump(manifest, handle)

    def node(self, k):
        return os.path.join(self.root, f"node{k}")

    def deny(self, k):
        return os.path.join(self.node(k), "partition.deny")

    def write(self, k, name, text):
        with open(os.path.join(self.node(k), name), "w", encoding="utf-8") as handle:
            handle.write(text)

    def read(self, k, name):
        with open(os.path.join(self.node(k), name), encoding="utf-8") as handle:
            return handle.read()

    def partition(self, *argv):
        assert devnet_partition.run(list(argv) + ["--dir", self.root], out=io.StringIO()) == 0

    def remove(self):
        shutil.rmtree(self.root)


class Chains:
    """Two relays' chains: the same blocks up to `fork`, then each its own; node N's finalized height steps through
    `finalized` (the last value stays)."""

    def __init__(self, fork, tips, finalized):
        self.fork, self.tips, self.finalized = fork, tips, list(finalized)
        self.status_reads = {k: 0 for k in tips}

    def block_hash(self, k, height):
        side = "common" if height <= self.fork else f"node{k}"
        return f"{side}-{height}".encode().hex().ljust(64, "0")

    def answer(self, k, route, body):
        network = {"blockchain": "iceroot", "network": "devnet"}
        if route == "/api/network/list":
            return {"network_identifiers": [network]}
        assert body["network_identifier"] == network
        if route == "/api/finality/status":
            reads = self.status_reads[k]
            self.status_reads[k] += 1
            finalized = self.finalized[min(reads, len(self.finalized) - 1)] if k == min(self.tips) else 1
            tip = {"index": self.tips[k], "hash": self.block_hash(k, self.tips[k])}
            return {"block_identifier": tip, "timestamp": 1767228000000, "mode": "enforced",
                    "finalized_height": finalized, "counters": None}
        if route == "/api/block":
            height = body["block_identifier"]["index"]
            block = {"block_identifier": {"index": height, "hash": self.block_hash(k, height)},
                     "parent_block_identifier": {"index": height - 1, "hash": self.block_hash(k, height - 1)},
                     "timestamp": 1767225600000 + 8000 * height, "transactions": []}
            return {"block": block}
        raise AssertionError(route)


def free_port(host):
    with socket.socket() as probe:
        probe.bind((host, 0))
        return probe.getsockname()[1]


class Apis:
    """Loopback HTTP servers at the relays' addresses of `chains`, on one port."""

    def __init__(self, chains):
        self.port = free_port(address(1))
        self.servers = []
        for k in chains.tips:
            class Handler(http.server.BaseHTTPRequestHandler):
                number = k

                def do_POST(self):
                    body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    data = json.dumps(chains.answer(self.number, self.path, body)).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)

                def log_message(self, *_):
                    pass

            server = http.server.ThreadingHTTPServer((address(k), self.port), Handler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.servers.append(server)

    def close(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()


class Tuned(unittest.TestCase):
    """The tool's timings and tables shortened for a test, and put back after it."""

    TUNED = {"POLL_SECONDS": 0.01, "WATCH_SECONDS": 0.05, "STOP_SECONDS": 5.0}

    def setUp(self):
        self.saved = {name: getattr(P, name) for name in ("POLL_SECONDS", "WATCH_SECONDS", "STOP_SECONDS",
                                                          "SLOT_SECONDS", "MAX_SLOTS", "API_PORT", "TCP_TABLES",
                                                          "FREEZE_SECONDS")}
        for name, value in self.TUNED.items():
            setattr(P, name, value)
        self.tree = Tree()
        self.started = []

    def tearDown(self):
        for process in self.started:
            if process.poll() is None:
                process.kill()
                process.wait()
        for name, value in self.saved.items():
            setattr(P, name, value)
        self.tree.remove()


def sanction_line(stamp, text):
    return f"[2026-11-17 {stamp}] INFO: Finality conflict sanction: {text}"


K1 = "peer {ip} (node {node}) holds a chain without the local finalized block; nothing is taken from it, " \
     "and its fetch is answered for 60 s"
K2 = "peer {ip} (node {node}) is disconnected for 600 s (finality_conflict)"
K4 = "node {node} may connect again"


def socket_row(local, remote, state):
    """A row of /proc/net/tcp: the addresses in the kernel's little-endian hex, the port in big-endian hex."""
    def entry(text):
        host, port = text.rsplit(":", 1)
        packed = socket.inet_aton(host)
        return "%08X:%04X" % (int.from_bytes(packed, "little"), int(port))
    return f"   0: {entry(local)} {entry(remote)} {state} 00000000:00000000 00:00000000 00000000  1000        0 1 1"


def socket_table(rows):
    header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
    return "\n".join([header] + rows) + "\n"


class TestPeer(Tuned):

    def test_the_source_is_the_one_node_cut_from_the_node_under_test(self):
        _, nodes = P.read_devnet(self.tree.root)
        self.tree.partition("apply", "--isolate", "5")
        self.assertEqual(P.choose_source(self.tree.root, nodes, 3), 5)
        self.assertEqual(P.choose_source(self.tree.root, nodes, 5, copy=2), 2)
        for under_test, copy in ((3, 3), (3, 9), (9, None)):
            with self.assertRaises(P.Refused):
                P.choose_source(self.tree.root, nodes, under_test, copy)
        self.tree.partition("apply", "--isolate", "4,5")
        with self.assertRaisesRegex(P.Refused, "cut 2 node"):
            P.choose_source(self.tree.root, nodes, 3)
        self.tree.partition("heal")
        with self.assertRaisesRegex(P.Refused, "cut 0 node"):
            P.choose_source(self.tree.root, nodes, 3)

    def test_it_waits_for_a_finalized_height_above_the_fork_point(self):
        chains = Chains(fork=10, tips={3: 20, 5: 14}, finalized=[8, 10, 12])
        apis = Apis(chains)
        self.addCleanup(apis.close)
        P.API_PORT = apis.port
        _, nodes = P.read_devnet(self.tree.root)
        api = P.Api(nodes)
        self.assertEqual(P.fork_height(api, 3, 5, 14), 10)
        found = P.wait_for_finality(api, 3, 5, lambda: False, sleep=lambda _: None)
        self.assertEqual(found, (10, 12))
        self.assertEqual(chains.status_reads[3], 3, "two polls at or below the fork point, then one above it")
        # A chain that is a prefix of the other forks at its tip.
        self.assertEqual(P.fork_height(P.Api(nodes), 3, 5, 9), 9)
        # Stopped: no answer.
        self.assertIsNone(P.wait_for_finality(api, 3, 5, lambda: True))

    def test_node_six_is_derived_from_the_source_with_its_own_address_and_one_peer(self):
        self.tree.partition("apply", "--isolate", "5")
        target = self.tree.node(6)
        P.copy_node(self.tree.node(5), target)
        _, nodes = P.read_devnet(self.tree.root)
        self.assertEqual(P.derive_copy(target, PREFIX, 3, nodes), address(6))
        six = lambda name: os.path.join(target, name)
        # The keys stay with node 5; the run directory and the forger's record are not copied.
        for left in ("config/node-key.json", "config/validators.json", "data/run", "data/forger"):
            self.assertFalse(os.path.lexists(six(left)), left)
        for kept in ("data/database/blockchain.db", "data/finality-anchor.json", "config/crypto/milestones.json",
                     "config/genesis-manifest.json"):
            with open(six(kept), encoding="utf-8") as handle, \
                    open(os.path.join(self.tree.node(5), kept), encoding="utf-8") as original:
                self.assertEqual(handle.read(), original.read(), kept)
        for name in ("log", "cache", "temp"):
            self.assertEqual(os.listdir(six(name)), [])
        app = P.read_json(six("config/app.json"))
        p2p = P.relay_p2p(app)
        self.assertEqual(p2p["devnet"], {"addressing": "alias", "address": address(6), "frozen": True})
        self.assertEqual(p2p["remoteAccess"], [f"{PREFIX}.116"])
        self.assertIs(p2p["disableDiscovery"], False, "discovery on: the copy accepts node N again after its period")
        self.assertEqual(p2p["minimumValidatorReach"], 1, "the source's other options are kept")
        self.assertEqual(app["relay"]["plugins"][3]["options"]["server"]["http"]["host"], address(6))
        self.assertEqual(P.read_json(six("config/peers.json")),
                         {"list": [{"ip": address(3), "port": 27668, "nodeId": node_id(3)}]})
        self.assertEqual(P.read_json(six("config/config.json")), {"token": "node6", "network": "devnet"})
        env = P.node_env(target)
        self.assertEqual(env["HEARTWOOD_P2P_HOST"], address(6))
        self.assertEqual(env["HEARTWOOD_PATH_DATA"], six("data"))
        self.assertEqual(env["HEARTWOOD_LOG_LEVEL"], "debug")
        # The source is unchanged.
        self.assertEqual(self.tree.read(5, "config/node-key.json"), "the node key of node 5")
        self.assertIn(address(5), self.tree.read(5, "config/.env"))

    def test_any_configuration_file_with_key_in_its_name_stays_with_its_node(self):
        # Key files besides the node key and the validators' keys, at the top and one directory down.
        self.tree.write(5, "config/forger-Keys.json", "a key file of node 5")
        os.makedirs(os.path.join(self.tree.node(5), "config", "keystore"))
        self.tree.write(5, "config/keystore/consensus.json", "a key file of node 5")
        self.tree.write(5, "config/crypto/network-key.json", "a key file of node 5")
        target = self.tree.node(6)
        P.copy_node(self.tree.node(5), target)
        for left in ("config/forger-Keys.json", "config/keystore", "config/crypto/network-key.json"):
            self.assertFalse(os.path.lexists(os.path.join(target, left)), left)
        for kept in ("config/crypto/milestones.json", "config/genesis-manifest.json", "config/peers.json"):
            self.assertTrue(os.path.exists(os.path.join(target, kept)), kept)

    def test_the_report_lists_the_events_in_order(self):
        path = os.path.join(self.tree.root, "testpeer.json")
        report = P.Report(path, 5)
        report.write()
        self.assertEqual(P.read_json(path), {"events": [], "source": 5, "copy": "node6", "fork_height": None,
                                             "finalized_height": None})
        report.set(fork_height=10, finalized_height=12)
        for name, unix in (("healed", 1767225700.0), ("connected", 1767225701.5), ("first_request", 1767225702.25),
                           ("disconnected", 1767225762.25)):
            report.event(name, unix)
        written = P.read_json(path)
        self.assertEqual([(e["event"], e["unix"]) for e in written["events"]],
                         [("healed", 1767225700.0), ("connected", 1767225701.5), ("first_request", 1767225702.25),
                          ("disconnected", 1767225762.25)])
        self.assertEqual((written["fork_height"], written["finalized_height"]), (10, 12))
        self.assertEqual([n for n in os.listdir(self.tree.root) if n.startswith("testpeer.json.")], [])

    def test_the_log_reader_maps_the_sanction_lines_to_events(self):
        path = os.path.join(self.tree.node(3), "log", "node3-devnet-relay-current.log")
        earlier = sanction_line("10:00:00.000", K1.format(ip=address(6), node="ab" * 32)) + "\n"
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(earlier)
        log = P.SanctionLog(path, address(6), P.SanctionLog.size_of(path))
        mine, other = "cd" * 32, "ef" * 32
        lines = [
            "[2026-11-17 10:00:01.000] INFO: Received new block forged by validator genesis_3 (#3) at height 90",
            sanction_line("10:00:02.000", K1.format(ip=address(4), node=other)),
            sanction_line("10:00:03.500", K1.format(ip=address(6), node=mine)),
            sanction_line("10:00:30.000", K1.format(ip=address(6), node=mine)),
            sanction_line("10:01:03.500", K2.format(ip=address(6), node=mine)),
            sanction_line("10:01:04.000", K4.format(node=other)),
            sanction_line("10:01:05.000", K1.format(ip=address(6), node=mine)),
            sanction_line("10:11:03.500", K4.format(node=mine)),
        ]
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
            handle.write(sanction_line("10:11:05.125", K1.format(ip=address(6), node=mine))[:40])
        base = 1794909600     # 2026-11-17 10:00:00 UTC
        self.assertEqual(log.read(), [("first_request", base + 3.5), ("disconnected", base + 63.5)])
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(sanction_line("10:11:05.125", K1.format(ip=address(6), node=mine))[40:] + "\n")
        self.assertEqual(log.read(), [("refused", base + 665.125)])
        self.assertEqual(log.read(), [])
        # A new live file (the old one rotated) is read from its start.
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(sanction_line("10:20:00.000", K2.format(ip=address(6), node=mine)) + "\n")
        self.assertEqual(log.read(), [("disconnected", base + 1200.0)])

    def test_the_sessions_are_read_from_the_socket_table(self):
        tcp, tcp6 = (os.path.join(self.tree.root, name) for name in ("tcp", "tcp6"))
        listen = socket_row(address(6) + ":27668", "0.0.0.0:0", "0A")
        waiting = socket_row(address(6) + ":40000", address(3) + ":27668", "06")
        others = socket_row(address(5) + ":40001", address(3) + ":27668", "01")
        with open(tcp, "w", encoding="ascii") as handle:
            handle.write(socket_table([listen, waiting, others]))
        with open(tcp6, "w", encoding="ascii") as handle:
            handle.write(socket_table([]))
        self.assertFalse(P.has_session(address(6), address(3), (tcp, tcp6)))
        with open(tcp, "a", encoding="ascii") as handle:
            handle.write(socket_row(address(3) + ":27668", address(6) + ":40002", "01") + "\n")
        self.assertTrue(P.has_session(address(6), address(3), (tcp, tcp6)))
        self.assertFalse(P.has_session(address(6), address(4), (tcp, tcp6)))
        # A v4-mapped address in the IPv6 table.
        mapped = "0000000000000000FFFF0000" + "%08X" % int.from_bytes(socket.inet_aton(address(6)), "little")
        self.assertEqual(P.table_address(mapped + ":9C40"), address(6))
        self.assertEqual(P.table_address("0100007F:6984"), "127.0.0.1")

    def fake_heartwood(self, relay_lines=(), frozen=True):
        """A stand-in for the binary: it notes its arguments, writes a node key file where its environment says, and
        for `relay run` writes the freeze's start line into its own relay log (unless `frozen` is false: a build
        without the devnet feature), appends `relay_lines` to node 3's relay log and becomes `sleep 600`, with no
        child process of its own before that."""
        path = os.path.join(self.tree.root, "fake-heartwood")
        self.argv_log = os.path.join(self.tree.root, "fake-heartwood.argv")
        lines = os.path.join(self.tree.root, "fake-relay-lines")
        with open(lines, "w", encoding="utf-8") as handle:
            handle.write("".join(line + "\n" for line in relay_lines))
        node3_log = os.path.join(self.tree.node(3), "log", "node3-devnet-relay-current.log")
        script = "\n".join([
            "#!/bin/sh",
            f"printf '%s\\n' \"$*\" >> '{self.argv_log}'",
            'case "$1 $2" in',
            '  "config node-key") echo "{}" > "$HEARTWOOD_PATH_CONFIG/node-key.json" ;;',
            '  "relay run")' + (' [ -z "$HEARTWOOD_PATH_LOG" ] ||'
                                f" echo '[2026-11-17 10:00:00.000] WARNING: {P.FREEZE_LINE}'"
                                ' >> "$HEARTWOOD_PATH_LOG/node6-devnet-relay-current.log";' if frozen else ""),
            # Builtins only before the exec: a shell that waits for a child when the tool's SIGINT comes waits on and
            # lives, so the relay would outlive the tool for a reason of the stand-in's own.
            f"    while IFS= read -r line; do printf '%s\\n' \"$line\"; done < '{lines}' >> '{node3_log}'; exec sleep 600 ;;",
            "esac",
            "exit 0",
            "",
        ])
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(script)
        os.chmod(path, 0o755)
        return path

    def test_the_relay_it_started_is_stopped_by_its_recorded_pid(self):
        binary = self.fake_heartwood()
        target = self.tree.node(5)
        record = os.path.join(target, "testpeer-relay.pid")
        process = P.start_relay(binary, target, dict(os.environ))
        self.started.append(process)
        written = P.read_json(record)
        self.assertEqual(written["pid"], process.pid)
        self.assertEqual(written["start"], P.start_time(process.pid))
        self.assertIn("stopped by SIGINT", P.stop_relay(record))
        self.assertEqual(process.wait(5), -signal.SIGINT)
        self.assertIn("was not running", P.stop_relay(record))
        # A record whose start time is not the running process's names another process: nothing is signalled.
        other = P.start_relay(binary, target, dict(os.environ))
        self.started.append(other)
        written = P.read_json(record)
        P.write_whole(record, json.dumps({"pid": other.pid, "start": written["start"] + 1}))
        self.assertIn("was not running", P.stop_relay(record))
        time.sleep(0.2)
        self.assertIsNone(other.poll(), "a process with another start time is not signalled")
        P.write_whole(record, json.dumps(written))
        self.assertIn("stopped by SIGINT", P.stop_relay(record, other))

    def test_a_run_heals_starts_the_frozen_copy_and_reports_the_sanction(self):
        chains = Chains(fork=10, tips={3: 20, 5: 14}, finalized=[12])
        apis = Apis(chains)
        self.addCleanup(apis.close)
        P.API_PORT = apis.port
        P.SLOT_SECONDS, P.MAX_SLOTS = 0.01, 200
        tcp = os.path.join(self.tree.root, "tcp")
        with open(tcp, "w", encoding="ascii") as handle:
            handle.write(socket_table([socket_row(address(6) + ":40000", address(3) + ":27668", "01")]))
        P.TCP_TABLES = (tcp,)
        self.tree.partition("apply", "--isolate", "5")
        mine = "cd" * 32
        binary = self.fake_heartwood([sanction_line("10:00:03.500", K1.format(ip=address(6), node=mine)),
                                      sanction_line("10:01:03.500", K2.format(ip=address(6), node=mine))])
        report = os.path.join(self.tree.root, "testpeer.json")
        out, err = io.StringIO(), io.StringIO()
        code = P.run(["run", "--dir", self.tree.root, "--node", "3", "--report", report, "--heartwood", binary],
                     out=out, err=err)
        self.assertEqual(code, 0, err.getvalue())
        written = P.read_json(report)
        events = [(e["event"], e["unix"]) for e in written["events"]]
        self.assertEqual(events[0][0], "healed", "the heal comes first")
        base = 1794909600
        self.assertEqual(sorted(name for name, _ in events[1:]), ["connected", "disconnected", "first_request"])
        self.assertIn(("first_request", base + 3.5), events)
        self.assertIn(("disconnected", base + 63.5), events)
        self.assertEqual((written["source"], written["copy"], written["fork_height"], written["finalized_height"]),
                         (5, "node6", 10, 12))
        for k in range(1, 6):
            self.assertEqual(self.tree.read(k, "partition.deny"), "", f"node {k} is healed")
        with open(self.argv_log, encoding="utf-8") as handle:
            calls = handle.read().splitlines()
        root = self.tree.root
        self.assertEqual(calls, [f"devnet --dir {root} stop --node 5 --role relay",
                                 f"devnet --dir {root} start --node 5 --role relay --keep-epoch",
                                 "config node-key --token node6 --network devnet",
                                 "relay run --token node6 --network devnet"])
        six = os.path.join(root, "node6")
        self.assertTrue(os.path.exists(os.path.join(six, "config", "node-key.json")), "the key is the copy's own")
        self.assertIs(P.relay_p2p(P.read_json(os.path.join(six, "config", "app.json")))["devnet"]["frozen"], True)
        pid = P.read_json(os.path.join(six, "testpeer-relay.pid"))["pid"]
        self.assertIsNone(P.start_time(pid), "the relay it started is stopped")
        self.assertIn("stopped by SIGINT", out.getvalue())
        # A second run finds node 6 there and is refused.
        again = P.run(["run", "--dir", root, "--node", "3", "--report", report, "--heartwood", binary],
                      out=io.StringIO(), err=io.StringIO())
        self.assertEqual(again, P.REFUSED)

    def prepared_run(self, **fake):
        """A devnet cut at node 5, the APIs of nodes 3 and 5 and a session in the socket table: (binary, report)."""
        chains = Chains(fork=10, tips={3: 20, 5: 14}, finalized=[12])
        apis = Apis(chains)
        self.addCleanup(apis.close)
        P.API_PORT = apis.port
        P.SLOT_SECONDS, P.MAX_SLOTS = 0.01, 200
        tcp = os.path.join(self.tree.root, "tcp")
        with open(tcp, "w", encoding="ascii") as handle:
            handle.write(socket_table([socket_row(address(6) + ":40000", address(3) + ":27668", "01")]))
        P.TCP_TABLES = (tcp,)
        self.tree.partition("apply", "--isolate", "5")
        return self.fake_heartwood(**fake), os.path.join(self.tree.root, "testpeer.json")

    def calls(self):
        try:
            with open(self.argv_log, encoding="utf-8") as handle:
                return handle.read().splitlines()
        except FileNotFoundError:
            return []

    def run_until(self, binary, report, stopping):
        args = types.SimpleNamespace(dir=self.tree.root, node=3, report=report, copy=None, heartwood=binary)
        out = io.StringIO()
        self.assertEqual(P.run_peer(args, stopping, out), 0)
        return out.getvalue()

    def test_a_stop_after_the_copy_heals_nothing_and_starts_no_relay(self):
        binary, report = self.prepared_run()
        six = self.tree.node(6)
        out = self.run_until(binary, report, lambda: os.path.exists(six))
        self.assertIn("stopped after the copy", out)
        root = self.tree.root
        self.assertEqual(self.calls(), [f"devnet --dir {root} stop --node 5 --role relay",
                                        f"devnet --dir {root} start --node 5 --role relay --keep-epoch"])
        self.assertNotEqual(self.tree.read(5, "partition.deny"), "", "not healed")
        self.assertEqual(P.read_json(report)["events"], [])
        self.assertFalse(os.path.exists(os.path.join(six, "testpeer-relay.pid")))

    def test_a_stop_after_the_heal_starts_no_relay(self):
        binary, report = self.prepared_run()
        healed = lambda: all(self.tree.read(k, "partition.deny") == "" for k in range(1, 6))
        out = self.run_until(binary, report, healed)
        self.assertIn("stopped after the heal", out)
        self.assertEqual([e["event"] for e in P.read_json(report)["events"]], ["healed"])
        self.assertFalse(any(call.startswith(("config", "relay")) for call in self.calls()), self.calls())
        self.assertFalse(os.path.exists(os.path.join(self.tree.node(6), "testpeer-relay.pid")))

    def test_a_stop_before_the_relay_s_start_starts_no_relay(self):
        binary, report = self.prepared_run()
        key = os.path.join(self.tree.node(6), "config", "node-key.json")
        out = self.run_until(binary, report, lambda: os.path.exists(key))
        self.assertIn("stopped before the relay's start", out)
        self.assertEqual(self.calls()[-1], "config node-key --token node6 --network devnet")
        self.assertFalse(os.path.exists(os.path.join(self.tree.node(6), "testpeer-relay.pid")))

    def test_a_copy_that_does_not_log_the_freeze_is_stopped_and_never_reported_connected(self):
        P.FREEZE_SECONDS = 0.5
        binary, report = self.prepared_run(frozen=False)
        err = io.StringIO()
        code = P.run(["run", "--dir", self.tree.root, "--node", "3", "--report", report, "--heartwood", binary],
                     out=io.StringIO(), err=err)
        self.assertEqual(code, P.IO_ERROR)
        self.assertIn("no freeze line", err.getvalue())
        self.assertEqual([e["event"] for e in P.read_json(report)["events"]], ["healed"], "no session reported")
        pid = P.read_json(os.path.join(self.tree.node(6), "testpeer-relay.pid"))["pid"]
        self.assertIsNone(P.start_time(pid), "the unfrozen relay is stopped")

    def test_the_copy_s_relay_ends_when_the_tool_is_killed(self):
        binary = self.fake_heartwood()
        target = self.tree.node(5)
        record = os.path.join(target, "testpeer-relay.pid")
        code = ("import os, sys, time; sys.path.insert(0, sys.argv[1]); import devnet_testpeer as P; "
                "P.start_relay(sys.argv[2], sys.argv[3], dict(os.environ)); print('started', flush=True); "
                "time.sleep(600)")
        tool = subprocess.Popen([sys.executable, "-B", "-c", code, HERE, binary, target], stdout=subprocess.PIPE,
                                text=True)
        self.started.append(tool)
        self.assertEqual(tool.stdout.readline().strip(), "started")
        tool.stdout.close()
        written = P.read_json(record)
        pid = written["pid"]
        self.assertEqual(P.start_time(pid), written["start"], "the relay runs")
        tool.kill()
        tool.wait()
        deadline = time.monotonic() + 5
        while P.start_time(pid) is not None and time.monotonic() < deadline:
            time.sleep(0.05)
        alive = P.start_time(pid) == written["start"]
        if alive:
            os.kill(pid, signal.SIGKILL)
        self.assertFalse(alive, "the kernel stopped the relay when the tool was killed")

    def test_a_core_devnet_and_a_missing_relay_are_refused(self):
        self.tree.partition("apply", "--isolate", "5")
        report = os.path.join(self.tree.root, "testpeer.json")
        argv = ["run", "--dir", self.tree.root, "--node", "3", "--report", report]
        err = io.StringIO()
        # Node 5's relay PID names no running process: no binary to take.
        self.tree.write(5, "data/run/relay.pid", "%d\n" % (2 ** 22 + 7))
        self.assertEqual(P.run(argv, out=io.StringIO(), err=err), P.REFUSED)
        self.assertIn("--heartwood", err.getvalue())
        manifest = P.read_json(os.path.join(self.tree.root, "devnet.json"))
        manifest["core"] = True
        P.write_whole(os.path.join(self.tree.root, "devnet.json"), json.dumps(manifest))
        self.assertEqual(P.run(argv + ["--heartwood", "/bin/true"], out=io.StringIO(), err=io.StringIO()), P.REFUSED)
        self.assertFalse(os.path.exists(report), "nothing written")
        self.assertFalse(os.path.exists(self.tree.node(6)))


class Executable(unittest.TestCase):

    def test_the_tool_is_one_executable_word(self):
        tool = os.path.join(HERE, "devnet_testpeer.py")
        self.assertTrue(os.access(tool, os.X_OK))
        done = subprocess.run([tool, "--help"], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("run", done.stdout)


if __name__ == "__main__":
    unittest.main()
