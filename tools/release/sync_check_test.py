#!/usr/bin/env python3
"""Tests of sync_check.py against fake relays: two local HTTP servers (standard library, loopback, an ephemeral
port each) that answer the three routes the tool reads, from a table of block ids each test sets up. Nothing
leaves the machine and no real node is involved."""

import contextlib
import hashlib
import http.server
import io
import json
import os
import subprocess
import sys
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import sync_check as S  # noqa: E402

NETWORK = "iceroot-test"
CHAIN_ID = 27668


def block_id(height, branch="main"):
    return hashlib.sha256(("%s/%d" % (branch, height)).encode()).hexdigest()


class Node:
    """One fake relay. `tip` rises by `rate` blocks on every /network/status it answers; `branch_from` makes every
    block from that height on a block of another branch."""

    def __init__(self, tip, finalized=None, rate=0, synced=True, branch="main", branch_from=None, network=NETWORK,
                 chain_id=CHAIN_ID, genesis=None, down=False, status_code=200, hide_blocks=False):
        self.tip, self.finalized, self.rate, self.synced = tip, finalized, rate, synced
        self.branch, self.branch_from = branch, branch_from
        self.network, self.chain_id = network, chain_id
        self.genesis = genesis or block_id(1)
        self.down, self.status_code, self.hide_blocks = down, status_code, hide_blocks
        self.requests = []
        self.lock = threading.Lock()

    def hash_at(self, height):
        if height == 1:
            return self.genesis
        if self.branch_from is not None and height >= self.branch_from:
            return block_id(height, self.branch)
        return block_id(height)

    def handle(self, path, body):
        """Return (http status, object)."""
        with self.lock:
            self.requests.append((path, body))
            if self.status_code != 200:
                return self.status_code, {"code": 9999, "message": "broken", "retriable": True}
            if path == "/api/network/list":
                return 200, {"network_identifiers": [{"blockchain": "iceroot", "network": self.network}]}
            ident = body.get("network_identifier")
            if ident != {"blockchain": "iceroot", "network": self.network}:
                return 400, {"code": 1001, "message": "network_mismatch", "retriable": False}
            if path == "/api/network/status":
                self.tip += self.rate
                meta = {"chain_id": self.chain_id, "protocol_version": 1, "software_version": "0.1.0",
                        "round": 1, "seats": 53}
                if self.finalized is not None:
                    meta["finalized_height"] = self.finalized
                return 200, {"current_block_identifier": {"index": self.tip, "hash": self.hash_at(self.tip)},
                             "current_block_timestamp": 1767225608000,
                             "genesis_block_identifier": {"index": 1, "hash": self.genesis},
                             "sync_status": {"current_index": self.tip, "target_index": self.tip, "stage": "idle",
                                             "synced": self.synced},
                             "metadata": meta}
            if path == "/api/block":
                index = body.get("block_identifier", {}).get("index")
                if self.hide_blocks or not isinstance(index, int) or not 1 <= index <= self.tip:
                    return 404, {"code": 2000, "message": "block_not_found", "retriable": True}
                return 200, {"block": {"block_identifier": {"index": index, "hash": self.hash_at(index)},
                                       "transactions": [], "metadata": {}}}
            return 404, {"code": 9998, "message": "route_not_found", "retriable": False}


def serve(node):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            status, obj = node.handle(self.path, body)
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    return server


class Case(unittest.TestCase):
    def setUp(self):
        self.servers = []

    def tearDown(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()

    def url(self, node):
        s = serve(node)
        self.servers.append(s)
        return "http://127.0.0.1:%d" % s.server_address[1]

    def check(self, relay, reference, *extra, window="0.3", interval="0.1"):
        argv = ["--relay", self.url(relay), "--reference", self.url(reference), "--window", window,
                "--interval", interval] + list(extra)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = S.main(argv)
        return code, out.getvalue(), err.getvalue()


class InSync(Case):
    def test_same_tip_and_finalized(self):
        code, out, err = self.check(Node(500, 480), Node(500, 480))
        self.assertEqual((code, err), (0, ""))
        self.assertIn("in sync", out)
        self.assertEqual(len(out.strip().splitlines()), 1)

    def test_both_advancing_one_block_apart(self):
        code, out, err = self.check(Node(500, 480, rate=1), Node(501, 481, rate=1))
        self.assertEqual((code, err), (0, ""))
        self.assertIn("in sync", out)

    def test_lag_at_the_bound(self):
        self.assertEqual(self.check(Node(498, 480), Node(500, 480))[0], 0)

    def test_the_relay_ahead_of_the_reference(self):
        self.assertEqual(self.check(Node(503, 480), Node(500, 480))[0], 0)

    def test_no_finality_on_either_side(self):
        code, out, err = self.check(Node(500), Node(500))
        self.assertEqual(code, 0, err)
        self.assertIn("finalized height not compared", out)

    def test_one_block_of_lag_does_not_hide_a_stationary_relay(self):
        code, out, err = self.check(Node(80), Node(79, rate=1), window="1", interval="1")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("in sync", out)
        self.assertIn("relay not advancing (stayed at 80 while the reference moved 80 to 81)", out)

    def test_one_sided_finality_is_unverified_even_when_behind(self):
        for tip, expected in [(500, 0), (490, 2)]:
            for missing in ("relay", "reference"):
                relay = Node(tip, None if missing == "relay" else 480)
                reference = Node(500, None if missing == "reference" else 480)
                code, out, err = self.check(relay, reference, window="0")
                self.assertEqual(code, expected, err)
                self.assertIn(f"finality unverified ({missing} did not report", out)

    def test_blocks_are_compared(self):
        relay = Node(500, 480)
        self.check(relay, Node(500, 480))
        asked = [b["block_identifier"]["index"] for p, b in relay.requests if p == "/api/block"]
        self.assertIn(500, asked)
        self.assertIn(480, asked)


class Behind(Case):
    def test_lag_above_the_bound(self):
        code, out, err = self.check(Node(400, 380), Node(500, 480))
        self.assertEqual((code, err), (2, ""))
        self.assertIn("behind", out)
        self.assertIn("100", out)

    def test_lag_one_above_the_bound(self):
        self.assertEqual(self.check(Node(497, 480), Node(500, 480))[0], 2)

    def test_the_bound_is_an_option(self):
        self.assertEqual(self.check(Node(497, 480), Node(500, 480), "--max-lag", "3")[0], 0)

    def test_relay_stuck_while_the_reference_moves(self):
        code, out, err = self.check(Node(500, 480, rate=0), Node(500, 480, rate=3))
        self.assertEqual(code, 2, out)
        self.assertIn("not advancing", out)

    def test_relay_says_it_is_not_synced(self):
        code, out, err = self.check(Node(500, 480, synced=False), Node(500, 480))
        self.assertEqual(code, 2)
        self.assertIn("not synced", out)

    def test_finalized_height_far_behind(self):
        code, out, err = self.check(Node(500, 400), Node(500, 480))
        self.assertEqual(code, 2)
        self.assertIn("finalized", out)

    def test_finalized_bound_is_an_option(self):
        self.assertEqual(self.check(Node(500, 400), Node(500, 480), "--max-finalized-lag", "80")[0], 0)

    def test_behind_on_the_same_branch_is_not_a_fork(self):
        code, out, err = self.check(Node(400, 380), Node(500, 480))
        self.assertNotIn("forked", out)


class Forked(Case):
    def test_block_ids_differ_at_a_common_height(self):
        code, out, err = self.check(Node(500, 480, branch="other", branch_from=495), Node(500, 480))
        self.assertEqual((code, err), (2 + 1, ""))
        self.assertIn("forked", out)
        self.assertIn("500", out)

    def test_fork_below_the_finalized_height(self):
        code, out, err = self.check(Node(500, 480, branch="other", branch_from=300), Node(500, 480))
        self.assertEqual(code, 3)
        self.assertIn("finalized", out)

    def test_fork_found_while_behind_is_still_a_fork(self):
        code, out, err = self.check(Node(400, 380, branch="other", branch_from=390), Node(500, 480))
        self.assertEqual(code, 3)
        self.assertIn("forked", out)

    def test_other_genesis(self):
        code, out, err = self.check(Node(500, 480, genesis=block_id(1, "x")), Node(500, 480))
        self.assertEqual(code, 3)
        self.assertIn("genesis", out)

    def test_other_chain_id(self):
        code, out, err = self.check(Node(500, 480, chain_id=1), Node(500, 480))
        self.assertEqual(code, 3)
        self.assertIn("chain id", out)

    def test_other_network_name(self):
        code, out, err = self.check(Node(500, 480, network="iceroot-other"), Node(500, 480))
        self.assertEqual(code, 3)
        self.assertIn("network", out)

    def test_a_transient_difference_that_is_gone_at_the_end_is_not_a_fork(self):
        class Flaky(Node):
            """Answers the tip block with another id once (a reorg that settles), then the honest one."""
            def __init__(self, *a, **k):
                super().__init__(*a, **k)
                self.flaked = False

            def hash_at(self, height):
                if height == 500 and not self.flaked and any(p == "/api/block" for p, _ in self.requests):
                    self.flaked = True
                    return block_id(500, "reorg")
                return super().hash_at(height)
        code, out, err = self.check(Flaky(500, 480), Node(500, 480))
        self.assertEqual(code, 0, out)


class Unreachable(Case):
    def test_relay_down(self):
        relay = Node(500, 480)
        relay_url = self.url(relay)
        server = self.servers.pop()
        server.shutdown()
        server.server_close()
        ref = self.url(Node(500, 480))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = S.main(["--relay", relay_url, "--reference", ref, "--window", "0.2", "--interval", "0.1",
                           "--timeout", "1"])
        self.assertEqual((code, out.getvalue()), (1, ""))
        self.assertIn("relay", err.getvalue())

    def test_reference_answers_an_error(self):
        code, out, err = self.check(Node(500, 480), Node(500, 480, status_code=500))
        self.assertEqual((code, out), (1, ""))
        self.assertIn("reference", err)

    def test_blocks_that_cannot_be_read_are_not_a_pass(self):
        code, out, err = self.check(Node(500, 480, hide_blocks=True), Node(500, 480))
        self.assertEqual(code, 1)
        self.assertIn("no block could be compared", err)


class Arguments(Case):
    def run_args(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = S.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_bad_urls(self):
        for bad in ("ftp://127.0.0.1:1", "http://user:pw@127.0.0.1:1", "127.0.0.1:1", "http://", "http://127.0.0.1:1/x?y=1",
                    "http://127.0.0.1:1#frag"):
            with self.subTest(bad=bad):
                code, out, err = self.run_args("--relay", bad, "--reference", "http://127.0.0.1:2")
                self.assertEqual((code, out), (1, ""))
                self.assertIn("relay", err)

    def test_missing_arguments(self):
        self.assertEqual(self.run_args("--relay", "http://127.0.0.1:1")[0], 1)
        self.assertEqual(self.run_args()[0], 1)

    def test_bad_numbers(self):
        for flag, value in (("--window", "-1"), ("--interval", "0"), ("--max-lag", "-1"), ("--timeout", "0"),
                            ("--window", "x"), ("--window", "nan"), ("--window", "inf")):
            with self.subTest(flag=flag, value=value):
                code, out, err = self.run_args("--relay", "http://127.0.0.1:1", "--reference", "http://127.0.0.1:2",
                                               flag, value)
                self.assertEqual(code, 1)

    def test_an_api_suffix_on_the_url_is_accepted(self):
        node = Node(500, 480)
        ref = Node(500, 480)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = S.main(["--relay", self.url(node) + "/api", "--reference", self.url(ref) + "/", "--window", "0.1",
                           "--interval", "0.1"])
        self.assertEqual(code, 0, err.getvalue())


class Command(Case):
    def test_exit_code_through_the_script(self):
        script = os.path.join(HERE, "sync_check.py")
        a, b = self.url(Node(500, 480)), self.url(Node(500, 480))
        r = subprocess.run([sys.executable, "-I", "-B", script, "--relay", a, "--reference", b, "--window", "0.1",
                            "--interval", "0.1"], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertIn("in sync", r.stdout)


if __name__ == "__main__":
    unittest.main()
