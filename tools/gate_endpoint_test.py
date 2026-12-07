#!/usr/bin/env python3
"""Tests of tools/gate_endpoint.py, the test stand-in for the app-wiring endpoint of the gate run.

They start no devnet, node or indexer. The stand-in runs only on loopback against an upstream the tests start themselves
(a small server that records what it is sent). Every request here is well formed; the crafted ones (long or split
Authorization values, dot segments, absolute-form targets, two Host headers, oversize bodies, smuggling behind keep-alive)
are on the list of tests for a person to run, not in this file.

    python3 -B tools/gate_endpoint_test.py
"""

import http.client
import http.server
import io
import json
import os
import re
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gate_endpoint as e  # noqa: E402

SCRIPT = os.path.join(HERE, "gate_endpoint.py")
TOKEN = "a1" * 32  # 64 characters, like the launcher's
OTHER = "b2" * 32
BODY = json.dumps({"network_identifier": {"blockchain": "iceroot", "network": "iceroot-devnet"}}).encode()


def read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


class Upstream:
    """A relay stand-in: records every request, answers `{"served": <path>}` with status 200."""

    def __init__(self):
        outer = self
        self.seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                outer.seen.append((self.command, self.path, self.rfile.read(length), self.headers.get("Content-Type"), self.headers.get("Authorization")))
                data = json.dumps({"served": self.path}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("X-Relay", "node1")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/api"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Stand(unittest.TestCase):
    """The stand-in in this process, in front of a recording upstream."""

    def setUp(self):
        self.upstream = Upstream()
        self.addCleanup(self.upstream.close)
        self.lines = []
        self.server = e.Server(("127.0.0.1", 0), self.upstream.url, TOKEN.encode(), self.lines.append)
        self.port = self.server.server_address[1]
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self.addCleanup(self.stop, thread)

    def stop(self, thread):
        self.server.shutdown()
        thread.join(5)
        self.server.server_close()

    def request(self, method, path, body=None, headers=None, token=TOKEN):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            sent = {"Content-Type": "application/json"} if body is not None else {}
            if token is not None:
                sent["Authorization"] = f"Bearer {token}"
            sent.update(headers or {})
            connection.request(method, path, body=body, headers=sent)
            answer = connection.getresponse()
            return answer.status, answer.read(), dict(answer.getheaders())
        finally:
            connection.close()


class Bearer(unittest.TestCase):
    def test_the_right_token_is_accepted_and_a_wrong_form_of_it_is_not(self):
        token = TOKEN.encode()
        self.assertTrue(e.bearer_ok([f"Bearer {TOKEN}"], token))
        self.assertTrue(e.bearer_ok([f"bearer {TOKEN}"], token), "the scheme is not case sensitive")
        for values in (
            [],  # missing
            [""],  # empty
            ["Bearer "],  # an empty token
            ["Bearer"],
            [f"Bearer {OTHER}"],  # wrong
            [f"Bearer {TOKEN[:-1]}"],  # a prefix of the token
            [f"Bearer {TOKEN[:8]}"],
            [f"Bearer {TOKEN}0"],  # the token and more
            [f"Basic {TOKEN}"],  # another scheme
            [TOKEN],  # no scheme
            [f"Bearer {TOKEN}", f"Bearer {TOKEN}"],  # two headers
        ):
            self.assertFalse(e.bearer_ok(values, token), values)

    def test_the_comparison_is_compare_digest_and_runs_whatever_the_header_is(self):
        token = TOKEN.encode()
        seen = []
        real = e.hmac.compare_digest

        def spy(a, b):
            seen.append((a, b))
            return real(a, b)

        with mock.patch.object(e.hmac, "compare_digest", spy):
            for values in ([], [""], ["Bearer"], [f"Bearer {OTHER}"], [f"Bearer {TOKEN[:8]}"], [f"Basic {TOKEN}"], [f"Bearer {TOKEN}"]):
                before = len(seen)
                e.bearer_ok(values, token)
                self.assertEqual(len(seen), before + 1, f"no comparison for {values}")
        self.assertTrue(all(b == token for _, b in seen))
        # and nowhere is the token compared with == or !=
        source = read(SCRIPT)
        self.assertEqual(re.findall(r"token\s*[!=]=|[!=]=\s*(?:self\.server\.)?token", source), [])


class Routes(Stand):
    def test_each_route_of_case_16_is_forwarded_to_the_relay_with_its_body_and_without_the_token(self):
        for route in e.ROUTES:
            status, data, headers = self.request("POST", route, BODY)
            self.assertEqual(status, 200, route)
            self.assertEqual(json.loads(data), {"served": route})
            self.assertEqual(headers.get("X-Relay"), "node1", "the relay's headers are passed on")
            self.assertEqual(headers.get("Content-Type"), "application/json")
            self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual([(m, p) for m, p, *_ in self.upstream.seen], [("POST", route) for route in e.ROUTES])
        for _, _, body, kind, authorization in self.upstream.seen:
            self.assertEqual(body, BODY)
            self.assertEqual(kind, "application/json")
            self.assertIsNone(authorization, "the token stays at the stand-in")

    def test_the_route_table_is_exactly_what_case_16_asks(self):
        self.assertEqual(
            set(e.ROUTES),
            {"/api/network/list", "/api/network/configuration", "/api/network/status", "/api/account/balance"},
        )

    def test_any_other_path_or_method_is_a_404_and_the_relay_hears_nothing(self):
        for method, path in (
            ("POST", "/api/transaction/submit"),
            ("POST", "/api/mempool"),
            ("POST", "/api/network/options"),
            ("POST", "/api/account/all-balances"),
            ("POST", "/api/indexer/status"),
            ("POST", "/"),
            ("POST", "/api"),
            ("POST", "/api/"),
            ("POST", "/network/list"),
            ("GET", "/api/network/list"),
            ("GET", "/api/events"),
            ("PUT", "/api/network/list"),
            ("DELETE", "/api/network/list"),
            ("POST", "/API/network/list"),
        ):
            status, _, _ = self.request(method, path, BODY if method != "GET" else None)
            self.assertEqual(status, 404, (method, path))
        self.assertEqual(self.upstream.seen, [])

    def test_a_missing_empty_wrong_or_partial_token_is_a_401_on_every_path_and_the_relay_hears_nothing(self):
        for path in (*e.ROUTES, "/api/transaction/submit", "/"):
            for token in (None, "", OTHER, TOKEN[:-1], TOKEN[:5], TOKEN + "x"):
                status, _, headers = self.request("POST", path, BODY, token=token)
                self.assertEqual(status, 401, (path, token))
                self.assertEqual(headers.get("WWW-Authenticate"), "Bearer")
        status, _, _ = self.request("POST", e.ROUTES[0], BODY, token=None, headers={"Authorization": "Basic " + TOKEN})
        self.assertEqual(status, 401)
        self.assertEqual(self.upstream.seen, [])

    def test_the_body_needs_a_json_content_type(self):
        status, _, _ = self.request("POST", e.ROUTES[0], BODY, headers={"Content-Type": "text/plain"})
        self.assertEqual(status, 415)
        status, _, _ = self.request("POST", e.ROUTES[0], BODY, headers={"Content-Type": "application/json; charset=utf-8"})
        self.assertEqual(status, 200)
        # an empty body goes through as an empty body (the client library sends Content-Length: 0)
        status, _, _ = self.request("POST", e.ROUTES[0], b"")
        self.assertEqual(status, 200)
        self.assertEqual(self.upstream.seen[-1][2], b"")

    def test_a_relay_that_is_not_there_is_a_502_and_the_stand_in_goes_on(self):
        silent = socket.socket()
        silent.bind(("127.0.0.1", 0))
        port = silent.getsockname()[1]
        silent.close()
        self.server.relay = e.urllib.parse.urlsplit(f"http://127.0.0.1:{port}/api")
        status, _, _ = self.request("POST", e.ROUTES[0], BODY)
        self.assertEqual(status, 502)
        status, _, _ = self.request("POST", e.ROUTES[0], BODY, token=OTHER)
        self.assertEqual(status, 401)

    def test_every_connection_is_closed_after_its_answer(self):
        # one ordinary request that asks for keep-alive; the stand-in answers it and ends the connection (end of stream)
        head = (
            f"POST {e.ROUTES[0]} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TOKEN}\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(BODY)}\r\nConnection: keep-alive\r\n\r\n"
        ).encode()
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as client:
            client.sendall(head + BODY)
            received = b""
            while True:
                chunk = client.recv(65536)
                if not chunk:
                    break  # the server closed the connection after its one answer
                received += chunk
        self.assertTrue(received.startswith(b"HTTP/1.0 200 "), received[:40])
        self.assertEqual(len(self.upstream.seen), 1)

    def test_the_token_is_in_no_log_line_and_only_the_route_table_is_named(self):
        self.request("POST", e.ROUTES[0], BODY)
        self.request("POST", e.ROUTES[2], BODY, token=OTHER)
        self.request("POST", "/api/transaction/submit", BODY)
        self.request("GET", f"/api/{TOKEN}", None)  # a client that put its token in a path
        self.request("GET", f"/api/{OTHER}", None, token=OTHER)
        time.sleep(0.2)
        text = "\n".join(self.lines)
        self.assertEqual(len(self.lines), 5, text)
        for secret in (TOKEN, OTHER, TOKEN[:12], OTHER[:12], "Bearer"):
            self.assertNotIn(secret, text)
        self.assertIn("POST /api/network/list 200", text)
        self.assertIn("POST other 401", text)
        self.assertIn("POST other 404", text)
        self.assertNotIn("transaction", text, "a path that is not on the route table is not logged")


class HeadBudget(unittest.TestCase):
    def test_a_head_over_its_budget_is_a_431_and_not_a_traceback(self):
        # An ordinary request line met by a reader whose budget is smaller than the line: the budget runs out before the
        # line is parsed, and the refusal must be an answer (the refusal writes its log line from fields the parser sets).
        lines = []
        handler = object.__new__(e.Handler)
        handler.rfile = e.HeadLimited(io.BytesIO(f"POST {e.ROUTES[0]} HTTP/1.0\r\n\r\n".encode()), budget=8)
        handler.wfile = io.BytesIO()
        handler.client_address = ("127.0.0.1", 1)
        handler.server = mock.Mock(log=lines.append)
        handler.handle_one_request()
        self.assertTrue(handler.wfile.getvalue().startswith(b"HTTP/1.0 431 "), handler.wfile.getvalue()[:40])
        self.assertEqual(lines, ["127.0.0.1 ? other 431"])


class Limit(Stand):
    def test_a_connection_is_cut_at_the_overall_limit_though_no_single_wait_is_over_the_per_receive_timeout(self):
        # A client that connects and does nothing: the per-receive wait is made long here, so only the overall limit can
        # end the connection. A request is served afterwards.
        with mock.patch.object(e, "CONNECTION_LIMIT", 0.4), mock.patch.object(e.Handler, "timeout", 30):
            started = time.monotonic()
            with socket.create_connection(("127.0.0.1", self.port), timeout=10) as quiet:
                self.assertEqual(quiet.recv(1), b"")  # closed by the stand-in, not by this client
            self.assertLess(time.monotonic() - started, 5)
        status, *_ = self.request("POST", e.ROUTES[0], BODY)
        self.assertEqual(status, 200)


class Binding(unittest.TestCase):
    def test_binding_looks_no_name_up(self):
        with mock.patch.object(socket, "getfqdn", side_effect=AssertionError("a name lookup")):
            server = e.Server(("127.0.0.1", 0), "http://127.0.0.1:1/api", TOKEN.encode(), lambda line: None)
        self.addCleanup(server.server_close)
        self.assertEqual(server.server_name, "127.0.0.1")


class Settings(unittest.TestCase):
    def test_only_a_loopback_address_is_bound(self):
        self.assertEqual(e.loopback_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(e.loopback_host("127.4.5.6"), "127.4.5.6")
        for host in ("0.0.0.0", "::", "::1", "192.0.2.1", "10.0.0.1", "8.8.8.8", "localhost", "", "127.0.0.1.example", "*", "0", "128.0.0.1", "::ffff:127.0.0.1"):
            with self.assertRaises(e.Refusal, msg=host):
                e.loopback_host(host)

    def test_the_program_refuses_a_non_loopback_bind_and_opens_no_socket(self):
        with tempfile.TemporaryDirectory() as tmp:
            token_file = os.path.join(tmp, "endpoint.token")
            with open(os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as handle:
                handle.write(TOKEN + "\n")
            probe = socket.socket()
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
            probe.close()
            for host in ("0.0.0.0", "::", "192.0.2.1", "localhost"):
                done = subprocess.run(
                    [sys.executable, "-B", SCRIPT, "--host", host, "--port", str(port), "--relay", "http://127.0.0.1:1/api", "--token-file", token_file],
                    capture_output=True, text=True, timeout=20, check=False,
                )
                self.assertEqual(done.returncode, 2, (host, done.stderr))
                self.assertIn("loopback", done.stderr)
                self.assertNotIn(TOKEN, done.stdout + done.stderr)
            # and the relay it forwards to must be a loopback address as well
            for relay in ("http://192.0.2.1:27669/api", "https://127.0.0.1:27669/api", "http://localhost:27669/api", "http://127.0.0.1/api"):
                with self.assertRaises(e.Refusal, msg=relay):
                    e.make_server("127.0.0.1", port, relay, TOKEN.encode(), lambda line: None)

    def test_the_token_file_must_be_the_users_own_private_regular_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            def make(name, text, mode):
                path = os.path.join(tmp, name)
                descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
                with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                    handle.write(text)
                os.chmod(path, mode)
                return path

            good = make("good", TOKEN + "\n", 0o600)
            self.assertEqual(e.read_token(good), TOKEN.encode())
            for name, text, mode in (("open", TOKEN, 0o644), ("group", TOKEN, 0o660), ("empty", "", 0o600), ("short", "abc\n", 0o600), ("spaces", "a b " * 20, 0o600)):
                with self.assertRaises(e.Refusal, msg=name):
                    e.read_token(make(name, text, mode))
            link = os.path.join(tmp, "link")
            os.symlink(good, link)
            with self.assertRaises(e.Refusal):
                e.read_token(link)
            with self.assertRaises(e.Refusal):
                e.read_token(os.path.join(tmp, "missing"))
            with self.assertRaises(e.Refusal):
                e.read_token(tmp)  # a directory


class Process(unittest.TestCase):
    """The program as a process: it listens, answers, and stops plainly on SIGTERM."""

    def test_it_starts_on_loopback_answers_with_the_token_and_stops_on_sigterm(self):
        upstream = Upstream()
        self.addCleanup(upstream.close)
        with tempfile.TemporaryDirectory() as tmp:
            token_file = os.path.join(tmp, "endpoint.token")
            with os.fdopen(os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as handle:
                handle.write(TOKEN + "\n")
            probe = socket.socket()
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
            probe.close()
            log_path = os.path.join(tmp, "endpoint.log")
            with open(log_path, "w", encoding="utf-8") as log:
                process = subprocess.Popen(
                    [sys.executable, "-B", SCRIPT, "--port", str(port), "--relay", upstream.url, "--token-file", token_file],
                    stdout=subprocess.DEVNULL, stderr=log, start_new_session=True,
                )
            try:
                deadline = time.time() + 20
                while "listening" not in read(log_path):
                    self.assertIsNone(process.poll(), read(log_path))
                    self.assertLess(time.time(), deadline, "the stand-in did not start")
                    time.sleep(0.05)
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                connection.request("POST", e.ROUTES[1], body=BODY, headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
                answer = connection.getresponse()
                self.assertEqual((answer.status, json.loads(answer.read())), (200, {"served": e.ROUTES[1]}))
                connection.close()
                # it listens on loopback only
                with open("/proc/net/tcp", encoding="ascii") as table:
                    mine = [line.split()[1] for line in table.read().splitlines()[1:] if line.split()[3] == "0A"]
                self.assertIn(f"0100007F:{port:04X}", mine)
                self.assertNotIn(f"00000000:{port:04X}", mine)
                process.send_signal(signal.SIGTERM)
                self.assertEqual(process.wait(timeout=10), 0)
                with self.assertRaises(OSError):
                    socket.create_connection(("127.0.0.1", port), timeout=2).close()
                text = read(log_path)
                self.assertIn("stopped", text)
                self.assertNotIn(TOKEN, text)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    unittest.main(verbosity=2)
