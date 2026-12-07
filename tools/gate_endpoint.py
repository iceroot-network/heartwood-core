#!/usr/bin/env python3
"""gate_endpoint.py: a TEST STAND-IN for the app-wiring endpoint, for the gate run only.

This is NOT a shipped product and NOT the endpoint the testnet will run. What program the public endpoint is and who
operates it are open questions that nothing here answers. The stand-in exists so that the end-to-end run's endpoint step
(case 16 of `make sdk-3b-e2e`) has something to connect to on the gate devnet: a reverse proxy in front of one relay that
asks for a bearer token.

    gate_endpoint.py --port PORT --relay http://127.0.0.11:27669/api --token-file RUN/endpoint.token [--host 127.0.0.1]

What it is, and what it refuses by construction:

  * Loopback only. `--host` must be an IPv4 address in 127.0.0.0/8 (a name, a wildcard or any other address is refused
    before a socket is opened), the relay must be one as well, and a caller whose address is not loopback is dropped.
  * A bearer token on every request, compared in constant time (hmac.compare_digest). The token is read once from the file
    the launcher writes: a regular file owned by the user and closed to everyone else (mode 0600), never a symbolic link.
    A missing, empty, wrong or partial token is a 401. The token is never printed or logged, and no header or path that is
    not on the route table is ever logged.
  * No TLS. The stand-in speaks plain HTTP on loopback; a client reaches it from another machine only through an ssh port
    forward, as it reaches the relays.
  * Four routes and no others: POST /api/network/list, /api/network/configuration, /api/network/status and
    /api/account/balance, which are exactly the requests that case 16 makes through the endpoint (IdRelay.connect, then
    the funder's balance, then the network status). They are forwarded to ONE relay (the first of the devnet, no failover:
    the case needs none). Any other path or method is a 404; the match is on the exact target text, so a query string,
    a path with dot segments, a double slash or an absolute-form target is not a route.
  * Bounded: the request line and all headers together at most 8 KiB, at most 40 header lines, a body of at most 16 KiB with
    one Content-Length (digits only), no Transfer-Encoding, one Host at most, one Authorization, an upstream reply of at
    most 1 MiB, 10 s for a client to move a byte and 30 s for the whole connection, 15 s for the relay, 16 connections at once. Every connection is closed
    after its one answer (HTTP/1.0 style), so there is no keep-alive on which a second request could hide.
  * Python standard library only.

Known and kept: the Chromium page of the end-to-end run reaches the stand-in through the SDK's test server, which streams
its request body chunked (no Content-Length). The stand-in refuses a Transfer-Encoding (400, logged as `POST other 400`), so
case 16 is not judged for Chromium; the Node runner sends a Content-Length and is the one that counts. The stand-in is not
loosened for it.

Crafted-request tests (long or split Authorization values, dot segments, absolute-form targets, two Host headers,
oversize bodies, smuggling behind keep-alive) are not part of its tests; they are on the list of tests for a person to run.
"""

import argparse
import hmac
import http.client
import http.server
import ipaddress
import os
import signal
import socket
import socketserver
import stat
import sys
import threading
import time
import urllib.parse

BASE = "/api"
ROUTES = ("/api/network/list", "/api/network/configuration", "/api/network/status", "/api/account/balance")
MAX_HEAD = 8 * 1024  # the request line and all the headers together
MAX_HEADER_LINES = 40
MAX_BODY = 16 * 1024
MAX_REPLY = 1024 * 1024
MAX_AUTHORIZATION = 512
MAX_CONNECTIONS = 16
CLIENT_TIMEOUT = 10  # seconds a client may move no byte
CONNECTION_LIMIT = 30  # seconds from accept to the end of the answer, however the bytes arrive
RELAY_TIMEOUT = 15
TOKEN_FILE_MAX = 4096
HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "content-length", "date", "server"}
KNOWN_METHODS = {"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "CONNECT", "TRACE"}


class Refusal(Exception):
    """The program does not start with these settings."""


def loopback_host(host):
    """`host` as an IPv4 address in 127.0.0.0/8, else a refusal."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise Refusal(f"{host!r} is not an IP address: the stand-in binds a loopback address only") from None
    if address.version != 4 or not address.is_loopback:
        raise Refusal(f"{host} is not an IPv4 loopback address: the stand-in binds 127.0.0.0/8 only")
    return str(address)


def read_token(path):
    """The token in the file at `path`: a regular file of this user that no one else can read or write."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except OSError as error:
        raise Refusal(f"the token file cannot be opened: {error.strerror}") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise Refusal("the token file is not a regular file")
        if info.st_uid != os.geteuid():
            raise Refusal("the token file belongs to another user")
        if info.st_mode & 0o077:
            raise Refusal("the token file is readable or writable by others: chmod 600")
        if info.st_size > TOKEN_FILE_MAX:
            raise Refusal("the token file is too large")
        text = os.read(descriptor, TOKEN_FILE_MAX + 1)
    finally:
        os.close(descriptor)
    token = text.strip()
    if len(token) < 32 or any(not 0x21 <= byte <= 0x7E for byte in token):
        raise Refusal("the token file does not hold a token of at least 32 visible ASCII characters")
    return token


def bearer_ok(values, token):
    """Whether the Authorization header values hold exactly one `Bearer <token>` with the right token.

    The comparison always runs (also on a missing or malformed header), in constant time, so the time does not say which
    part was wrong; only the length of the token can be told, as with any comparison of this kind."""
    one = len(values) == 1 and len(values[0]) <= MAX_AUTHORIZATION
    scheme, _, supplied = (values[0] if one else "").partition(" ")
    same = hmac.compare_digest(supplied.encode("utf-8", "surrogateescape"), token)
    return bool(one and scheme.lower() == "bearer" and same)


class HeadTooLarge(Exception):
    """The request line and headers are longer than MAX_HEAD (or have too many lines)."""


class HeadLimited:
    """A reader that fails when the head of the request passes its budget; `release` ends the budget for the body."""

    def __init__(self, raw, budget=MAX_HEAD, lines=MAX_HEADER_LINES):
        self.raw, self.budget, self.lines = raw, budget, lines
        self.limited = True

    def readline(self, size=-1):
        if not self.limited:
            return self.raw.readline(size)
        self.lines -= 1
        if self.lines < 0:
            raise HeadTooLarge
        line = self.raw.readline(self.budget + 1 if size is None or size < 0 else min(size, self.budget + 1))
        self.budget -= len(line)
        if self.budget < 0:
            raise HeadTooLarge
        return line

    def read(self, size=-1):
        return self.raw.read(size)

    def release(self):
        self.limited = False

    def close(self):
        self.raw.close()


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, relay, token, log):
        self.relay = urllib.parse.urlsplit(relay)
        self.token = token
        self.log = log
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(address, Handler)

    def server_bind(self):
        # HTTPServer.server_bind looks the host name up (getfqdn); on a loopback address that needs no lookup at all
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[0], self.server_address[1]

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):  # all places taken: the caller is dropped at once
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"  # every connection ends after its one answer
    server_version = "gate-endpoint"
    sys_version = ""
    timeout = CLIENT_TIMEOUT

    def setup(self):
        super().setup()
        self.rfile = HeadLimited(self.rfile)
        # One limit for the whole connection: a client that moves a byte every few seconds is cut off at the limit, and
        # the read it was blocking ends (the per-receive timeout alone would let it hold a place for hours).
        self.watchdog = threading.Timer(CONNECTION_LIMIT, self.cut)
        self.watchdog.daemon = True
        self.watchdog.start()

    def cut(self):
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def finish(self):
        self.watchdog.cancel()
        super().finish()

    # No line of the base class's own log is used: it can hold the request line, and a client may have put a secret in it.
    def log_message(self, *args):
        pass

    def note(self, status, route):
        method = self.command if self.command in KNOWN_METHODS else "?"
        self.server.log(f"{self.client_address[0]} {method} {route or 'other'} {status}")

    def refuse(self, status, route=None, text=""):
        body = (text or http.HTTPStatus(status).phrase).encode() + b"\n"
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if status == 401:
            self.send_header("WWW-Authenticate", "Bearer")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)
        self.note(status, route)
        self.close_connection = True

    def send_error(self, code, message=None, explain=None):
        # the base class's refusals (a request line it cannot read, an unsupported version): plain text, nothing echoed
        self.command = None
        self.refuse(code)

    def handle_expect_100(self):
        self.refuse(417)
        return False

    def handle_one_request(self):
        self.close_connection = True
        # What the base class sets before its own refusal of a long request line: a refusal before the line is parsed
        # (a head over the budget) writes its log line from these.
        self.requestline, self.request_version, self.command = "", "HTTP/1.0", None
        try:
            self.raw_requestline = self.rfile.readline(MAX_HEAD + 1)
            if not self.raw_requestline:
                return
            if not self.parse_request():
                return
            self.serve()
            self.wfile.flush()
        except HeadTooLarge:
            self.command = None
            self.refuse(431)
        except (TimeoutError, ConnectionError, OSError):
            return  # the client went quiet or away; nothing more is said to it

    def serve(self):
        if self.client_address[0] != "127.0.0.1" and not ipaddress.ip_address(self.client_address[0]).is_loopback:
            return self.refuse(403)
        headers = self.headers
        # Smuggling and ambiguity are closed by refusing the forms, not by parsing them: one request per connection.
        if headers.get("Transfer-Encoding") is not None:
            return self.refuse(400, text="Transfer-Encoding is not accepted")
        if len(headers.get_all("Host", [])) > 1:
            return self.refuse(400, text="one Host header at most")
        words = self.requestline.split(" ")
        if len(words) != 3:
            return self.refuse(400)
        target = words[1]
        if not bearer_ok(headers.get_all("Authorization", []), self.server.token):
            return self.refuse(401)
        route = target if target in ROUTES else None
        if route is None or self.command != "POST":
            return self.refuse(404)
        lengths = headers.get_all("Content-Length", [])
        if len(lengths) != 1:
            return self.refuse(411)
        if not (lengths[0].isascii() and lengths[0].isdigit() and len(lengths[0]) <= 6):
            return self.refuse(400, route, "Content-Length is digits only")
        length = int(lengths[0])
        if length > MAX_BODY:
            return self.refuse(413, route)
        kind = headers.get("Content-Type", "")
        if kind.split(";", 1)[0].strip().lower() != "application/json":
            return self.refuse(415, route)
        self.rfile.release()
        body = self.rfile.read(length)
        if len(body) != length:
            return self.refuse(400, route, "the body is shorter than its Content-Length")
        self.forward(route, body)

    def forward(self, route, body):
        relay = self.server.relay
        path = relay.path.rstrip("/") + route[len(BASE):]
        connection = http.client.HTTPConnection(relay.hostname, relay.port, timeout=RELAY_TIMEOUT)
        try:
            connection.request("POST", path, body=body, headers={"Content-Type": "application/json", "Accept": "application/json"})
            answer = connection.getresponse()
            data = answer.read(MAX_REPLY + 1)
            if len(data) > MAX_REPLY:
                return self.refuse(502, route, "the relay's answer is too large")
            self.send_response(answer.status)
            for name, value in answer.getheaders():
                if name.lower() not in HOP_BY_HOP:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            self.note(answer.status, route)
        except (OSError, http.client.HTTPException):
            self.refuse(502, route, "the relay did not answer")
        finally:
            connection.close()


def make_server(host, port, relay, token, log):
    """A server bound to the loopback address `host`, forwarding the route table to the relay at `relay`."""
    host = loopback_host(host)
    parts = urllib.parse.urlsplit(relay)
    if parts.scheme != "http" or parts.hostname is None or parts.port is None or parts.query or parts.fragment or parts.username:
        raise Refusal("--relay is an http URL with a host and a port, such as http://127.0.0.11:27669/api")
    loopback_host(parts.hostname)
    if not 1 <= port <= 65535:
        raise Refusal("--port is a port from 1 to 65535")
    return Server((host, port), relay, token, log)


def main(argv=None, stderr=None):
    stderr = stderr or sys.stderr
    parser = argparse.ArgumentParser(description="A test stand-in for the app-wiring endpoint of the gate run (loopback only).")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--relay", required=True, help="the relay's API URL with its base path")
    parser.add_argument("--token-file", required=True)
    args = parser.parse_args(argv)

    def log(line):
        print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), line, file=stderr, flush=True)

    try:
        server = make_server(args.host, args.port, args.relay, read_token(args.token_file), log)
    except Refusal as error:
        print(f"gate_endpoint: {error}", file=stderr, flush=True)
        return 2
    except OSError as error:
        print(f"gate_endpoint: cannot listen on {args.host}:{args.port}: {error.strerror}", file=stderr, flush=True)
        return 2
    stop = lambda *_: threading.Thread(target=server.shutdown, daemon=True).start()  # noqa: E731
    for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(number, stop)
    log(f"a test stand-in for the gate run (not a product): listening on {args.host}:{args.port}, relay {args.relay}")
    server.serve_forever(poll_interval=0.2)
    server.server_close()
    log("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
