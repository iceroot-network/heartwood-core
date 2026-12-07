#!/usr/bin/env python3
"""gate_devnet.py: the launcher of the gate devnet.

One chain of the ID formats that stays up long enough for the SDK's end-to-end run
(`make sdk-3b-e2e`) to be made against it, with the indexer beside it. Everything listens on
loopback only, the chain is held to the short-run bound (two rounds) and stops by itself.

    tools/gate_devnet.py plan                 print every command; start nothing, write nothing
    tools/gate_devnet.py up                   bring the devnet up (needs ID_DEVNET_GO=yes)
    tools/gate_devnet.py status               what runs, the tips, the indexer's lag, the time left
    tools/gate_devnet.py env [--forwarded]    write the environment file of the end-to-end run
    tools/gate_devnet.py forward              print the ssh -L line (plan only; runs no ssh)
    tools/gate_devnet.py down                 stop everything this run started (recorded PIDs only)
    tools/gate_devnet.py test                 the launcher's own tests (start no devnet)

`up` is refused unless ID_DEVNET_GO=yes, which is set only on the word to run it, exactly as for the
`make id-devnet-live` runs. `down` is never refused: a stop is always allowed.

What it starts (built on the devnet library of the node binary and the indexer role; nothing is
duplicated):

  1. `heartwood devnet --dir RUN/devnet init --validators 5 --relays 0 --donation-validators 51,52 ...` then `... start`: five
     nodes on the development genesis, 53 validators split 11/11/11/10/10 over them; node k's relay
     listens on 127.P.(10+k) at 27668 (peer-to-peer) and 27669 (API), P the address prefix.
     The donations of the chain (500 basis points each of every block's reward and fees) go to the accounts of the last two
     fixture validators, 51 and 52, not to `genesis-1` and `genesis-2` as on the default development chain: those two are
     funders of the end-to-end legs (the legs fund from the plain accounts 0, 1 and 2), and a funder that is paid every block
     fails case 3 ("balances and nonces move exactly"). The milestones file is part of the genesis manifest, so this is its
     own chain; its genesis HASH does not cover the file (the block does not), so the run record names the file's SHA-256 as
     well. After `init` (and again after `start`, which may re-stamp the chain) the launcher reads `genesis/crypto/milestones.json`
     and `genesis/wallets.json` (plain JSON, no key) and refuses the bring-up when a donation recipient is the address of one of the three
     funder accounts, or is not the account of validator 51 or 52, or when a node holds another milestones file.
  2. The indexer: a tree of its own under RUN/indexer (the genesis files of the chain, a fresh node
     key, the first node as its only peer) and `heartwood indexer run`, which follows node 1 and
     serves its routes on 127.0.0.1 at a port taken from a free range and recorded. Its readiness is read on its own
     route, POST /api/indexer/status (it also serves /network/list and /network/status; this route is the one the launcher reads for its state and relay tip).
  3. The endpoint STAND-IN (tools/gate_endpoint.py, a TEST STAND-IN for this run: not a product and not the testnet's
     endpoint, whose program and operator are open questions): a reverse proxy on loopback in front of node 1 that
     asks for the bearer token of RUN/endpoint.token and forwards the four requests of case 16 of the end-to-end run,
     and nothing else. The slot is the variable GATE_ENDPOINT_CMD (placeholders {host} {port} {relay} {relays}
     {indexer} {token_file}): unset = the stand-in, `off` or empty = no endpoint (the environment file then leaves
     ICEROOT_E2E_ENDPOINT out and a run that is not strict excuses the case's endpoint step), anything else = that command.
     The token is generated at start in any case (random, a 0600 file, never printed). Once node 1 is up the launcher
     asks the endpoint for the chain with the token, as case 16 will.
     The Chromium page reaches the stand-in through the SDK's test server, which streams its request body chunked; the
     stand-in refuses that (400, logged as `POST other 400`), so case 16 is not judged for Chromium: expect those lines.
  4. A watcher (this script, `watch`, or this process with `up --hold`): the forgers are stopped when the
     highest tip of the relays that answer reaches the end of the last round, or at the clock time of the
     start of slot (end - 1) (a block of height h is never in a slot before h - 1, so the tip is at most end
     then and at most end + 1 for 16 s more), whichever comes first; the chain holds there. The relays and the indexer stay
     up for a grace period so the run can read the final state, then everything stops. Any unexpected error
     of the watcher stops the whole run.
  5. A deadline process (this script, `deadline`), recorded like the others: at the hard limit, 300 s after
     the planned end of the last round, it stops everything, so a watcher that died cannot leave a chain
     running. Any error or stop signal during the bring-up also stops everything.

The short-run bound: GATE_ROUNDS is 2 at most. More is refused, and no exception is named here.

Records. RUN/state.json holds the run's state (among it the SHA-256 of the milestones file in `chain.milestones_sha256` and the
recipients in `donations`; the UP block prints both next to the genesis hash), every PID (with the process start time and the boot
identifier, so a reused PID is never signalled; the signal goes through a pidfd), every port and the
times; `down` signals only those, and only for a run directory and state file that this user owns and
no one else can write. The launcher's own PID is recorded as well: a `down` during the bring-up stops it. A run whose state
shows no stop blocks the next `up` until it is stopped. The runner of the host writes the cost rows.

The environment: one of GATE_RUNS (directory of runs) or CARGO_TARGET_DIR (runs in
$CARGO_TARGET_DIR/gate-devnet) must be set for `up`; the others are optional, GATE_HEARTWOOD (the node binary built with the devnet feature; default
$CARGO_TARGET_DIR/debug/heartwood), GATE_ROUNDS (2), GATE_PREFIX (127.0.0), GATE_BIND (127.0.0.1),
GATE_SEED, GATE_EPOCH_DELAY (120), GATE_GRACE_SECONDS (180, at most 240), GATE_PORT_RANGE (28670-28699),
GATE_RUN_NAME (the name of the run directory; default the UTC time and the pid),
GATE_PHRASE_FILE, GATE_FORWARD_BASE (39000), GATE_SSH_TARGET, GATE_ENDPOINT_CMD.

Reaching it from another machine: every listener is on loopback, so the client uses an ssh port
forward to the host. `forward` prints the line; `env --forwarded` writes the matching environment
file. This script never runs ssh and never touches a firewall.

The binary of a run. `up` records the absolute path it used in RUN/state.json (`heartwood`). Every later command that runs
the node binary for that run (`down`, `watch`, `deadline`, the stop of the forgers) runs that same file: a run is stopped by
the binary that started it, and GATE_HEARTWOOD and CARGO_TARGET_DIR need not be set again. The order is: the recorded file
when it is there and executable; else GATE_HEARTWOOD or the default, and the command says so; a run recorded without a
binary (an earlier version of this script) uses GATE_HEARTWOOD or the default, as before. GATE_HEARTWOOD at `down` never
overrides a recorded file that is there.
"""

import argparse
import calendar
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A 3xx is an error: a redirect would carry the Authorization header (the stand-in's token) to the address it names."""

    def redirect_request(self, *args, **kwargs):
        return None


# http_proxy in the environment is ignored, and a redirect is never followed
NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)

P2P_PORT = 27668
API_PORT = 27669
NODES = 5
SEATS = 53
# The chain's two donation recipients are the accounts of the LAST TWO fixture validators (numbers 51 and 52, `validatorbz` and
# `validatorca`). The end-to-end legs fund from the plain fixture accounts 0, 1 and 2 and declare terms from fixture validators 0 and
# 1, so neither a funder nor a declaring validator is a recipient (on the default development chain the recipients are accounts 1 and 2,
# two of the funders, whose balances then rise between the reads of case 3).
DONATION_VALIDATORS = (51, 52)
FUNDER_LABELS = ("team-placeholder-1 (account 0, the Rust leg's funder)", "genesis-1 (account 1, the Node leg's funder)",
                 "genesis-2 (account 2, the Chromium leg's funder)")
BLOCK_SECONDS = 8
MAX_ROUNDS = 2
HARD_SLACK = 300  # seconds after the planned end of the last round at which everything is stopped, whatever happens
GO_VARIABLE = "ID_DEVNET_GO"
INDEXER_ADDRESS_LAST = 9  # 127.P.9: below the nodes' addresses (127.P.11 and up)
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


class GateError(Exception):
    """A refusal or a failure the launcher reports and stops on."""


class Fatal(GateError):
    """A failure no wait can cure (a process that ended)."""


class Interrupted(Fatal):
    """The launcher was asked to end (a signal) while it was working."""


def _raise_interrupted(signum, frame):
    raise Interrupted(f"signal {signal.Signals(signum).name}")


class SignalsAs:
    """For a block: the stop signals (SIGTERM, SIGHUP, SIGINT) raise `Interrupted`, or are ignored.

    The old handlers come back at the end. Outside the main thread nothing is installed."""

    NAMES = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)

    def __init__(self, handler):
        self.handler = handler
        self.old = {}

    def __enter__(self):
        for number in self.NAMES:
            try:
                self.old[number] = signal.signal(number, self.handler)
            except ValueError:
                break
        return self

    def __exit__(self, *exc):
        for number, old in self.old.items():
            signal.signal(number, old)
        return False


def signals_raise():
    return SignalsAs(_raise_interrupted)


def signals_ignored():
    return SignalsAs(signal.SIG_IGN)


# ---------------------------------------------------------------------------------------------
# configuration


def loopback(host, what):
    """`host` as an IPv4 address inside 127.0.0.0/8, else a refusal."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise GateError(f"{what} {host!r} is not an address") from None
    if address.version != 4 or not address.is_loopback:
        raise GateError(f"{what} {host} is not a loopback address: every listener binds 127.0.0.1 only")
    return str(address)


ENDPOINT_PROGRAM = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gate_endpoint.py")


def default_endpoint_cmd():
    """The command of the stand-in endpoint that sits beside this script (a test stand-in for the gate run), or ''."""
    if not os.path.isfile(ENDPOINT_PROGRAM):
        return ""
    return " ".join([
        shlex.quote(sys.executable), "-B", shlex.quote(ENDPOINT_PROGRAM),
        "--host", "{host}", "--port", "{port}", "--relay", "{relay}", "--token-file", "{token_file}",
    ])


class Config:
    """The launcher's settings, from the environment, checked."""

    def __init__(self, env):
        get = lambda name, default: env.get(name, default)  # noqa: E731
        try:
            self.rounds = int(get("GATE_ROUNDS", "2"))
        except ValueError:
            raise GateError("GATE_ROUNDS is not a number") from None
        if self.rounds > MAX_ROUNDS:
            raise GateError(
                f"GATE_ROUNDS {self.rounds} is above the short-run bound of {MAX_ROUNDS} rounds: refused"
            )
        if self.rounds < 1:
            raise GateError("GATE_ROUNDS must be at least 1")
        self.bind = get("GATE_BIND", "127.0.0.1")
        if loopback(self.bind, "GATE_BIND") != "127.0.0.1":
            raise GateError(f"GATE_BIND {self.bind} is not 127.0.0.1: the launcher's own listeners bind 127.0.0.1 only")
        self.prefix = get("GATE_PREFIX", "127.0.0")
        parts = self.prefix.split(".")
        if len(parts) != 3 or not all(p.isascii() and p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            raise GateError(f"GATE_PREFIX {self.prefix!r} is not an address prefix such as 127.0.0")
        loopback(self.prefix + ".1", "GATE_PREFIX")
        self.seed = get("GATE_SEED", "gate-devnet")
        self.epoch_delay = self._number(env, "GATE_EPOCH_DELAY", 120, 30, 600)
        self.grace = self._number(env, "GATE_GRACE_SECONDS", 180, 30, 240)  # the forgers stop + grace stays inside the hard limit
        low, _, high = get("GATE_PORT_RANGE", "28670-28699").partition("-")
        if not (low.isascii() and low.isdigit() and high.isascii() and high.isdigit() and 1024 <= int(low) <= int(high) <= 65535):
            raise GateError("GATE_PORT_RANGE is not LOW-HIGH ports of 1024 or more")
        self.ports = (int(low), int(high))
        self.forward_base = self._number(env, "GATE_FORWARD_BASE", 39000, 1024, 65000)
        target = env.get("CARGO_TARGET_DIR") or "target"
        self.runs_chosen = bool(env.get("GATE_RUNS") or env.get("CARGO_TARGET_DIR"))
        self.runs = os.path.abspath(get("GATE_RUNS", os.path.join(target, "gate-devnet")))
        self.heartwood = os.path.abspath(get("GATE_HEARTWOOD", os.path.join(target, "debug", "heartwood")))
        self.phrase_file = get("GATE_PHRASE_FILE", "")
        self.ssh_target = get("GATE_SSH_TARGET", "USER@SERVER")
        # GATE_ENDPOINT_CMD: unset = the stand-in next to this script (when the program is there), "off" or empty = no
        # endpoint, anything else = that command (placeholders {host} {port} {relay} {relays} {indexer} {token_file}).
        self.endpoint_cmd = default_endpoint_cmd() if "GATE_ENDPOINT_CMD" not in env else ("" if env["GATE_ENDPOINT_CMD"].strip() in ("", "off") else env["GATE_ENDPOINT_CMD"])
        self.stand_in = bool(self.endpoint_cmd) and self.endpoint_cmd == default_endpoint_cmd()
        # how the endpoint is named in what the run says: a custom command keeps the neutral word
        self.endpoint_word = "the endpoint stand-in" if self.stand_in else "the endpoint"
        self.run_name = get("GATE_RUN_NAME", "")
        if self.run_name and not (
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", self.run_name, re.ASCII) and self.run_name != "current"
        ):
            raise GateError("GATE_RUN_NAME is not a name of up to 64 letters, digits, . _ - (not 'current')")
        self.min_free_bytes = 3 * 1024**3

    @staticmethod
    def _number(env, name, default, low, high):
        try:
            value = int(env.get(name, default))
        except ValueError:
            raise GateError(f"{name} is not a number") from None
        if not low <= value <= high:
            raise GateError(f"{name} {value} is outside {low}..{high}")
        return value

    @property
    def end_height(self):
        """The last height of the last round: the forgers stop there."""
        return self.rounds * SEATS

    @property
    def sdk_max_height(self):
        """The end-to-end run's own bound, one above: 1 + rounds * seats."""
        return 1 + self.rounds * SEATS

    def node_address(self, k):
        return f"{self.prefix}.{10 + k}"

    def indexer_address(self):
        return f"{self.prefix}.{INDEXER_ADDRESS_LAST}"

    def relay_url(self, k):
        return f"http://{self.node_address(k)}:{API_PORT}/api"


# ---------------------------------------------------------------------------------------------
# small system pieces (replaced in the tests)


class System:
    """The clock, the sleep, the HTTP calls and the processes, behind one seam."""

    def now(self):
        return time.time()

    def sleep(self, seconds):
        time.sleep(seconds)

    def post(self, url, body, timeout=4.0, headers=None):
        """POST a JSON object; the decoded answer, or a GateError naming the failure (never the headers)."""
        data = json.dumps(body).encode()
        request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **(headers or {})}, method="POST")
        try:
            with NO_PROXY.open(request, timeout=timeout) as reply:  # (loopback URLs only, never through a proxy)
                return json.loads(reply.read().decode())
        except urllib.error.HTTPError as error:
            error.close()  # the answer's socket is released at once, not when the object is collected
            raise GateError(f"{url}: HTTP {error.code}") from None
        except (urllib.error.URLError, OSError, ValueError) as error:
            raise GateError(f"{url}: {error}") from None

    def run(self, argv, env=None, timeout=300):
        """Run a program to its end: (exit code, output text)."""
        try:
            done = subprocess.run(
                argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, timeout=timeout, check=False,
            )
        except subprocess.TimeoutExpired as error:
            return 124, f"timed out after {timeout} s\n{(error.output or '')}"
        except OSError as error:
            return 127, str(error)
        return done.returncode, done.stdout

    def listeners(self, ports):
        """The listeners on `ports` that are not on loopback."""
        return audit_listeners(ports)

    def foreign_listeners(self):
        """Every listener of this host on any port that is not on loopback, as a set."""
        return set(audit_listeners(None))

    def spawn(self, argv, env, log_path):
        """Start a program on its own session, output to `log_path`; its PID."""
        with open(log_path, "ab") as log:
            process = subprocess.Popen(  # noqa: S603
                argv, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        return process.pid


def proc_start(pid):
    """The start time (clock ticks since boot) of process `pid` from /proc, or None."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as stat:
            text = stat.read().decode(errors="replace")
    except OSError:
        return None
    rest = text[text.rfind(")") + 2 :].split()
    return rest[19] if len(rest) > 19 and rest[0] != "Z" else None


def boot_id():
    """The identifier of this boot of the host: a PID of an earlier boot is never the same process."""
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as handle:
            return handle.read().strip()
    except OSError:
        return None


def proc_comm(pid):
    """The name of a process (for the record and for people reading it; it is not part of the identity)."""
    try:
        with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace") as handle:
            return handle.read().strip()
    except OSError:
        return None


def record_process(pid):
    """What is written down about a process the launcher started: PID, start time, boot, name."""
    return {"pid": pid, "start": proc_start(pid), "boot": boot_id(), "comm": proc_comm(pid)}


def alive(record):
    """True when the recorded process is the one running now under that PID.

    The start time and, when recorded, the boot identifier must both match. The name is not compared: a
    process may rename itself, and a mismatch there would leave a run's process running."""
    if not record or record.get("start") is None:
        return False
    if record.get("boot") not in (None, boot_id()):
        return False
    return proc_start(record["pid"]) == record["start"]


def send_signal(record, sig):
    """Signal the recorded process, through a pidfd where the host has one.

    The pidfd is opened first and the identity is checked after: the signal then goes to the process the
    check saw, not to a later holder of the PID. Without pidfd support the plain PID is signalled right
    after the check."""
    pid = record["pid"]
    try:
        descriptor = os.pidfd_open(pid)
    except (AttributeError, OSError):
        descriptor = None
    try:
        if not alive(record):
            raise ProcessLookupError(pid)
        if descriptor is not None:
            signal.pidfd_send_signal(descriptor, sig)
        else:
            os.kill(pid, sig)
    finally:
        if descriptor is not None:
            os.close(descriptor)


def stop_recorded(record, system, wait=20.0):
    """Stop the recorded process by its PID: SIGTERM, then SIGKILL after `wait` seconds.

    The PID is signalled only while its start time and boot still equal the recorded ones. Never a name
    match, never a group: the recorded process alone."""
    if not alive(record):
        return "not running"
    for sig, patience in ((signal.SIGTERM, wait), (signal.SIGKILL, 10.0)):
        try:
            send_signal(record, sig)
        except ProcessLookupError:
            return "stopped"
        deadline = system.now() + patience
        while system.now() < deadline:
            if not alive(record):
                return "stopped" if sig == signal.SIGTERM else "killed"
            system.sleep(0.2)
    raise GateError(f"process {record['pid']} did not end after SIGKILL")


def parse_listeners(text, ports):
    """The LISTEN sockets of /proc/net/tcp (or tcp6) `text` on one of `ports` (all ports when None) whose address is not loopback."""
    bad = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 4 or fields[3] != "0A":
            continue
        address, _, port_hex = fields[1].rpartition(":")
        port = int(port_hex, 16)
        if ports is not None and port not in ports:
            continue
        if len(address) == 8:  # IPv4, little-endian bytes
            octets = bytes.fromhex(address)[::-1]
            ok = octets[0] == 127
            shown = ".".join(str(b) for b in octets)
        else:  # IPv6: ::1 or ::ffff:127.x.y.z
            raw = bytes.fromhex(address)
            words = [raw[i : i + 4][::-1] for i in range(0, 16, 4)]
            flat = b"".join(words)
            ok = flat == b"\x00" * 15 + b"\x01" or (flat[:12] == b"\x00" * 10 + b"\xff\xff" and flat[12] == 127)
            shown = ipaddress.ip_address(flat).compressed
        if not ok:
            bad.append((shown, port))
    return bad


def audit_listeners(ports):
    """The sockets of this host that listen on one of `ports` (any port when None) without being on loopback."""
    bad = []
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(name, encoding="ascii") as handle:
                bad += parse_listeners(handle.read(), None if ports is None else set(ports))
        except OSError:
            continue
    return bad


def port_is_free(host, port):
    """True when nothing listens on host:port (a socket in TIME_WAIT does not count)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((host, port))
        except OSError:
            return False
    return True


def take_ports(cfg, count):
    """The first `count` free ports of the range on the bind address."""
    found = [p for p in range(cfg.ports[0], cfg.ports[1] + 1) if port_is_free(cfg.bind, p)][:count]
    if len(found) < count:
        raise GateError(f"fewer than {count} free ports in {cfg.ports[0]}-{cfg.ports[1]}")
    return found


# ---------------------------------------------------------------------------------------------
# the run directory and its state


def utc(seconds):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def write_private(path, text, exclusive=False):
    """Write `text` to `path` with mode 0600 (replaced atomically unless `exclusive`)."""
    if exclusive:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as handle:
            handle.write(text)
        return
    temporary = f"{path}.{os.getpid()}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(text)
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


class Run:
    """One run's directory and its state file."""

    def __init__(self, directory):
        self.dir = directory
        self.state_path = os.path.join(directory, "state.json")
        self.state = {}

    @property
    def devnet(self):
        return os.path.join(self.dir, "devnet")

    @property
    def home(self):
        """The home directory the devnet's processes see: a directory of this run's own, so that what a node
        keeps under the home directory (a forger's host-wide lock under `~/.local/share/<token>`) never
        depends on the machine's home being writable, and a run leaves nothing there."""
        return os.path.join(self.dir, "home")

    @property
    def indexer_dir(self):
        return os.path.join(self.dir, "indexer")

    @property
    def logs(self):
        return os.path.join(self.dir, "logs")

    @property
    def token_file(self):
        return os.path.join(self.dir, "endpoint.token")

    @property
    def env_file(self):
        return os.path.join(self.dir, "e2e.env")

    def load(self):
        try:
            with open(self.state_path, encoding="utf-8") as handle:
                self.state = json.load(handle)
        except (OSError, ValueError) as error:
            raise GateError(f"{self.state_path}: {error}") from None
        return self.state

    def save(self):
        write_private(self.state_path, json.dumps(self.state, indent=2, sort_keys=True) + "\n")


def require_private(path):
    """A directory or file this user owns that no other account can write; else a refusal.

    `current` and `state.json` name the processes `down` signals: they are trusted only when private."""
    info = os.stat(path)
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise GateError(
            f"{path} is not private (uid {info.st_uid}, mode {info.st_mode & 0o777:03o}): it must belong to this user"
            " and be writable by no one else"
        )


def find_run(cfg, name=None):
    """The run named `name` (an id or a path), else the one `current` points to."""
    if name:
        path = name if os.sep in name else os.path.join(cfg.runs, name)
    else:
        path = os.path.join(cfg.runs, "current")
    path = os.path.realpath(path)
    if not os.path.isfile(os.path.join(path, "state.json")):
        raise GateError(f"no run at {path}")
    require_private(path)
    require_private(os.path.join(path, "state.json"))
    run = Run(path)
    run.load()
    return run


def unfinished_runs(cfg):
    """The runs under `cfg.runs` whose state shows no stop."""
    found = []
    try:
        names = sorted(os.listdir(cfg.runs))
    except OSError:
        return found
    for name in names:
        path = os.path.join(cfg.runs, name, "state.json")
        if not os.path.isfile(path) or os.path.islink(os.path.join(cfg.runs, name)):
            continue
        try:
            with open(path, encoding="utf-8") as handle:
                state = json.load(handle)
        except (OSError, ValueError):
            found.append((name, "state.json unreadable"))
            continue
        if not state.get("stopped_at"):
            found.append((name, state.get("status", "?")))
    return found


# ---------------------------------------------------------------------------------------------
# the chain's answers


def read_chain(system, base_url, headers=None):
    """The chain identity and tip a node answers at `base_url` (ending in /api); `headers` for an endpoint with a token.

    The indexer also serves these routes, but the launcher reads its progress on its own status route, with `read_indexer`."""
    extra = {} if headers is None else {"headers": headers}
    listed = system.post(base_url + "/network/list", {}, **extra)
    identifiers = listed.get("network_identifiers") if isinstance(listed, dict) else None
    if not identifiers or not isinstance(identifiers[0], dict):
        raise GateError(f"{base_url}/network/list: no network identifier in the answer")
    status = system.post(base_url + "/network/status", {"network_identifier": identifiers[0]}, **extra)
    try:
        genesis = status["genesis_block_identifier"]["hash"]
        chain_id = status["metadata"]["chain_id"]
        tip = status["current_block_identifier"]["index"]
        synced = bool(status.get("sync_status", {}).get("synced", False))
    except (KeyError, TypeError):
        raise GateError(f"{base_url}/network/status: the answer lacks the genesis, the chain id or the tip") from None
    ok = isinstance(genesis, str) and len(genesis) == 64 and all(c in "0123456789abcdef" for c in genesis)
    if not ok or not isinstance(chain_id, int) or isinstance(chain_id, bool) or not isinstance(tip, int):
        raise GateError(f"{base_url}/network/status: the genesis hash, chain id or tip has a wrong form")
    return {"chain_id": chain_id, "genesis_hash": genesis, "tip": tip, "synced": synced, "network": identifiers[0]}


INDEXER_STATUS_ROUTE = "/indexer/status"  # the indexer serves its own routes under /api (docs/spec/indexer.md 2.16); /network/* is the relay's
INDEXER_STATES = ("following", "catching_up", "chain_mismatch", "halted")


def read_indexer(system, base_url, network):
    """The chain and the tip the indexer at `base_url` (ending in /api) reports on `/indexer/status`.

    The indexer also serves /network/list and /network/status, but the network identifier is taken from
    the caller (read from a relay) rather than asked of the indexer. `relay` is None until the indexer has reached its relay once."""
    status = system.post(base_url + INDEXER_STATUS_ROUTE, {"network_identifier": network})
    try:
        genesis, chain_id, state = status["genesis_hash"], status["chain_id"], status["state"]
        tip_block = status.get("indexed_block_identifier")
        tip = tip_block["index"] if tip_block is not None else 0
        relay = status.get("relay")
        relay_tip = relay["tip_index"] if relay is not None else None
    except (KeyError, TypeError):
        raise GateError(f"{base_url}{INDEXER_STATUS_ROUTE}: the answer lacks the chain id, the genesis hash, the state or the tip") from None
    ok = isinstance(genesis, str) and len(genesis) == 64 and all(c in "0123456789abcdef" for c in genesis)
    ints = (chain_id, tip) + (() if relay is None else (relay_tip,))
    if not ok or state not in INDEXER_STATES or any(not isinstance(v, int) or isinstance(v, bool) for v in ints):
        raise GateError(f"{base_url}{INDEXER_STATUS_ROUTE}: the genesis hash, chain id, state or tip has a wrong form")
    return {"chain_id": chain_id, "genesis_hash": genesis, "tip": tip, "state": state, "relay_tip": relay_tip}


# ---------------------------------------------------------------------------------------------
# the commands the launcher runs


STRICT_NOTE = (
    "note: a strict run honours no excuse, so it also needs the Go checkout (ICEROOT_E2E_GO_DIR, a Go toolchain), the"
    " Rust checkout (SDK_RUST_DIR) and a directory for the results (E2E_ARTIFACTS); the names in <> are yours to fill"
)


def make_line(env_path, endpoint):
    """The make command of the end-to-end run; the strict form names every checkout it needs."""
    line = f"make sdk-3b-e2e E2E_ENV={shlex.quote(env_path)}"
    if endpoint:
        line += " E2E_STRICT=1 ICEROOT_E2E_GO_DIR=<sdk-go checkout> SDK_RUST_DIR=<sdk-rust checkout> E2E_ARTIFACTS=<results directory>"
    return line


def devnet_argv(cfg, root, rest):
    return [cfg.heartwood, "devnet", "--dir", root, *rest]


def devnet_env(run):
    """The environment of the devnet's commands: this process's, with HOME set to the run's own home directory
    (made private here). The devnet's nodes inherit it through the supervisors."""
    os.makedirs(run.home, mode=0o700, exist_ok=True)
    env = dict(os.environ)
    env["HOME"] = run.home
    return env


def init_argv(cfg, root):
    return devnet_argv(cfg, root, [
        "init", "--validators", str(NODES), "--relays", "0", "--seed", cfg.seed,
        "--address-prefix", cfg.prefix, "--epoch-delay", str(cfg.epoch_delay),
        "--log-level", "info", "--donation-validators", ",".join(str(n) for n in DONATION_VALIDATORS), "--force",
    ])


def indexer_env(run, cfg, base=None):
    """The environment of the indexer's commands: its five path variables, then its `.env`."""
    root = run.indexer_dir
    env = dict(os.environ if base is None else base)
    for kind, name in (("CONFIG", "config"), ("DATA", "data"), ("CACHE", "cache"), ("LOG", "log"), ("TEMP", "temp")):
        env[f"HEARTWOOD_PATH_{kind}"] = os.path.join(root, name)
    try:
        with open(os.path.join(root, "config", ".env"), encoding="utf-8") as handle:
            for line in handle.read().splitlines():
                if line.strip() and not line.lstrip().startswith("#") and "=" in line:
                    key, _, value = line.partition("=")
                    env[key.strip()] = value.strip()
    except OSError:
        pass
    return env


INDEXER_TOKEN = "indexer"
NETWORK = "devnet"


def node_key_argv(cfg):
    return [cfg.heartwood, "config", "node-key", "--token", INDEXER_TOKEN, "--network", NETWORK]


def indexer_argv(cfg):
    return [cfg.heartwood, "indexer", "run", "--token", INDEXER_TOKEN, "--network", NETWORK]


def endpoint_argv(cfg, run, port, relays, indexer):
    """The endpoint command with its placeholders filled, or None when none is configured."""
    if not cfg.endpoint_cmd.strip():
        return None
    words = shlex.split(cfg.endpoint_cmd)
    values = {
        "host": cfg.bind, "port": str(port), "relay": relays[0], "relays": ",".join(relays),
        "indexer": indexer, "token_file": run.token_file,
    }
    try:
        return [word.format(**values) for word in words]
    except (KeyError, IndexError):
        raise GateError("GATE_ENDPOINT_CMD names a placeholder other than {host} {port} {relay} {relays} {indexer} {token_file}") from None


def read_manifest(root):
    path = os.path.join(root, "devnet.json")
    try:
        with open(path, encoding="utf-8") as handle:
            manifest = json.load(handle)
        nodes = {int(n["node"]): n for n in manifest["nodes"]}
        for k in range(1, NODES + 1):
            if not isinstance(nodes[k]["nodeId"], str) or not nodes[k]["address"]:
                raise ValueError(f"node {k}")
        return manifest, nodes
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise GateError(f"{path}: not the manifest of a five-node devnet ({error})") from None


FIXTURE_SEEDS = os.path.join(REPO, "tools", "devnet-fixtures", "devnet-seeds.json")


def sha256_file(path):
    try:
        with open(path, "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    except OSError as error:
        raise GateError(f"{path}: {error}") from None


def json_file(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as error:
        raise GateError(f"{path}: not readable as JSON ({error})") from None


def fixture_validator_name(number):
    """The name of fixture validator `number`, read from the public seed fixture of this checkout (no key is read)."""
    document = json_file(FIXTURE_SEEDS)
    try:
        name = document["validators"][number]["name"]
    except (KeyError, IndexError, TypeError):
        raise GateError(f"{FIXTURE_SEEDS}: no validator {number}") from None
    if not isinstance(name, str):
        raise GateError(f"{FIXTURE_SEEDS}: validator {number} has no name")
    return name


def check_donations(root):
    """Read the generated chain files (no key, no re-derivation) and refuse a chain whose donations go to a funder.

    The files are `genesis/crypto/milestones.json` (the donation list), `genesis/wallets.json` (the addresses of the
    three plain accounts, which are the end-to-end funders, and of the validators) and the copy of the milestones file
    each node holds. The bring-up fails when a donation recipient is the address of one of the three funder accounts, when the
    recipients are not exactly the accounts of fixture validators DONATION_VALIDATORS, or when a node holds another milestones file.
    Returns the SHA-256 of the milestones file, as read, and the recipients."""
    milestones_path = os.path.join(root, "genesis", "crypto", "milestones.json")
    digest = sha256_file(milestones_path)
    document = json_file(milestones_path)
    entries = document.get("milestones") if isinstance(document, dict) else None
    if not isinstance(entries, list) or not entries:
        raise GateError(f"{milestones_path}: no milestones")
    recipients = []
    for entry in entries:
        for donation in (entry.get("donations") or []) if isinstance(entry, dict) else []:
            address = donation.get("address") if isinstance(donation, dict) else None
            if not isinstance(address, str) or not address:
                raise GateError(f"{milestones_path}: a donation without an address")
            recipients.append(address)
    if not recipients:
        raise GateError(f"{milestones_path}: lists no donation recipient")
    wallets_path = os.path.join(root, "genesis", "wallets.json")
    wallets = json_file(wallets_path)
    accounts = wallets.get("accounts") if isinstance(wallets, dict) else None
    funders = [a.get("address") if isinstance(a, dict) else None for a in accounts or []]
    if len(funders) != len(FUNDER_LABELS) or any(not isinstance(a, str) or not a for a in funders):
        raise GateError(f"{wallets_path}: not the three plain accounts the end-to-end legs fund from")
    for address in recipients:
        if address in funders:
            raise GateError(f"the chain's donations go to {address}, the account {FUNDER_LABELS[funders.index(address)]}:"
                            " a funder's balance would rise between the reads of case 3")
    listed = {}
    for validator in wallets.get("validators") or []:
        if isinstance(validator, dict) and isinstance(validator.get("name"), str) and isinstance(validator.get("address"), str):
            listed[validator["name"]] = validator["address"]
    names = [fixture_validator_name(number) for number in DONATION_VALIDATORS]
    if any(name not in listed for name in names):
        raise GateError(f"{wallets_path}: no wallet for {', '.join(names)}")
    wanted = sorted(listed[name] for name in names)
    if sorted(recipients) != wanted:
        raise GateError(f"the chain's donations go to {', '.join(sorted(recipients))}, not to the accounts of {', '.join(names)}"
                        f" ({', '.join(wanted)}): the node binary did not take --donation-validators")
    for k in range(1, NODES + 1):
        held = sha256_file(os.path.join(root, f"node{k}", "config", "crypto", "milestones.json"))
        if held != digest:
            raise GateError(f"node {k} holds a milestones file (sha256 {held}) other than the chain's ({digest})")
    return {"milestones_sha256": digest, "validators": names, "recipients": sorted(recipients)}


def write_indexer_tree(cfg, run, manifest, nodes, http_port):
    """The indexer's tree under RUN/indexer: the chain's genesis files, its profile, the first node as peer.

    The node key is made by `heartwood config node-key` afterwards (a fresh key, never a node's)."""
    for name in ("", "config", "data", "cache", "log", "temp"):
        path = os.path.join(run.indexer_dir, name)
        os.makedirs(path, mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
    config = os.path.join(run.indexer_dir, "config")
    crypto = os.path.join(config, "crypto")
    source = os.path.join(run.devnet, "node1", "config", "crypto")
    shutil.copytree(source, crypto, dirs_exist_ok=True)
    address = cfg.indexer_address()
    loopback(address, "the indexer's address")
    write_private(os.path.join(config, "config.json"), json.dumps({"token": INDEXER_TOKEN, "network": NETWORK}, indent=2) + "\n")
    write_private(
        os.path.join(config, ".env"),
        "# The gate devnet's indexer.\nHEARTWOOD_LOG_LEVEL=info\nHEARTWOOD_LOG_LEVEL_FILE=info\n\n"
        f"HEARTWOOD_P2P_HOST={address}\nHEARTWOOD_P2P_PORT={P2P_PORT}\nHEARTWOOD_P2P_MIN_NETWORK_REACH=1\n",
    )
    first = nodes[1]
    loopback(first["address"], "node 1's address")
    write_private(
        os.path.join(config, "peers.json"),
        json.dumps({"list": [{"ip": first["address"], "port": P2P_PORT, "nodeId": first["nodeId"]}]}, indent=2) + "\n",
    )
    package = lambda name: {"package": f"heartwood-{name}"}  # noqa: E731
    plugins = [
        package("logger"), package("state"), package("database"), package("transactions"),
        # The one relay is a seed that is accepted when the indexer boots, and node 1 answers "App is not ready" (499)
        # until its own boot has ended, which can be some seconds after its listener is up. With skipDiscovery nothing
        # asks again at boot, so the follower's own retry must stay on: it accepts the seeds again every second while the
        # peers are fewer than the minimum reach (HEARTWOOD_P2P_MIN_NETWORK_REACH=1 in .env). That is why
        # ignoreMinimumNetworkReach is NOT set here: it makes the minimum count as reached with no peer at all.
        {"package": "heartwood-p2p", "options": {
            "skipDiscovery": True, "remoteAccess": [address],
            "devnet": {"addressing": "alias", "address": address},
        }},
        package("blockchain"),
        {"package": "heartwood-indexer", "options": {"server": {"http": {"host": cfg.bind, "port": http_port}}}},
    ]
    app = {"core": {"plugins": []}, "relay": {"plugins": []}, "forger": {"plugins": []}, "indexer": {"plugins": plugins}}
    write_private(os.path.join(config, "app.json"), json.dumps(app, indent=2) + "\n")


def plan_lines(cfg, ports=None):
    """Every command `up` runs, in order, as printable lines. Starts nothing."""
    run = "RUN"
    root = f"{run}/devnet"
    ports = ports or ["<indexer port>", "<endpoint port>"]
    idx = ports[0]
    lines = [
        f"gate devnet plan: {NODES} nodes, {SEATS} validators, {cfg.rounds} rounds, the forgers stop at height {cfg.end_height}",
        f"run directory: {cfg.runs}/<UTC time>-<pid> (state, logs, devnet, indexer, endpoint.token 0600, e2e.env 0600)",
        f"binary: {cfg.heartwood}",
        f"listeners: nodes {cfg.prefix}.11-{cfg.prefix}.{10 + NODES} ports {P2P_PORT}/{API_PORT}; indexer {cfg.bind}:{idx};"
        f" endpoint {cfg.bind}:{ports[1]}; the indexer's peer address {cfg.indexer_address()}:{P2P_PORT}; all loopback",
        "",
        "1. refuse when a previous run has no stop record, when ID_DEVNET_GO is not yes, or when disk or ports are short",
        "2. " + shlex.join(init_argv(cfg, root)),
        "   then read RUN/devnet/genesis/crypto/milestones.json and wallets.json: refuse when a donation recipient is one of the three funder accounts"
        " or not the account of fixture validator 51 or 52, or when a node holds another milestones file; record the file's SHA-256",
        "3. " + shlex.join(devnet_argv(cfg, root, ["start"])) + "   (then the same check again: `start` may re-stamp the chain)",
        f"4. write {run}/indexer/{{config,data,cache,log,temp}} (genesis files of node 1, profile, peers.json = node 1 only)",
        "5. " + shlex.join(node_key_argv(cfg)) + "   (HEARTWOOD_PATH_* = RUN/indexer/...)",
        "6. " + shlex.join(indexer_argv(cfg)) + "   (background; PID and start time recorded)",
    ]
    argv = endpoint_argv(cfg, Run(run), ports[1], [cfg.relay_url(k) for k in range(1, NODES + 1)],
                         f"http://{cfg.bind}:{idx}/api")
    lines.append("7. " + (shlex.join(argv) + "   (the test stand-in endpoint for the gate run: loopback, a bearer token, four routes)"
                           if argv else "endpoint: NOT STARTED (GATE_ENDPOINT_CMD is off, or the stand-in program is missing)"))
    lines += [
        "   token: random, written to RUN/endpoint.token (0600), never printed",
        "8. check every listener on the run's ports is loopback (/proc/net/tcp)",
        f"9. wait (bounded) for node 1 to reach height 3, all nodes to agree on the chain, the indexer to be within 2 blocks",
        "10. write RUN/e2e.env (0600): chain id and genesis hash read from the running chain; print the make command",
        f"11. the watcher (a process of its own, or this process with --hold): at height {cfg.end_height} (the highest tip of the five relays)"
        f" or at the epoch + {(cfg.end_height - 1) * BLOCK_SECONDS} s, whichever is first, `devnet stop --role forger`; {cfg.grace} s later stop everything;"
        f" hard stop at the epoch + {cfg.end_height * BLOCK_SECONDS} s + {HARD_SLACK} s, by a second process (deadline) as well",
        "down: stop the watcher, the endpoint and the indexer by recorded PID, then `" +
        shlex.join(devnet_argv(cfg, root, ["stop"])) + "`; check no listener is left",
    ]
    return lines


# ---------------------------------------------------------------------------------------------
# the launcher


class Launcher:
    def __init__(self, cfg, system=None, out=None):
        self.baseline = set()
        self.cfg = cfg
        self.system = system or System()
        self.out = out or sys.stdout
        self.configured = cfg.heartwood  # the binary GATE_HEARTWOOD or the default names, whatever a run records
        self.bound = None  # the directory of the run whose recorded binary this launcher has taken

    def say(self, text=""):
        print(text, file=self.out, flush=True)

    # -- the binary of a recorded run -------------------------------------------------------------

    def bind_binary(self, run):
        """Make this launcher run the node binary the run was started with (`heartwood` in its state).

        The recorded file wins over GATE_HEARTWOOD and the default whenever it is there and executable; when it is gone the
        configured one stays and the message names both. A run with no binary recorded keeps the configured one."""
        if self.bound == run.dir:
            return
        self.bound = run.dir
        self.cfg.heartwood = self.configured  # a binary taken for another run is not kept for this one
        recorded = run.state.get("heartwood")
        if not isinstance(recorded, str) or not os.path.isabs(recorded):
            return
        if os.path.isfile(recorded) and os.access(recorded, os.X_OK):
            self.cfg.heartwood = recorded
        else:
            self.say(f"gate devnet: the binary this run was started with ({recorded}) is not an executable file; using {self.cfg.heartwood}")

    # -- preflight ----------------------------------------------------------------------------

    def preflight(self):
        cfg = self.cfg
        pending = unfinished_runs(cfg)
        if pending:
            names = ", ".join(f"{name} ({status})" for name, status in pending)
            raise GateError(f"a run has no stop record: {names}; run `gate_devnet.py --run NAME down` for it first")
        if not os.path.isfile(cfg.heartwood) or not os.access(cfg.heartwood, os.X_OK):
            raise GateError(f"{cfg.heartwood} is not an executable: build the node with the devnet feature first")
        if not self.cfg.runs_chosen:
            raise GateError(
                "neither GATE_RUNS nor CARGO_TARGET_DIR is set: the runs would go under the current directory"
                " (the root disk of a worktree); set one of them to a directory on the build volume"
            )
        os.makedirs(cfg.runs, mode=0o700, exist_ok=True)
        require_private(cfg.runs)
        if shutil.disk_usage(cfg.runs).free < cfg.min_free_bytes:
            raise GateError(f"less than 3 GiB free under {cfg.runs}")
        for k in range(1, NODES + 1):
            for port in (P2P_PORT, API_PORT):
                if not port_is_free(cfg.node_address(k), port):
                    raise GateError(f"{cfg.node_address(k)}:{port} is in use: another devnet runs here, or choose GATE_PREFIX")
        if not port_is_free(cfg.indexer_address(), P2P_PORT):
            raise GateError(f"{cfg.indexer_address()}:{P2P_PORT} is in use")
        if cfg.run_name and os.path.lexists(os.path.join(cfg.runs, cfg.run_name)):
            raise GateError(f"a run named {cfg.run_name} exists already under {cfg.runs}")
        self.baseline = self.system.foreign_listeners()  # what already listens off loopback, whatever its port

    # -- waits --------------------------------------------------------------------------------

    def wait_for(self, what, test, seconds, step=2.0):
        """Poll `test()` (a value or None) until it answers or `seconds` pass, then a GateError."""
        deadline = self.system.now() + seconds
        last = None
        while True:
            try:
                value = test()
                if value:
                    return value
                last = None
            except GateError as error:
                if isinstance(error, Fatal):  # includes Interrupted
                    raise
                last = str(error)
            if self.system.now() >= deadline:
                raise GateError(f"{what}: not reached in {int(seconds)} s" + (f" (last: {last})" if last else ""))
            self.system.sleep(step)

    # -- bringing it up -------------------------------------------------------------------------

    def up(self, hold=False):
        cfg, system = self.cfg, self.system
        self.preflight()
        started = system.now()
        name = cfg.run_name or time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(started)) + f"-{os.getpid()}"
        run = Run(os.path.join(cfg.runs, name))
        os.makedirs(run.dir, mode=0o700)
        os.makedirs(run.logs, mode=0o700)
        link = os.path.join(cfg.runs, "current")
        if os.path.islink(link):
            os.unlink(link)
        os.symlink(run.dir, link)
        run.state = {
            "run": name, "status": "starting", "started_at": utc(started), "started_epoch": started,
            "rounds": cfg.rounds, "end_height": cfg.end_height, "prefix": cfg.prefix, "heartwood": cfg.heartwood,
            "grace_seconds": cfg.grace, "processes": {"launcher": record_process(os.getpid())}, "ports": {},
            "stopped_at": None,
            # until the epoch is read the hard limit allows for the epoch delay and a restamp by `start`
            "hard_epoch": started + cfg.epoch_delay + 600 + cfg.end_height * BLOCK_SECONDS + HARD_SLACK,
        }
        run.save()
        self.say(f"gate devnet: run {name} in {run.dir}")
        try:
            with signals_raise():
                self.bring_up(run, hold)
                if not hold:
                    self.start_watcher(run)
        except BaseException as error:  # a signal, an OSError, a KeyError: whatever ends the bring-up stops the run
            self.abort(run, error)
            raise
        if hold:
            self.say("gate devnet: holding: this process is the watcher until the bound or `down`")
            self.say(f"gate devnet: watch: {self.watch(run)}")
        return run

    def abort(self, run, error):
        """A bring-up that ended in an error of any kind: stop everything the run started."""
        with signals_ignored():
            text = str(error) if isinstance(error, GateError) else f"{type(error).__name__}: {error}"
            if self.stopped_from_outside(run):
                self.say(f"gate devnet: the run was stopped by a `down` during the bring-up ({text})")
                return
            run.state["status"] = "failed"
            run.state["failure"] = text
            try:
                run.save()
            except OSError:
                pass
            self.say(f"gate devnet: FAILED: {text}")
            self.say("gate devnet: stopping everything this run started")
            try:
                self.down(run, reason="bring-up failed")
            except Exception as stop_error:  # noqa: BLE001 (nothing may hide the first error)
                self.say(f"gate devnet: the stop also failed: {stop_error}")

    @staticmethod
    def stopped_from_outside(run):
        """True when the state on disk shows a stop begun or done that this process did not write."""
        try:
            disk = Run(run.dir)
            disk.load()
        except GateError:
            return False
        return bool(disk.state.get("stopped_at")) or disk.state.get("status") in ("stopping", "stopped", "stop-failed")

    def checkpoint(self, run):
        """Save the state, unless a `down` has begun a stop: a bring-up never overwrites a stop record."""
        if self.stopped_from_outside(run):
            raise Interrupted("the run was stopped by a `down` during the bring-up")
        run.save()

    def bring_up(self, run, hold=False):
        cfg, system = self.cfg, self.system
        self.start_helper(run, "deadline")  # the backstop: it stops the run at the hard limit even if this process dies
        indexer_port, endpoint_port = take_ports(cfg, 2)
        run.state["ports"] = {"indexer": indexer_port, "endpoint": endpoint_port, "p2p": P2P_PORT, "api": API_PORT}
        token = secrets.token_hex(32)
        write_private(run.token_file, token + "\n", exclusive=True)
        del token
        self.checkpoint(run)

        code, output = system.run(init_argv(cfg, run.devnet), env=devnet_env(run))
        self.log(run, "devnet-init", output)
        if code != 0:
            raise GateError(f"devnet init failed (exit {code}): {output.strip()[-400:]}")
        read_manifest(run.devnet)  # the files `init` left must be a five-node devnet before anything starts
        # No donation recipient may be an end-to-end funder: refused before anything starts.
        run.state["donations"] = check_donations(run.devnet)
        self.checkpoint(run)

        run.state["devnet_started"] = True  # written first: a launcher that dies inside `start` still stops it
        self.checkpoint(run)
        code, output = system.run(devnet_argv(cfg, run.devnet, ["start"]), env=devnet_env(run))
        self.log(run, "devnet-start", output)
        if code != 0:
            raise GateError(f"devnet start failed (exit {code}): {output.strip()[-400:]}")
        # `start` may have made the chain again with a later epoch: the manifest is read after it.
        manifest, nodes = read_manifest(run.devnet)
        again = check_donations(run.devnet)  # the file the nodes will read, after a possible re-stamp
        if again != run.state["donations"]:
            raise GateError("the milestones file or its recipients changed between `init` and `start`")
        for k in range(1, NODES + 1):
            loopback(nodes[k]["address"], f"node {k}'s address")
        run.state["epoch"] = manifest["epoch"]
        run.state["epoch_epoch"] = self.epoch_seconds(manifest["epoch"])
        run.state["hard_epoch"] = run.state["epoch_epoch"] + run.state["end_height"] * BLOCK_SECONDS + HARD_SLACK
        # A block of height h is never in a slot before h - 1 (height 2 may be in slot 1), and slot s starts at
        # epoch + 8 s. The block of height end + 2 is therefore not before slot end + 1: the forgers are stopped
        # by the clock at the start of slot end - 1, whatever the polls of the tips say.
        run.state["forger_stop_epoch"] = run.state["epoch_epoch"] + (run.state["end_height"] - 1) * BLOCK_SECONDS
        run.state["nodes"] = [
            {"node": k, "address": nodes[k]["address"], "api": f"http://{nodes[k]['address']}:{API_PORT}/api",
             "node_id": nodes[k]["nodeId"]} for k in range(1, NODES + 1)
        ]
        self.checkpoint(run)

        write_indexer_tree(cfg, run, manifest, nodes, indexer_port)
        env = indexer_env(run, cfg)
        code, output = system.run(node_key_argv(cfg), env=env)
        self.log(run, "indexer-node-key", output)
        if code != 0:
            raise GateError(f"the indexer's node key could not be made (exit {code}): {output.strip()[-400:]}")
        self.checkpoint(run)  # a `down` since the node key was made: the indexer is not started
        pid = system.spawn(indexer_argv(cfg), env, os.path.join(run.logs, "indexer.log"))
        run.state["processes"]["indexer"] = record_process(pid)
        self.checkpoint(run)

        relays = [n["api"] for n in run.state["nodes"]]
        indexer_url = f"http://{cfg.bind}:{indexer_port}/api"
        run.state["indexer_url"] = indexer_url
        argv = endpoint_argv(cfg, run, endpoint_port, relays, indexer_url)
        if argv:
            self.checkpoint(run)
            pid = system.spawn(argv, dict(os.environ), os.path.join(run.logs, "endpoint.log"))
            run.state["processes"]["endpoint"] = record_process(pid)
            run.state["endpoint_url"] = f"http://{cfg.bind}:{endpoint_port}/api"
        else:
            run.state["endpoint_url"] = None
            self.say("gate devnet: the endpoint is NOT STARTED: GATE_ENDPOINT_CMD is off or the stand-in program is missing;"
                     " case 16's endpoint step will be excused in a run that is not strict")
        self.checkpoint(run)

        ports = [P2P_PORT, API_PORT, indexer_port] + ([endpoint_port] if argv else [])
        self.audit_listeners(run, ports)

        epoch_wait = max(0.0, run.state["epoch_epoch"] - system.now())
        chain = self.wait_for("node 1 at height 3", lambda: self.height_at_least(relays[0], 3), epoch_wait + 180)
        for url in relays[1:]:
            other = self.wait_for(f"{url} at height 1", lambda url=url: read_chain(system, url), 120)
            if other["genesis_hash"] != chain["genesis_hash"] or other["chain_id"] != chain["chain_id"]:
                raise GateError(f"{url} serves another chain than node 1")
        if argv:
            self.wait_for(f"{cfg.endpoint_word} answers with its token", lambda: self.endpoint_answers(run, chain), 60)
        self.wait_for("the indexer caught up", lambda: self.indexer_caught_up(run, indexer_url, relays[0], chain), 240, step=3.0)
        self.audit_listeners(run, ports)

        recorded = manifest.get("genesisHash")
        if recorded != chain["genesis_hash"]:
            raise GateError(f"devnet.json records the genesis hash {recorded}, the running chain serves {chain['genesis_hash']}")
        run.state["chain"] = {"chain_id": chain["chain_id"], "genesis_hash": chain["genesis_hash"],
                              "milestones_sha256": again["milestones_sha256"]}
        run.state["status"] = "up"
        run.state["up_at"] = utc(system.now())
        if hold:
            run.state["processes"]["watch"] = record_process(os.getpid())
        self.checkpoint(run)
        self.report_up(run)

    def audit_listeners(self, run, ports):
        """No listener on the run's ports off loopback, and no new listener at all off loopback since the start.

        The second check is not by port: a process of the run that listens anywhere else is caught too."""
        wrong = self.system.listeners(ports)
        if wrong:
            raise GateError("a listener is not on loopback: " + ", ".join(f"{a}:{p}" for a, p in wrong))
        new = self.system.foreign_listeners() - self.baseline
        if new:
            raise GateError("a new listener appeared off loopback since the start: " + ", ".join(f"{a}:{p}" for a, p in sorted(new)))

    def start_helper(self, run, command):
        """Start `gate_devnet.py --run RUN <command>` ("watch" or "deadline") on its own session; record it."""
        argv = [sys.executable, "-B", os.path.abspath(__file__), "--run", run.dir, command]
        pid = self.system.spawn(argv, dict(os.environ), os.path.join(run.logs, command + ".log"))
        run.state["processes"][command] = record_process(pid)
        run.save()

    def start_watcher(self, run):
        self.start_helper(run, "watch")

    @staticmethod
    def epoch_seconds(text):
        return float(calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%SZ")))

    def height_at_least(self, url, height):
        chain = read_chain(self.system, url)
        return chain if chain["tip"] >= height else None

    def bearer(self, run):
        """The Authorization header of the endpoint, from the token file (the token is never printed or logged)."""
        with open(run.token_file, encoding="utf-8") as handle:
            return {"Authorization": "Bearer " + handle.read().strip()}

    def endpoint_answers(self, run, chain):
        """The endpoint, asked with its token, serves node 1's chain (the request of case 16, made once by the launcher)."""
        record = run.state["processes"].get("endpoint")
        if not alive(record):
            tail = ""
            try:
                with open(os.path.join(run.logs, "endpoint.log"), encoding="utf-8", errors="replace") as handle:
                    tail = handle.read()[-400:].strip()
            except OSError:
                pass
            raise Fatal(f"{self.cfg.endpoint_word} process ended: {tail}")
        through = read_chain(self.system, run.state["endpoint_url"], headers=self.bearer(run))
        if through["genesis_hash"] != chain["genesis_hash"] or through["chain_id"] != chain["chain_id"]:
            raise GateError(f"{self.cfg.endpoint_word} serves another chain than node 1")
        return through

    def indexer_caught_up(self, run, indexer_url, relay_url, chain):
        """The indexer has reached its relay and is within two blocks of node 1, on node 1's chain.

        It is asked on its own route (/indexer/status), not on the relay's /network/*: it serves those for the relay
        only. `relay` in its answer appears once it has been in contact with its relay, so it proves the peer."""
        if not alive(run.state["processes"].get("indexer")):
            tail = ""
            try:
                with open(os.path.join(run.logs, "indexer.log"), encoding="utf-8", errors="replace") as handle:
                    tail = handle.read()[-400:].strip()
            except OSError:
                pass
            raise Fatal(f"the indexer process ended: {tail}")
        index = read_indexer(self.system, indexer_url, chain["network"])
        if index["genesis_hash"] != chain["genesis_hash"] or index["chain_id"] != chain["chain_id"]:
            raise GateError("the indexer serves another chain than node 1")
        if index["state"] in ("halted", "chain_mismatch"):
            raise Fatal(f"the indexer reports the state {index['state']}")
        if index["relay_tip"] is None:
            raise GateError(f"the indexer has not reached its relay yet (state {index['state']}, indexed {index['tip']})")
        relay = read_chain(self.system, relay_url)
        return index if index["tip"] >= relay["tip"] - 2 else None

    def log(self, run, name, text):
        with open(os.path.join(run.logs, name + ".log"), "a", encoding="utf-8") as handle:
            handle.write(text)

    # -- the environment file ------------------------------------------------------------------

    def urls(self, run, forwarded):
        state, cfg = run.state, self.cfg
        if forwarded:
            local = lambda offset: f"http://127.0.0.1:{cfg.forward_base + offset}/api"  # noqa: E731
            relays = [local(k) for k in range(1, NODES + 1)]
            return relays, local(10), (local(11) if state.get("endpoint_url") else None)
        relays = [n["api"] for n in state["nodes"]]
        return relays, state["indexer_url"], state.get("endpoint_url")

    def write_env(self, run, forwarded):
        """RUN/e2e.env: the names of the end-to-end run, the chain read from the running chain now."""
        cfg = self.cfg
        relays, indexer, endpoint = self.urls(run, forwarded)
        first = [n["api"] for n in run.state["nodes"]][0]
        chain = read_chain(self.system, first)
        phrase = cfg.phrase_file
        if not phrase:
            local = os.path.join(REPO, "tools", "devnet-fixtures", "devnet-phrase.txt")
            phrase = "test/vectors/id/devnet-fixtures/devnet-phrase.txt" if forwarded or not os.path.isfile(local) else local
        lines = [
            "# The environment of `make sdk-3b-e2e` for this gate devnet (written by gate_devnet.py).",
            "# Mode 0600: it holds the endpoint token when an endpoint runs"
            + (" (the test stand-in for the gate run, not the testnet's endpoint)." if self.cfg.stand_in else "."),
            f"# Run {run.state['run']}; the chain below was read from the running chain.",
            f"ICEROOT_E2E_RELAY={relays[0]}",
            f"ICEROOT_E2E_INDEXER={indexer}",
            f"ICEROOT_E2E_OTHER_RELAYS={','.join(relays[1:])}",
            f"ICEROOT_E2E_CHAIN_ID={chain['chain_id']}",
            f"ICEROOT_E2E_GENESIS_HASH={chain['genesis_hash']}",
            f"ICEROOT_E2E_PHRASE_FILE={phrase}",
            f"ICEROOT_E2E_ROUNDS={cfg.rounds}",
            f"ICEROOT_E2E_SLOT_SECONDS={BLOCK_SECONDS}",
            f"ICEROOT_E2E_SLOTS_PER_ROUND={SEATS}",
            f"ICEROOT_E2E_MAX_HEIGHT={cfg.sdk_max_height}",
        ]
        if endpoint:
            with open(run.token_file, encoding="utf-8") as handle:
                token = handle.read().strip()
            lines += [f"ICEROOT_E2E_ENDPOINT={endpoint}", f"ICEROOT_E2E_ENDPOINT_TOKEN={token}"]
        path = run.env_file if not forwarded else os.path.join(run.dir, "e2e-forwarded.env")
        write_private(path, "\n".join(lines) + "\n")
        return path, bool(endpoint)

    def report_up(self, run):
        cfg = self.cfg
        path, endpoint = self.write_env(run, forwarded=False)
        self.say("")
        self.say(f"gate devnet: UP. chain id {run.state['chain']['chain_id']}, genesis {run.state['chain']['genesis_hash']}")
        donations = run.state["donations"]
        self.say(f"  milestones: sha256 {run.state['chain']['milestones_sha256']} (the file this chain was made with; the genesis hash does not cover it)")
        self.say(f"  donations : to the accounts of {' and '.join(donations['validators'])}: {', '.join(donations['recipients'])}"
                 " (none of the three funder accounts)")
        self.say(f"  relays   : " + ", ".join(n["api"] for n in run.state["nodes"]))
        self.say(f"  indexer  : {run.state['indexer_url']}")
        self.say(f"  endpoint : {run.state['endpoint_url'] or 'not started'}" + (" (the test stand-in for the gate run)" if run.state["endpoint_url"] and cfg.stand_in else ""))
        self.say(f"  the forgers stop at height {cfg.end_height}; everything stops {cfg.grace} s later (hard stop earlier if the chain stalls)")
        self.say(f"  environment file (mode 0600): {path}")
        self.say(f"  run, in the SDK checkout: {make_line(path, endpoint)}")
        if endpoint:
            self.say(f"  {STRICT_NOTE}")
        self.say(f"  stop early: gate_devnet.py --run {run.dir} down")

    # -- status ---------------------------------------------------------------------------------

    def status(self, run):
        cfg, state, system = self.cfg, run.state, self.system
        self.say(f"run {state['run']}: {state['status']}, started {state['started_at']}, stopped {state.get('stopped_at') or '-'}")
        for name, record in sorted(state.get("processes", {}).items()):
            self.say(f"  {name:8} pid {record['pid']} {'alive' if alive(record) else 'not running'}")
        if state["status"] == "up":
            tips = []
            for node in state["nodes"]:
                try:
                    tips.append(read_chain(system, node["api"])["tip"])
                except GateError as error:
                    tips.append(f"? ({error})")
            self.say("  node tips: " + ", ".join(str(t) for t in tips))
            try:
                network = read_chain(system, state["nodes"][0]["api"])["network"]
                index = read_indexer(system, state["indexer_url"], network)
                self.say(f"  indexer tip: {index['tip']} (state {index['state']}, its relay at {index['relay_tip']})")
            except GateError as error:
                self.say(f"  indexer: unreachable ({error})")
            if state.get("endpoint_url"):
                try:
                    self.say(f"  endpoint tip: {read_chain(system, state['endpoint_url'], headers=self.bearer(run))['tip']} (through the stand-in, with its token)")
                except (GateError, OSError) as error:
                    self.say(f"  endpoint: unreachable ({error})")
            self.say(f"  forgers stop at height {state['end_height']}; hard stop in {int(state['hard_epoch'] - system.now())} s")
        ports = [P2P_PORT, API_PORT] + [p for p in (state["ports"].get("indexer"), state["ports"].get("endpoint")) if p]
        wrong = system.listeners(ports)
        self.say("  listeners: " + ("all on loopback" if not wrong else "NOT loopback: " + ", ".join(f"{a}:{p}" for a, p in wrong)))
        return 0

    # -- forwarding (plan only) ---------------------------------------------------------------

    def forward_line(self, run=None):
        cfg = self.cfg
        state = run.state if run else {}
        parts = ["ssh", "-N", "-o", "ExitOnForwardFailure=yes"]
        for k in range(1, NODES + 1):
            address = (state["nodes"][k - 1]["address"] if state.get("nodes") else cfg.node_address(k))
            parts += ["-L", f"127.0.0.1:{cfg.forward_base + k}:{address}:{API_PORT}"]
        indexer = state.get("ports", {}).get("indexer", "INDEXER_PORT")
        parts += ["-L", f"127.0.0.1:{cfg.forward_base + 10}:{cfg.bind}:{indexer}"]
        endpoint = state.get("ports", {}).get("endpoint", "ENDPOINT_PORT")
        if not run or state.get("endpoint_url"):
            parts += ["-L", f"127.0.0.1:{cfg.forward_base + 11}:{cfg.bind}:{endpoint}"]
        parts.append(cfg.ssh_target)
        return shlex.join(parts)

    # -- stopping -------------------------------------------------------------------------------

    def stop_forgers(self, run):
        self.bind_binary(run)
        cfg = self.cfg
        code, output = self.system.run(devnet_argv(cfg, run.devnet, ["stop", "--role", "forger"]), env=devnet_env(run))
        self.log(run, "devnet-stop-forgers", output)
        if code != 0:
            raise GateError(f"devnet stop --role forger failed (exit {code}): {output.strip()[-300:]}")

    def down(self, run, reason="requested"):
        """Stop what this run started: the launcher and the watcher, the endpoint, the indexer, then the devnet."""
        self.bind_binary(run)
        cfg, system, state = self.cfg, self.system, run.state
        if state.get("stopped_at"):
            self.say(f"gate devnet: run {state['run']} is already stopped ({state['stopped_at']})")
            return
        state["status"] = "stopping"
        state["stop_reason"] = reason
        run.save()
        problems = []
        for name in ("launcher", "watch", "deadline", "endpoint", "indexer"):
            record = state.get("processes", {}).get(name)
            if not record:
                continue
            if record["pid"] == os.getpid():  # the caller never signals itself (hold mode: launcher and watcher)
                continue
            try:
                self.say(f"gate devnet: {name} (pid {record['pid']}): {stop_recorded(record, system)}")
            except GateError as error:
                problems.append(f"{name}: {error}")
        if state.get("devnet_started"):
            code, output = system.run(devnet_argv(cfg, run.devnet, ["stop"]), env=devnet_env(run))
            self.log(run, "devnet-stop", output)
            if code != 0:
                code, output = system.run(devnet_argv(cfg, run.devnet, ["stop", "--kill"]), env=devnet_env(run))
                self.log(run, "devnet-stop-kill", output)
            if code != 0:
                problems.append(f"devnet stop failed (exit {code}) with {cfg.heartwood}: {output.strip()[-300:]}")
        if state.get("devnet_started") and not problems:
            held = [(cfg.node_address(k), port) for k in range(1, NODES + 1) for port in (API_PORT, P2P_PORT)]
            held.append((cfg.indexer_address(), P2P_PORT))
            held += [(cfg.bind, p) for p in (state.get("ports", {}).get("indexer"), state.get("ports", {}).get("endpoint")) if p]
            for address, port in held:
                deadline = system.now() + 10
                while not port_is_free(address, port) and system.now() < deadline:
                    system.sleep(1.0)
                if not port_is_free(address, port):
                    problems.append(f"{address}:{port} is still listening")
        ended = system.now()
        if problems:
            state["status"] = "stop-failed"
            state["stop_problems"] = problems
            run.save()
            raise GateError("; ".join(problems) + f"; the run keeps no stop record: fix it and run down again")
        state["status"] = "stopped"
        state["stopped_at"] = utc(ended)
        state["seconds"] = int(ended - state["started_epoch"])
        run.save()
        self.say(f"gate devnet: stopped ({reason}); the run lasted {state['seconds']} s ({state['seconds'] / 3600:.3f} h)")

    # -- the watcher ----------------------------------------------------------------------------

    def watch(self, run, poll=2.0):
        """Hold the run to its bound. Whatever ends this loop unexpectedly stops the whole run."""
        with signals_raise():
            try:
                return self.watch_loop(run, poll)
            except BaseException as error:  # noqa: BLE001
                return self.helper_failed(run, error, "watcher")

    def helper_failed(self, run, error, who):
        """The watcher or the deadline process ended in an error: stop everything unless a stop is under way."""
        with signals_ignored():
            text = str(error) if isinstance(error, GateError) else f"{type(error).__name__}: {error}"
            if self.stopped_from_outside(run):
                return "the run was stopped from outside"
            self.say(f"gate devnet: the {who} failed: {text}")
            try:
                self.down(run, reason=f"{who} error: {text}")
            except Exception as stop_error:  # noqa: BLE001
                self.say(f"gate devnet: the stop also failed: {stop_error}")
            return f"{who} error"

    def watch_loop(self, run, poll):
        cfg, system, state = self.cfg, self.system, run.state
        forgers_stopped = None
        while True:
            run.load()
            state = run.state
            if state.get("stopped_at") or state["status"] not in ("up",):
                return "the run is no longer up"
            now = system.now()
            if now >= state["hard_epoch"]:
                self.down(run, reason="the hard time limit")
                return "hard limit"
            tip = None
            if forgers_stopped is None:
                for node in state["nodes"]:  # the highest tip of the relays that answer: one dead relay hides nothing
                    try:
                        height = read_chain(system, node["api"])["tip"]
                    except GateError:
                        continue
                    tip = height if tip is None else max(tip, height)
                by = "tip" if tip is not None and tip >= state["end_height"] else ("time" if now >= state["forger_stop_epoch"] else None)
                if by:
                    try:
                        self.stop_forgers(run)
                    except GateError as error:
                        # the bound cannot be kept by stopping the forgers: stop everything
                        self.say(f"gate devnet: {error}")
                        self.down(run, reason="the forgers could not be stopped at the bound")
                        return "forgers not stopped"
                    forgers_stopped = system.now()
                    state["forgers_stopped_at"] = utc(forgers_stopped)
                    state["forgers_stopped_tip"] = tip
                    state["forgers_stopped_by"] = by
                    run.save()
                    self.say(f"gate devnet: the forgers are stopped by the {by} at tip {tip}")
            if forgers_stopped is not None and now >= forgers_stopped + state["grace_seconds"]:
                self.down(run, reason="the bound was reached")
                return "bound"
            system.sleep(poll)

    def deadline(self, run, poll=5.0):
        """The backstop process: at the hard limit stop the whole run, whatever the watcher is doing."""
        system = self.system
        with signals_raise():
            try:
                while True:
                    run.load()
                    if run.state.get("stopped_at"):
                        return "the run is stopped"
                    if system.now() >= run.state["hard_epoch"]:
                        self.down(run, reason="the hard time limit (deadline process)")
                        return "hard limit"
                    system.sleep(poll)
            except BaseException as error:  # noqa: BLE001
                return self.helper_failed(run, error, "deadline process")


# ---------------------------------------------------------------------------------------------
# the command line


def main(argv=None, env=None):
    env = dict(os.environ if env is None else env)
    parser = argparse.ArgumentParser(prog="gate_devnet.py", description="the launcher of the gate devnet")
    parser.add_argument("--run", help="a run id or directory (default: the current run)")
    parser.add_argument("command", choices=["plan", "up", "status", "env", "forward", "down", "watch", "deadline", "test"])
    parser.add_argument("--forwarded", action="store_true", help="env: the addresses of the ssh forward")
    parser.add_argument("--hold", action="store_true", help="up: stay in the foreground as the watcher until the end")
    args = parser.parse_args(argv)
    if args.command == "test":
        import unittest
        sys.path.insert(0, HERE)
        # the launcher's tests and those of the stand-in, as tools/gate-devnet-test.sh runs them
        suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromName(name) for name in ("gate_devnet_test", "gate_endpoint_test"))
        return 0 if unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful() else 1
    try:
        cfg = Config(env)
        launcher = Launcher(cfg)
        if args.command == "plan":
            try:
                ports = [str(p) for p in take_ports(cfg, 2)]
            except GateError:
                ports = None
            for line in plan_lines(cfg, ports):
                launcher.say(line)
            return 0
        if args.command == "forward":
            try:
                run = find_run(cfg, args.run)
            except GateError:
                run = None
            launcher.say("# plan only: this prints the line and runs nothing; run it on the machine of the client")
            launcher.say(launcher.forward_line(run))
            launcher.say(f"# then: gate_devnet.py {'--run ' + run.dir + ' ' if run else ''}env --forwarded   (on the host), and use that file there")
            return 0
        if args.command == "up":
            if env.get(GO_VARIABLE) != "yes":
                raise GateError(
                    f"gate devnet up: this brings up the ID devnet, which is not done in the build; it needs {GO_VARIABLE}=yes,"
                    " set only on the word to run it"
                )
            launcher.up(hold=args.hold or env.get("GATE_HOLD") == "1")
            return 0
        run = find_run(cfg, args.run)
        launcher.bind_binary(run)
        if args.command == "status":
            return launcher.status(run)
        if args.command == "env":
            if run.state["status"] != "up":
                raise GateError(f"run {run.state['run']} is {run.state['status']}, not up: there is no chain to read")
            path, endpoint = launcher.write_env(run, args.forwarded)
            launcher.say(f"environment file (mode 0600): {path}")
            launcher.say(make_line(path, endpoint))
            if endpoint:
                launcher.say(STRICT_NOTE)
            return 0
        if args.command == "down":
            launcher.down(run)
            return 0
        if args.command == "watch":
            launcher.say(f"watch: {launcher.watch(run)}")
            return 0
        if args.command == "deadline":
            launcher.say(f"deadline: {launcher.deadline(run)}")
            return 0
    except GateError as error:
        print(f"gate_devnet: {error}", file=sys.stderr)
        return 2
    except Exception as error:  # noqa: BLE001 (one line and an exit code, never a traceback with the run half-stopped)
        print(f"gate_devnet: unexpected {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
