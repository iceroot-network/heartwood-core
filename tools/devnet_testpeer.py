#!/usr/bin/env python3
"""devnet_testpeer.py: the test peer of a devnet drill: a frozen relay started from a copy of the node that a partition
cut from the node under test, so that the node under test meets a peer whose stored chain lacks its finalized block.

    tools/devnet_testpeer.py run --dir DEVNET --node N --report FILE [--copy K] [--heartwood BIN]

DEVNET is a devnet made by `heartwood devnet init` (relays and forgers, not `--core`) whose relays each have a deny
file (`devnet.denyFile`), cut by `tools/devnet_partition.py apply`. The steps:

1. The source K is the one node the deny files cut from node N (`--copy K` names another).
2. Every 2 s it reads N's and K's `/finality/status` and finds the fork point, the last height whose `/block` ids agree
   on N and K, until N's finalized height is above it: N then holds a finalized block that K's store does not.
3. It stops K's relay (`heartwood devnet --dir DEVNET stop --node K --role relay`), copies `nodeK/` to `node6/` (the
   configuration without the node key and the validators' keys, the data without the run directory and the forger's
   signing record) and starts K's relay again (`start --node K --role relay --keep-epoch`).
4. It heals the partition (`devnet_partition.py heal`, the tool beside this one): event `healed`.
5. The copy gets its own address (`<prefix>.16`, its API there too), a new node key (`heartwood config node-key`), one
   peer (node N), the address `<prefix>.116` in `remoteAccess` (no forger runs), discovery on, no deny file, and
   `"frozen": true` in the `devnet` block of its p2p entry: it downloads no block, tip, transaction or peer list from
   any peer, takes no posted block or transaction, and serves the copied store as it is. Discovery stays on so that the
   copy accepts its seed (node N) again after N's sanction period ends; the freeze leaves it no peer to ask a list of.
6. It starts `heartwood relay run --token node6 --network devnet` with the copy's environment, its PID and start time
   recorded in `DEVNET/node6/testpeer-relay.pid` (the path is printed on the tool's output), and with SIGINT as its
   parent-death signal: when the tool ends in any way, a SIGKILL included, the kernel stops the copy's relay too, so a
   drill that stops the tool by its own PID record stops node 6 with it.
7. Each second it reads the socket tables (`/proc/net/tcp`, `/proc/net/tcp6`) for a session between the copy and node N
   (event `connected`, and `reconnected` for a session after a `disconnected`) and node N's relay log for the lines of
   the finality conflict sanction about the copy's address: the first sanction (`first_request`), the disconnect at the
   end of its minute (`disconnected`), and a sanction found again after the period ended (`refused`). It reports no
   session before the copy's log shows the freeze's start line (`Devnet freeze: this relay takes no block, tip or
   transaction from any peer`); a relay that has not written it within 20 s (a binary built without the `devnet`
   feature ignores the key and runs unfrozen) is stopped and the run fails (exit 3).
8. On SIGINT or SIGTERM, or 212 slots after its start, it stops the relay by its PID record (the start time checked;
   SIGINT, then SIGKILL after 8 s, within the 10 s a drill gives the tool), writes the report and exits 0. A stop
   that arrives before the relay runs is answered between the steps: after the copy (no heal), after the heal (no
   relay) and before the relay's start, with exit 0 and the report as far as it got.

The report FILE, written whole after each event: `{"events": [{"event", "unix"}, ...], "source": K, "copy": "node6",
"fork_height": H, "finalized_height": F}`, `unix` in seconds (a log line's own time; for the other events the time the
tool saw them), events in the order they happened.

The binary is the one node K's relay runs (`/proc/<pid>/exe` of `nodeK/data/run/relay.pid`), unless `--heartwood` names
one. The peer is honest: a production relay that serves its own stored blocks; the tool builds, signs or edits no block.

Exit 2 (refused, nothing changed): no source or more than one, a node that is not the devnet's, a core devnet, a node 6
the devnet or the disk has already, no running relay of K to take the binary from. Exit 3: a file, a command or the
API failed, the relay it started ended on its own, or it did not log the freeze in time.
"""

import argparse
import calendar
import ctypes
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
import urllib.request

REFUSED = 2
IO_ERROR = 3

API_PORT = 27669
P2P_PORT = 27668
COPY = 6
POLL_SECONDS = 2.0
WATCH_SECONDS = 1.0
SLOT_SECONDS = 8
MAX_SLOTS = 212
STOP_SECONDS = 8.0
FREEZE_SECONDS = 20.0
FREEZE_LINE = "Devnet freeze: this relay takes no block, tip or transaction from any peer"
PR_SET_PDEATHSIG = 1
SIG_ERR = ctypes.c_void_p(-1).value                      # what signal(2) gives on a failure
TCP_TABLES = ("/proc/net/tcp", "/proc/net/tcp6")
NETWORK = "devnet"

HERE = os.path.dirname(os.path.abspath(__file__))


class Refused(Exception):
    """The request is refused; nothing was changed."""


class Failed(Exception):
    """A file, a command or the API failed."""


# ---------------------------------------------------------------- the devnet's files

def read_json(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def write_whole(path, text):
    """Write `text` into `path` by a temporary file and a rename."""
    temp = f"{path}.testpeer-tmp"
    with open(temp, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.replace(temp, path)


def relay_p2p(app):
    """The options object of the p2p entry of a node's relay profile (the object itself, to read or change)."""
    for plugin in app.get("relay", {}).get("plugins", []):
        if isinstance(plugin, dict) and plugin.get("package") == "heartwood-p2p":
            return plugin.setdefault("options", {})
    raise Refused("the relay profile has no heartwood-p2p entry")


def read_devnet(directory):
    """The manifest: the address prefix and the nodes {number: (address, node id)}."""
    manifest = read_json(os.path.join(directory, "devnet.json"))
    if manifest.get("core"):
        raise Refused("a core devnet (`init --core`): the test peer copies a relay")
    prefix = manifest["addressPrefix"]
    nodes = {}
    for entry in manifest.get("nodes", []):
        nodes[int(entry["node"])] = (str(ipaddress.ip_address(entry["address"])), entry.get("nodeId"))
    if not nodes:
        raise Refused(f"{directory}/devnet.json lists no node")
    return prefix, nodes


def deny_list(directory, number):
    """The addresses node `number`'s deny file lists (none when it has no file or the file is missing)."""
    app = read_json(os.path.join(directory, f"node{number}", "config", "app.json"))
    path = relay_p2p(app).get("devnet", {}).get("denyFile")
    if not isinstance(path, str):
        return set()
    try:
        with open(path, encoding="utf-8") as handle:
            return {line.strip() for line in handle if line.strip()}
    except FileNotFoundError:
        return set()


def choose_source(directory, nodes, under_test, copy=None):
    """The node to copy: `copy` when given, else the one node the deny files cut from `under_test`."""
    if under_test not in nodes:
        raise Refused(f"node {under_test} is not a node of the devnet (nodes {sorted(nodes)})")
    if copy is not None:
        if copy not in nodes or copy == under_test:
            raise Refused(f"--copy {copy}: not another node of the devnet")
        return copy
    mine = deny_list(directory, under_test)
    address = nodes[under_test][0]
    cut = [k for k in sorted(nodes) if k != under_test
           and (nodes[k][0] in mine or address in deny_list(directory, k))]
    if len(cut) != 1:
        raise Refused(f"the deny files cut {len(cut)} node(s) from node {under_test} ({cut}): name the source with --copy")
    return cut[0]


# ---------------------------------------------------------------- the API

class Api:
    """The relays' API: POST http://<address>:API_PORT/api<route>."""

    def __init__(self, nodes):
        self.nodes = nodes
        self.network = {}

    def post(self, k, route, body):
        url = f"http://{self.nodes[k][0]}:{API_PORT}/api{route}"
        request = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                         headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=10) as answer:
            return json.loads(answer.read())

    def network_of(self, k):
        if k not in self.network:
            self.network[k] = self.post(k, "/network/list", {})["network_identifiers"][0]
        return self.network[k]

    def finality(self, k):
        """(tip height, finalized height) of node k."""
        answer = self.post(k, "/finality/status", {"network_identifier": self.network_of(k)})
        return int(answer["block_identifier"]["index"]), int(answer["finalized_height"])

    def block_id(self, k, height):
        body = {"network_identifier": self.network_of(k), "block_identifier": {"index": height}}
        return self.post(k, "/block", body)["block"]["block_identifier"]["hash"]


def fork_height(api, n, k, top):
    """The last height up to `top` whose block ids agree on nodes n and k (1, the genesis block, at least)."""
    same = lambda height: api.block_id(n, height) == api.block_id(k, height)
    if same(top):
        return top
    low, high = 1, top           # same(low), not same(high)
    while high - low > 1:
        middle = (low + high) // 2
        if same(middle):
            low = middle
        else:
            high = middle
    return low


def wait_for_finality(api, n, k, stopping, sleep=time.sleep):
    """Poll until node n's finalized height is above the fork point of n and k: (fork, finalized), or None when stopped."""
    while not stopping():
        try:
            (tip_n, finalized), (tip_k, _) = api.finality(n), api.finality(k)
            fork = fork_height(api, n, k, min(tip_n, tip_k))
            if finalized > fork:
                return fork, finalized
        except (OSError, ValueError, KeyError, TypeError, IndexError):
            pass                 # not answered yet: the next poll
        sleep(POLL_SECONDS)
    return None


# ---------------------------------------------------------------- the copy

CONFIG_LEFT_OUT = ("node-key.json", "validators.json")
DATA_LEFT_OUT = ("run", "forger")


def config_left_out(_directory, names):
    """The keys stay with their node: the node key, the validators' keys and any other key file."""
    return [name for name in names if name in CONFIG_LEFT_OUT or "key" in name.lower()]


def data_left_out(root):
    """At the top of the data directory `root`: the run directory (locks, PIDs, the supervisor's files) and the forger's
    signing record."""
    root = os.path.normpath(root)
    return lambda directory, names: [name for name in names
                                     if os.path.normpath(directory) == root and name in DATA_LEFT_OUT]


def copy_node(source, target):
    """Copy the node tree `source` to `target` (which must not exist): configuration and data, with fresh logs."""
    os.makedirs(target, mode=0o700)
    shutil.copytree(os.path.join(source, "config"), os.path.join(target, "config"), ignore=config_left_out)
    data = os.path.join(source, "data")
    shutil.copytree(data, os.path.join(target, "data"), ignore=data_left_out(data))
    for name in ("cache", "log", "temp"):
        os.makedirs(os.path.join(target, name), mode=0o700)
    for name in ("config", "data"):
        os.chmod(os.path.join(target, name), 0o700)


def derive_copy(target, prefix, under_test, nodes):
    """The copy's own configuration: its address, one peer (node `under_test`), discovery on and the freeze."""
    address, forger = f"{prefix}.{10 + COPY}", f"{prefix}.{110 + COPY}"
    config = os.path.join(target, "config")
    env_path = os.path.join(config, ".env")
    with open(env_path, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    lines = [line for line in lines if not line.startswith("HEARTWOOD_P2P_HOST=")]
    write_whole(env_path, "\n".join(lines + [f"HEARTWOOD_P2P_HOST={address}"]) + "\n")
    app = read_json(os.path.join(config, "app.json"))
    p2p = relay_p2p(app)
    p2p["devnet"] = {"addressing": "alias", "address": address, "frozen": True}
    p2p["remoteAccess"] = [forger]
    # Discovery on: the freeze already leaves no peer to ask a peer list of, and with discovery on the copy accepts its
    # seed again (accept_missing_seeds) after a failed ping during node N's sanction period has forgotten it.
    p2p["disableDiscovery"] = False
    for plugin in app["relay"]["plugins"]:
        if isinstance(plugin, dict) and plugin.get("package") == "heartwood-api":
            plugin.setdefault("options", {}).setdefault("server", {}).setdefault("http", {})["host"] = address
    write_whole(os.path.join(config, "app.json"), json.dumps(app, indent=4) + "\n")
    peer_address, peer_id = nodes[under_test]
    peers = {"list": [{"ip": peer_address, "port": P2P_PORT, "nodeId": peer_id}]}
    write_whole(os.path.join(config, "peers.json"), json.dumps(peers, indent=4) + "\n")
    write_whole(os.path.join(config, "config.json"), json.dumps({"token": f"node{COPY}", "network": NETWORK}) + "\n")
    return address


def node_env(target):
    """The environment of the node tree `target`: this process's, its `.env` and its five directories."""
    env = dict(os.environ)
    with open(os.path.join(target, "config", ".env"), encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                env[key.strip()] = value.strip()
    for kind in ("config", "data", "cache", "log", "temp"):
        env[f"HEARTWOOD_PATH_{kind.upper()}"] = os.path.join(target, kind)
    return env


# ---------------------------------------------------------------- processes

def start_time(pid):
    """The start time of process `pid` (clock ticks since boot, /proc/<pid>/stat field 22), or None when no such process
    runs (an ended process that its parent has not reaped yet runs no more)."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as handle:
            text = handle.read()
    except OSError:
        return None
    fields = text[text.rindex(")") + 2:].split()
    return None if fields[0] in ("Z", "X") else int(fields[19])


def relay_binary(directory, k):
    """The binary node k's relay runs."""
    path = os.path.join(directory, f"node{k}", "data", "run", "relay.pid")
    try:
        with open(path, encoding="utf-8") as handle:
            pid = int(handle.read().split()[0])
        binary = os.readlink(f"/proc/{pid}/exe")
    except (OSError, ValueError, IndexError) as error:
        raise Refused(f"node {k}'s relay does not run ({path}: {error}): name the binary with --heartwood") from error
    if binary.endswith(" (deleted)"):
        raise Refused(f"node {k}'s relay runs a binary that was replaced ({binary}): name it with --heartwood")
    return binary


def command(argv, env=None):
    """Run a command to its end; Failed when it does not exit 0."""
    done = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    if done.returncode != 0:
        raise Failed(f"{' '.join(argv)}: exit {done.returncode}: {(done.stderr or done.stdout).strip()[-400:]}")
    return done.stdout


def dies_with(parent):
    """The child's set-up before it runs the relay: SIGINT from the kernel when the process `parent` (this tool) ends,
    and an exit at once when it has ended already. SIGINT is set back to its default action first: a tool started with
    SIGINT ignored (a background job of a shell, for one) would hand that on, and the relay would then outlive the
    tool and ignore its stop."""
    libc = ctypes.CDLL(None, use_errno=True)            # looked up before the fork
    prctl, reset = libc.prctl, libc.signal
    reset.restype = ctypes.c_void_p

    def setup():
        if reset(signal.SIGINT, signal.SIG_DFL) == SIG_ERR:
            os._exit(1)
        if prctl(PR_SET_PDEATHSIG, signal.SIGINT) != 0 or os.getppid() != parent:
            os._exit(1)
    return setup


def start_relay(binary, target, env):
    """Start the copy's relay, which ends when this tool ends; its PID and start time go into
    `target`/testpeer-relay.pid."""
    out = open(os.path.join(target, "log", "testpeer-relay-out.log"), "ab")
    process = subprocess.Popen([binary, "relay", "run", "--token", f"node{COPY}", "--network", NETWORK], env=env,
                               stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, start_new_session=True,
                               preexec_fn=dies_with(os.getpid()))
    out.close()
    record = {"pid": process.pid, "start": start_time(process.pid)}
    write_whole(os.path.join(target, "testpeer-relay.pid"), json.dumps(record) + "\n")
    return process


def stop_relay(record_path, process=None):
    """Stop the process the record names, if it is still the one recorded (same start time): SIGINT, then SIGKILL after
    STOP_SECONDS. The sentence of what happened."""
    try:
        record = read_json(record_path)
        pid, recorded = int(record["pid"]), record["start"]
    except (OSError, ValueError, KeyError, TypeError) as error:
        return f"no PID record to stop by ({error})"
    if process is not None and process.poll() is not None:
        return f"the relay {pid} had ended (exit {process.returncode})"
    if recorded is None or start_time(pid) != recorded:
        return f"the relay {pid} was not running (no process with the recorded start time)"
    os.kill(pid, signal.SIGINT)
    deadline = time.monotonic() + STOP_SECONDS
    while time.monotonic() < deadline:
        if (process.poll() is not None) if process is not None else start_time(pid) != recorded:
            return f"the relay {pid} was stopped by SIGINT"
        time.sleep(0.1)
    if start_time(pid) == recorded:
        os.kill(pid, signal.SIGKILL)
    if process is not None:
        process.wait()
    return f"the relay {pid} was killed (SIGKILL) after {STOP_SECONDS:g} s"


# ---------------------------------------------------------------- what is watched

def freeze_logged(target):
    """Whether the copy's relay has logged the freeze's start line, in its log directory (the relay's own log or the
    output the tool keeps of it)."""
    directory = os.path.join(target, "log")
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return False
    for name in names:
        try:
            with open(os.path.join(directory, name), encoding="utf-8", errors="replace") as handle:
                if FREEZE_LINE in handle.read():
                    return True
        except OSError:
            continue
    return False


def table_address(text):
    """The address of a socket table entry (`0100007F:6984`, or 32 hex digits for tcp6), as text."""
    hexa = text.split(":")[0]
    raw = bytes.fromhex(hexa)
    if len(raw) == 4:
        return socket.inet_ntoa(struct.pack("<I", int(hexa, 16)))
    words = struct.unpack("<4I", raw)
    address = ipaddress.IPv6Address(struct.pack(">4I", *words))
    return str(address.ipv4_mapped or address)


def has_session(one, other, tables=None):
    """Whether an established TCP connection joins the addresses `one` and `other`, in the socket tables."""
    pair = {one, other}
    for path in tables or TCP_TABLES:
        try:
            with open(path, encoding="ascii") as handle:
                rows = handle.read().splitlines()[1:]
        except OSError:
            continue
        for row in rows:
            fields = row.split()
            if len(fields) > 3 and fields[3] == "01" and {table_address(fields[1]), table_address(fields[2])} == pair:
                return True
    return False


K1 = re.compile(r"Finality conflict sanction: peer (\S+) \(node (\S+)\) holds a chain without the local finalized block")
K2 = re.compile(r"Finality conflict sanction: peer (\S+) \(node (\S+)\) is disconnected for \d+ s")
K4 = re.compile(r"Finality conflict sanction: node (\S+) may connect again")
STAMP = re.compile(r"^\[(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)\.(\d{3})\]")


def line_time(line):
    """The UTC time a log line names, in unix seconds, or None."""
    match = STAMP.match(line)
    if not match:
        return None
    year, month, day, hour, minute, second, milli = (int(part) for part in match.groups())
    return calendar.timegm((year, month, day, hour, minute, second)) + milli / 1000


class SanctionLog:
    """Node N's relay log, read as it grows, for the sanction's lines about the address `peer`."""

    def __init__(self, path, peer, offset=0):
        self.path, self.peer, self.offset = path, peer, offset
        self.rest, self.ids = "", set()
        self.sanctioned = self.period_over = False

    @staticmethod
    def size_of(path):
        try:
            return os.path.getsize(path)
        except OSError:
            return 0

    def read(self):
        """The new events: [(event, unix)]."""
        try:
            with open(self.path, encoding="utf-8", errors="replace") as handle:
                handle.seek(0, os.SEEK_END)
                if handle.tell() < self.offset:
                    self.offset, self.rest = 0, ""      # a new live file after a rotation
                handle.seek(self.offset)
                text = handle.read()
                self.offset = handle.tell()
        except OSError:
            return []
        lines = (self.rest + text).split("\n")
        self.rest = lines.pop()
        events = []
        for line in lines:
            events.extend(self.event_of(line))
        return events

    def event_of(self, line):
        at = line_time(line)
        at = time.time() if at is None else at
        found = K1.search(line)
        if found and found.group(1) == self.peer:
            self.ids.add(found.group(2))
            if not self.sanctioned:
                self.sanctioned = True
                return [("first_request", at)]
            if self.period_over:
                self.period_over = False
                return [("refused", at)]
            return []
        found = K2.search(line)
        if found and found.group(1) == self.peer:
            self.ids.add(found.group(2))
            return [("disconnected", at)]
        found = K4.search(line)
        if found and found.group(1) in self.ids:
            self.period_over = True
        return []


class Report:
    """The report, written whole at each change."""

    def __init__(self, path, source):
        self.path = path
        self.value = {"events": [], "source": source, "copy": f"node{COPY}", "fork_height": None,
                      "finalized_height": None}

    def event(self, name, unix=None):
        self.value["events"].append({"event": name, "unix": round(time.time() if unix is None else unix, 3)})
        self.write()

    def set(self, **members):
        self.value.update(members)
        self.write()

    def write(self):
        write_whole(self.path, json.dumps(self.value, indent=1) + "\n")


# ---------------------------------------------------------------- the run

def copy_source(binary, directory, k, target):
    """Stop node k's relay, copy its tree to `target`, start it again (also when the copy failed)."""
    devnet = [binary, "devnet", "--dir", directory]
    command(devnet + ["stop", "--node", str(k), "--role", "relay"])
    try:
        copy_node(os.path.join(directory, f"node{k}"), target)
    finally:
        command(devnet + ["start", "--node", str(k), "--role", "relay", "--keep-epoch"])


def heal(directory):
    command([sys.executable, "-B", os.path.join(HERE, "devnet_partition.py"), "heal", "--dir", directory])


def watch(report, process, sessions, log, stopping, deadline, frozen=lambda: True):
    """Note the sessions and the sanction's lines until a stop, the deadline, or the relay's own end (Failed). No session
    is noted before `frozen()` holds, and the run fails when it does not hold within FREEZE_SECONDS."""
    seen, confirmed = False, False
    freeze_by = time.monotonic() + FREEZE_SECONDS
    while not stopping() and time.monotonic() < deadline:
        for name, unix in log.read():
            report.event(name, unix)
        if not confirmed:
            confirmed = frozen()
            if not confirmed and time.monotonic() >= freeze_by:
                raise Failed(f"the copy's log shows no freeze line ({FREEZE_LINE!r}) {FREEZE_SECONDS:g} s after its "
                             "start: a binary without the devnet feature runs the copy unfrozen")
        now = confirmed and sessions()
        if now and not seen:
            names = [event["event"] for event in report.value["events"]]
            first = "connected" not in names
            report.event("connected" if first else "reconnected")
        seen = now
        if process.poll() is not None:
            raise Failed(f"the relay it started ended on its own (exit {process.returncode})")
        time.sleep(WATCH_SECONDS)


def run_peer(args, stopping, out):
    directory = os.path.abspath(args.dir)
    prefix, nodes = read_devnet(directory)
    k = choose_source(directory, nodes, args.node, args.copy)
    target = os.path.join(directory, f"node{COPY}")
    if COPY in nodes or os.path.lexists(target):
        raise Refused(f"node {COPY} exists already ({target}, or the manifest lists it)")
    binary = args.heartwood or relay_binary(directory, k)
    report = Report(os.path.abspath(args.report), k)
    report.write()
    deadline = time.monotonic() + MAX_SLOTS * SLOT_SECONDS
    print(f"source node{k}, node under test node{args.node}, binary {binary}", file=out, flush=True)
    found = wait_for_finality(Api(nodes), args.node, k, stopping)
    if found is None:
        print("stopped before node N finalized above the fork point", file=out, flush=True)
        return 0
    fork, finalized = found
    report.set(fork_height=fork, finalized_height=finalized)
    print(f"node{args.node} finalized {finalized}, above the fork point {fork}: copying node{k}", file=out, flush=True)
    copy_source(binary, directory, k, target)
    if stopping():
        print(f"stopped after the copy to {target}: no heal, no relay started", file=out, flush=True)
        return 0
    heal(directory)
    report.event("healed")
    if stopping():
        print("stopped after the heal: no relay started", file=out, flush=True)
        return 0
    address = derive_copy(target, prefix, args.node, nodes)
    env = node_env(target)
    command([binary, "config", "node-key", "--token", f"node{COPY}", "--network", NETWORK], env=env)
    log_path = os.path.join(directory, f"node{args.node}", "log", f"node{args.node}-{NETWORK}-relay-current.log")
    log = SanctionLog(log_path, address, SanctionLog.size_of(log_path))
    if stopping():
        print("stopped before the relay's start: no relay started", file=out, flush=True)
        return 0
    record = os.path.join(target, "testpeer-relay.pid")
    process = start_relay(binary, target, env)
    print(f"node{COPY} relay started at {address} (PID {process.pid}, record {record})", file=out, flush=True)
    try:
        watch(report, process, lambda: has_session(address, nodes[args.node][0]), log, stopping, deadline,
              lambda: freeze_logged(target))
    finally:
        print(stop_relay(record, process), file=out, flush=True)
        for name, unix in log.read():
            report.event(name, unix)
    return 0


def run(argv, out=sys.stdout, err=sys.stderr):
    """The command line; the exit code."""
    parser = argparse.ArgumentParser(prog="devnet_testpeer.py", description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    peer = commands.add_parser("run", help="copy the cut-off node, heal, run the copy frozen and report")
    peer.add_argument("--dir", required=True)
    peer.add_argument("--node", required=True, type=int)
    peer.add_argument("--report", required=True)
    peer.add_argument("--copy", type=int)
    peer.add_argument("--heartwood")
    args = parser.parse_args(argv)
    stop = []
    before = {signum: signal.signal(signum, lambda *_: stop.append(True)) for signum in (signal.SIGINT, signal.SIGTERM)}
    try:
        return run_peer(args, lambda: bool(stop), out)
    except Refused as refused:
        print(f"devnet_testpeer.py: refused: {refused}", file=err)
        return REFUSED
    except (Failed, OSError, ValueError, KeyError, TypeError) as error:
        print(f"devnet_testpeer.py: {error}", file=err)
        return IO_ERROR
    finally:
        for signum, handler in before.items():
            signal.signal(signum, handler)


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
