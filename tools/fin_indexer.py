#!/usr/bin/env python3
"""fin_indexer.py: the indexer step of the live recipes of the finality release (FIN-1).

    tools/fin_indexer.py plan DEVNET_DIR                     print what `up` does; start nothing, write nothing
    tools/fin_indexer.py up DEVNET_DIR --heartwood BINARY [--port N]
                                                             build the indexer's tree, make its node key, start it
    tools/fin_indexer.py status DEVNET_DIR                   what the recorded indexer reports
    tools/fin_indexer.py down DEVNET_DIR                     stop the recorded indexer

DEVNET_DIR is the directory of a devnet made by `heartwood devnet init` and started (a five-node devnet, node A to E
at `.11` to `.15` of its address prefix); the run directory is its parent. `up` writes beside the devnet directory (the
indexer's tree, the logs, the record), so it takes only `RUN/devnet` where RUN is a run's own directory: one that holds the
run's private home directory `RUN/home` (the gate launcher and the staged runs make it) and is not the person's own home. The indexer follows node A only, as the
gate launcher's does, and answers on 127.0.0.1 at a port of the launcher's range (GATE_PORT_RANGE, default
28670-28699).

Nothing here is a second builder: the tree (the chain's genesis files, the indexer's profile with node A as its one
peer, the private modes), its node key command, its environment, the command that runs it, the check that it has
reached its relay, the record of its process and the stop by that record are the functions of tools/gate_devnet.py,
imported. This program adds the one thing the launcher does not have: running those steps on a devnet that something
else made, for the recipes' `indexer` step (tools/fin_recipes.py), and printing the address the checks read:

    indexer 127.0.0.1:28670

`up` and `down` start and stop one process, the indexer, by the record in RUN/indexer-step.json (mode 0600: the
process id with its start time and the boot, so that a reused id is never signalled; never a name match, never a
group). They are for the build server, in a live run; the recipes' plans print them and run nothing.

A run is bounded the way the recipe's is: this program holds no clock of its own beyond the wait for the indexer to
reach its relay (at most 240 s), and a run's end stops the indexer with `down`.
"""

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gate_devnet as g  # noqa: E402

STATE_FILE = "indexer-step.json"
WAIT_SECONDS = 240
WAIT_STEP = 3.0


class DevnetRun(g.Run):
    """The run of a devnet someone else made: its directory is the devnet directory's parent."""

    def __init__(self, devnet):
        super().__init__(os.path.dirname(devnet))
        self._devnet = devnet

    @property
    def devnet(self):
        return self._devnet

    @property
    def step_state(self):
        return os.path.join(self.dir, STATE_FILE)


def devnet_path(text):
    path = os.path.abspath(text)
    if not os.path.isfile(os.path.join(path, "devnet.json")):
        raise g.GateError(f"{path}: no devnet.json: not a devnet directory")
    return path


def run_directory_of_its_own(devnet):
    """`up` writes beside the devnet directory: refuse a directory that is not `RUN/devnet` of a run made for it, so that
    `up ~/devnet` never writes `~/indexer`, `~/logs` and a record into a person's home directory."""
    run = os.path.dirname(devnet)
    if os.path.basename(devnet) != "devnet":
        raise g.GateError(f"{devnet}: the devnet directory of a run is named `devnet`, inside a run directory of its own")
    home = os.path.expanduser("~")
    if os.path.realpath(run) == os.path.realpath(home) or not os.path.isdir(os.path.join(run, "home")):
        raise g.GateError(
            f"{devnet}: not in a run directory of its own: {run} must hold the run's private home directory `home` "
            "(and is not the person's home directory); the indexer's tree, logs and record are written beside the devnet"
        )


def read_state(run):
    """The record of the indexer this program started for the run, or None. Its `process` is None while the start
    has not got as far as a process: the record then only names the chain the tree beside it was made for."""
    try:
        with open(run.step_state, encoding="utf-8") as handle:
            state = json.load(handle)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as error:
        raise g.GateError(f"{run.step_state}: {error}") from None
    if not isinstance(state, dict) or not (state.get("process") is None or isinstance(state["process"], dict)):
        raise g.GateError(f"{run.step_state}: not the record of an indexer")
    return state


def running(state):
    return bool(state) and state["process"] is not None and g.alive(state["process"])


def write_state(run, state):
    g.write_private(run.step_state, json.dumps(state, indent=2, sort_keys=True) + "\n")


def config_of(devnet, heartwood, manifest, nodes, env):
    """The launcher's Config for this devnet: its address prefix is the first node's, `.11` taken off."""
    first = nodes[1]["address"]
    prefix = first.rsplit(".", 1)[0]
    if first != f"{prefix}.11":
        raise g.GateError(f"node A is at {first}, not at the .11 of its prefix: not a devnet of `devnet init`")
    settings = {k: v for k, v in env.items() if k in ("GATE_PORT_RANGE", "GATE_BIND")}
    settings.update({"GATE_PREFIX": prefix, "GATE_HEARTWOOD": heartwood, "GATE_RUNS": os.path.dirname(devnet)})
    return g.Config(settings)


def plan_lines(devnet):
    run = DevnetRun(devnet)
    return [
        f"the indexer step for the devnet {devnet} (run directory {run.dir}):",
        f"0. refuse a directory that is not RUN/devnet beside the run's private home {run.home} (and is not the person's home)",
        f"1. write {run.indexer_dir}/{{config,data,cache,log,temp}} with the launcher's builder (the chain's genesis files of node A, "
        "the indexer's profile, peers.json = node A only, modes 0700 and 0600)",
        "2. reuse the node key or create it if absent: " + " ".join(["BINARY", "config", "node-key", "--token", g.INDEXER_TOKEN, "--network", g.NETWORK]),
        "3. the indexer, in the background on its own session, its process recorded in " + run.step_state + ": "
        + " ".join(["BINARY", "indexer", "run", "--token", g.INDEXER_TOKEN, "--network", g.NETWORK]),
        f"4. wait (at most {WAIT_SECONDS} s) until it reports node A's chain and has reached its relay; print `indexer 127.0.0.1:PORT`",
        "down: stop the recorded process by its record (SIGTERM, then SIGKILL after 20 s); nothing else is signalled",
    ]


def up(devnet, heartwood, system=None, env=None, out=print, port=None):
    system = system or g.System()
    env = os.environ if env is None else env
    devnet = devnet_path(devnet)
    heartwood = os.path.abspath(heartwood)
    if not (os.path.isfile(heartwood) and os.access(heartwood, os.X_OK)):
        raise g.GateError(f"{heartwood}: not an executable file")
    run_directory_of_its_own(devnet)
    run = DevnetRun(devnet)
    state = read_state(run)
    if running(state):
        raise g.GateError(f"an indexer of this run is running (pid {state['process']['pid']}): `down` first")
    manifest, nodes = g.read_manifest(devnet)
    cfg = config_of(devnet, heartwood, manifest, nodes, env)
    # An indexer tree of an earlier chain would be read by this chain's indexer (its data, its stored
    # chain): a tree is reused only for the chain it was made for. The run directory of an earlier chain
    # is removed by the person, by its literal path, or another one is used.
    if not manifest.get("genesisHash"):
        raise g.GateError("the devnet manifest has no genesis hash")
    if os.path.exists(run.indexer_dir) and (state or {}).get("genesis_hash") != manifest["genesisHash"]:
        raise g.GateError(f"{run.indexer_dir} exists and is not this chain's indexer tree: use another run directory")
    if not g.port_is_free(cfg.indexer_address(), g.P2P_PORT):
        raise g.GateError(f"{cfg.indexer_address()}:{g.P2P_PORT} is in use: the indexer's peer address is taken")
    if port is None:
        port = g.take_ports(cfg, 1)[0]
    elif not g.port_is_free(cfg.bind, port):
        raise g.GateError(f"{cfg.bind}:{port} is in use")
    os.makedirs(run.logs, mode=0o700, exist_ok=True)
    # The record of the chain comes before the tree: a start that fails after the tree is written (the node key)
    # leaves the tree with its record, so that the same chain starts again, and another chain is still refused.
    url = f"http://{cfg.bind}:{port}/api"
    write_state(run, {"process": None, "port": port, "url": url, "network": g.NETWORK,
                      "genesis_hash": manifest.get("genesisHash")})
    g.write_indexer_tree(cfg, run, manifest, nodes, port)
    indexer_env = g.indexer_env(run, cfg)
    # The CLI deliberately refuses to overwrite a node identity. On a restart the
    # indexer validates the original key as it opens the same chain store.
    if not os.path.lexists(os.path.join(indexer_env["HEARTWOOD_PATH_CONFIG"], "node-key.json")):
        code, output = system.run(g.node_key_argv(cfg), env=indexer_env)
        with open(os.path.join(run.logs, "indexer-node-key.log"), "a", encoding="utf-8") as handle:
            handle.write(output)
        if code != 0:
            raise g.GateError(f"the indexer's node key could not be made (exit {code}): {output.strip()[-400:]}")
    pid = system.spawn(g.indexer_argv(cfg), indexer_env, os.path.join(run.logs, "indexer.log"))
    record = g.record_process(pid)
    try:
        write_state(run, {"process": record, "port": port, "url": url, "network": g.NETWORK,
                          "genesis_hash": manifest.get("genesisHash")})
        relay_url = f"http://{nodes[1]['address']}:{g.API_PORT}/api"
        wait_until_following(system, run, record, url, relay_url, manifest.get("genesisHash"))
    except BaseException:
        # a failed start leaves no indexer running
        g.stop_recorded(record, system)
        raise
    out(f"indexer {cfg.bind}:{port}")
    return port


def wait_until_following(system, run, record, url, relay_url, genesis):
    """The indexer serves the devnet's chain and has been in contact with its relay (`relay` appears in its
    status once it has been), within WAIT_SECONDS. The chain is the one node A answers, as the launcher reads it."""
    deadline = system.now() + WAIT_SECONDS
    last = "no answer yet"
    while True:
        if not g.alive(record):
            tail = ""
            try:
                with open(os.path.join(run.logs, "indexer.log"), encoding="utf-8", errors="replace") as handle:
                    tail = handle.read()[-400:].strip()
            except OSError:
                pass
            raise g.GateError(f"the indexer process ended: {tail}")
        try:
            chain = g.read_chain(system, relay_url)
            index = g.read_indexer(system, url, chain["network"])
        except g.GateError as error:
            last = str(error)
        else:
            if genesis and chain["genesis_hash"] != genesis:
                raise g.GateError("node A serves another chain than the devnet's manifest records")
            if index["genesis_hash"] != chain["genesis_hash"] or index["chain_id"] != chain["chain_id"]:
                raise g.GateError("the indexer serves another chain than node A")
            if index["state"] in ("halted", "chain_mismatch"):
                raise g.GateError(f"the indexer reports the state {index['state']}")
            if index["relay_tip"] is not None:
                return index
            last = f"it has not reached its relay yet (state {index['state']}, indexed {index['tip']})"
        if system.now() >= deadline:
            raise g.GateError(f"the indexer did not follow its relay within {WAIT_SECONDS} s: {last}")
        system.sleep(WAIT_STEP)


def status(devnet, system=None, out=print):
    system = system or g.System()
    run = DevnetRun(devnet_path(devnet))
    state = read_state(run)
    if state is None or state["process"] is None:
        out("no indexer was started for this run")
        return 1
    if not g.alive(state["process"]):
        out(f"the indexer (pid {state['process']['pid']}) is not running")
        return 1
    _, nodes = g.read_manifest(run.devnet)
    chain = g.read_chain(system, f"http://{nodes[1]['address']}:{g.API_PORT}/api")
    index = g.read_indexer(system, state["url"], chain["network"])
    out(f"indexer 127.0.0.1:{state['port']}: state {index['state']}, indexed {index['tip']}, its relay at {index['relay_tip']}")
    return 0


def down(devnet, system=None, out=print):
    system = system or g.System()
    run = DevnetRun(devnet_path(devnet))
    state = read_state(run)
    if state is None or state["process"] is None:
        raise g.GateError("no indexer was started for this run")
    result = g.stop_recorded(state["process"], system)
    out(f"the indexer (pid {state['process']['pid']}): {result}")
    return 0


def main(argv=None, env=None, system=None):
    parser = argparse.ArgumentParser(prog="fin_indexer.py", description="the indexer step of the live recipes")
    parser.add_argument("command", choices=["plan", "up", "status", "down"])
    parser.add_argument("devnet", help="the devnet directory (the one `devnet --dir` names)")
    parser.add_argument("--heartwood", help="up: the node binary (built with the indexer role)")
    parser.add_argument("--port", type=int, help="up: the port to answer on (default the first free one of GATE_PORT_RANGE)")
    args = parser.parse_args(argv)
    try:
        if args.command == "plan":
            for line in plan_lines(devnet_path(args.devnet)):
                print(line)
            return 0
        if args.command == "up":
            if not args.heartwood:
                parser.error("up takes --heartwood")
            if args.port is not None and not 1024 <= args.port <= 65535:
                parser.error("--port is a port from 1024 to 65535")
            up(args.devnet, args.heartwood, system=system, env=env, port=args.port)
            return 0
        if args.command == "status":
            return status(args.devnet, system=system)
        return down(args.devnet, system=system)
    except g.GateError as error:
        print(f"fin_indexer: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
