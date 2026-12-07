#!/usr/bin/env python3
"""devnet_partition.py: cut a local devnet in two, and heal it, through the relays' deny files.

    tools/devnet_partition.py apply --dir DEVNET --isolate 1,3     nodes 1 and 3 on one side, every other node on the other
    tools/devnet_partition.py heal --dir DEVNET                    every deny file emptied: nothing denied

DEVNET is the directory of a devnet made by `heartwood devnet init` (its manifest `devnet.json`, one `node<k>/` per node).
Each relay of the devnet must have been made with a deny file, the development option of a devnet build:

    heartwood devnet init ... --node-option '1:p2p.devnet.denyFile="/abs/devnet/node1/partition.deny"' ...

one per node (each an absolute path of its own). The relay reads its file each second: each line is a loopback
address it neither accepts nor dials, and whose open sessions it closes; a forger's address (the relay's
`remoteAccess`) is never denied, whatever the file says.

`apply` writes into the file of each node of one side the relay addresses of the other side, one per line, and the
other way round; `heal` empties every file. A file is written whole: a temporary file beside it, then a rename, so a
relay reads the old list or the new one. The tool starts, stops and signals no process, and reads nothing but the
manifest and each node's `config/app.json`. It prints one line per file written:

    node1 127.0.0.11 denies 127.0.0.12 127.0.0.14 127.0.0.15

Refused (exit 2, nothing written): a node of the devnet without a deny file, two nodes with one file, a node to isolate
that is not the devnet's, a side with no node, and an address that the node whose file it would go into lists in its
`remoteAccess` (its forger's). Exit 3: the manifest, a node's configuration or a deny file cannot be read or written.
"""

import argparse
import ipaddress
import json
import os
import sys

REFUSED = 2
IO_ERROR = 3


class Refused(Exception):
    """The request is refused; nothing is written."""


def p2p_options(app):
    """The options of the p2p entry of a node's relay profile (the core profile of a core node)."""
    for profile in ("relay", "core"):
        plugins = app.get(profile, {}).get("plugins", [])
        for plugin in plugins:
            if isinstance(plugin, dict) and plugin.get("package") == "heartwood-p2p":
                return plugin.get("options", {})
    return {}


def read_devnet(directory):
    """The devnet's nodes in order: (number, relay address, deny file, remoteAccess addresses)."""
    with open(os.path.join(directory, "devnet.json"), encoding="utf-8") as handle:
        manifest = json.load(handle)
    nodes = []
    for entry in manifest.get("nodes", []):
        number = int(entry["node"])
        address = str(ipaddress.ip_address(entry["address"]))
        path = os.path.join(directory, f"node{number}", "config", "app.json")
        with open(path, encoding="utf-8") as handle:
            options = p2p_options(json.load(handle))
        deny = options.get("devnet", {}).get("denyFile")
        access = set()
        for text in options.get("remoteAccess", []):
            try:
                access.add(str(ipaddress.ip_address(text)))
            except ValueError:
                continue
        nodes.append((number, address, deny, access))
    if not nodes:
        raise Refused(f"{directory}/devnet.json lists no node")
    return nodes


def check_files(nodes):
    """Every node has a deny file of its own, an absolute path."""
    seen = {}
    for number, _, deny, _ in nodes:
        if not isinstance(deny, str) or not os.path.isabs(deny):
            raise Refused(f"node{number} has no deny file (devnet.denyFile, an absolute path)")
        if deny in seen:
            raise Refused(f"node{number} and node{seen[deny]} share the deny file {deny}")
        seen[deny] = number


def parse_isolate(text, nodes):
    """The node numbers of `--isolate` (`1,3`), each a node of the devnet; neither side empty."""
    known = [number for number, _, _, _ in nodes]
    chosen = set()
    for word in text.split(","):
        word = word.strip()
        if not word.isdigit() or int(word) not in known:
            raise Refused(f"--isolate {text}: {word!r} is not a node of the devnet (nodes {known})")
        chosen.add(int(word))
    if len(chosen) == len(known):
        raise Refused(f"--isolate {text}: every node is on one side, the other side is empty")
    return chosen


def plan_apply(nodes, isolated):
    """Each node's deny file with the relay addresses of the other side."""
    plan = []
    for number, _, deny, access in nodes:
        side = number in isolated
        others = [address for other, address, _, _ in nodes if (other in isolated) != side]
        forgers = sorted(set(others) & access)
        if forgers:
            raise Refused(f"node{number} lists {' '.join(forgers)} in remoteAccess (a forger's): never denied")
        plan.append((number, deny, others))
    return plan


def write_whole(path, addresses):
    """Write `addresses`, one per line, into `path` by a temporary file and a rename."""
    temp = f"{path}.partition-tmp"
    with open(temp, "w", encoding="utf-8") as handle:
        handle.write("".join(f"{address}\n" for address in addresses))
    os.replace(temp, path)


def run(argv, out=sys.stdout, err=sys.stderr):
    """The command line; the exit code."""
    parser = argparse.ArgumentParser(prog="devnet_partition.py", description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    apply = commands.add_parser("apply", help="cut the nodes of --isolate from the others")
    apply.add_argument("--dir", required=True)
    apply.add_argument("--isolate", required=True)
    heal = commands.add_parser("heal", help="empty every deny file")
    heal.add_argument("--dir", required=True)
    args = parser.parse_args(argv)
    try:
        nodes = read_devnet(args.dir)
        check_files(nodes)
        if args.command == "apply":
            plan = plan_apply(nodes, parse_isolate(args.isolate, nodes))
        else:
            plan = [(number, deny, []) for number, _, deny, _ in nodes]
        addresses = {number: address for number, address, _, _ in nodes}
        for number, deny, denied in plan:
            write_whole(deny, denied)
            listed = " ".join(denied) if denied else "nothing"
            print(f"node{number} {addresses[number]} denies {listed}", file=out)
    except Refused as refused:
        print(f"devnet_partition.py: refused: {refused}", file=err)
        return REFUSED
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"devnet_partition.py: {error}", file=err)
        return IO_ERROR
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
