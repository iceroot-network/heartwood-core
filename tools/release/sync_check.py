#!/usr/bin/env python3
"""sync_check.py: the dry run of the sync check for a fresh relay. Compares a relay that has just synced with a
reference node over a short window and says whether the relay is in sync, behind or forked. Run by the people who
prepare a launch (or by an operator on a new relay), never by a node; Python 3, standard library only.

    tools/release/sync_check.py --relay URL --reference URL [--window SECONDS] [--interval SECONDS]
                                [--max-lag BLOCKS] [--max-finalized-lag BLOCKS] [--timeout SECONDS]

URL is the API origin of a node, for example `http://203.0.113.5:7669` (a trailing `/api` or `/` is accepted).
Only plain `http` and `https` URLs with an explicit host and no credentials, query or fragment are read, redirects
are not followed and a reply over 16 MiB is refused. The tool only reads: `POST /api/network/list`,
`/api/network/status` and `/api/block` on each node (`docs/spec/api.md`, sections 4.1, 4.2 and 4.6); it sends no
transaction and writes no file.

What it does. Every INTERVAL seconds for WINDOW seconds (defaults 4 and 20; the first sample is at once and the
last at the end of the window) it reads both nodes' status and compares:

  identity   the network name, chain id and genesis block id of the two nodes: any difference is a different chain
             (forked)
  blocks     the block id at the highest height both nodes hold (the lower tip) and, when both report a finalized
             height, at the lower finalized height: a difference is a fork candidate, and it counts as a fork only
             if the same height still differs when it is read again at the end of the window (a short reorg that
             has settled is not a fork). A height one node cannot return is skipped; if no height at all could be
             compared the run is an error, never a pass
  lag        at the last sample, the reference's tip less the relay's tip, above --max-lag (default 2) is behind;
             the same for the finalized heights above --max-finalized-lag (default 4); a relay that reports
             `sync_status.synced` false is behind; a relay whose tip did not move while the reference's did is
             reported as not advancing even within tolerance

A node on a network that does not enforce finality has no finalized height; the finalized comparison is then skipped
and the line says so.

Exit 0: in sync. Exit 2: behind. Exit 3: forked (also when behind, since a fork is the graver finding). Exit 1: a node
could not be read or the arguments are wrong (a line on the standard error naming relay or reference). One line on the
standard output for a verdict.
"""

import argparse
import http.client
import json
import math
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_BODY = 16 * 1024 * 1024
NOT_FOUND_CODE = 2000  # block_not_found


class NodeError(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)


def parse_url(text):
    try:
        parts = urllib.parse.urlsplit(text)
        port = parts.port
    except ValueError:
        raise ValueError("not a URL")
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("must be http or https with a host")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError("must not carry credentials")
    if parts.query or parts.fragment or "?" in text or "#" in text:
        raise ValueError("must not carry a query or a fragment")
    path = parts.path.rstrip("/")
    if path.endswith("/api"):
        path = path[:-4]
    if path:
        raise ValueError("must be the API origin (scheme, host, port), not a path")
    return "%s://%s" % (parts.scheme, parts.netloc)


class Node:
    def __init__(self, role, base, timeout):
        self.role, self.base, self.timeout = role, base, timeout
        self.ident = None

    def post(self, path, body, allow_not_found=False):
        data = json.dumps(body).encode()
        request = urllib.request.Request(self.base + "/api" + path, data=data, method="POST",
                                         headers={"Content-Type": "application/json"})
        try:
            with OPENER.open(request, timeout=self.timeout) as reply:
                raw = reply.read(MAX_BODY + 1)
        except urllib.error.HTTPError as failure:
            raw = failure.read(MAX_BODY + 1)
            if allow_not_found and failure.code == 404:
                try:
                    if json.loads(raw).get("code") == NOT_FOUND_CODE:
                        return None
                except (ValueError, AttributeError):
                    pass
            raise NodeError("%s: %s answered HTTP %d" % (self.role, path, failure.code))
        except (urllib.error.URLError, OSError, http.client.HTTPException) as failure:
            reason = getattr(failure, "reason", failure)
            raise NodeError("%s: cannot reach %s%s: %s" % (self.role, self.base, path, reason))
        if len(raw) > MAX_BODY:
            raise NodeError("%s: %s reply over %d bytes" % (self.role, path, MAX_BODY))
        try:
            obj = json.loads(raw)
        except ValueError:
            raise NodeError("%s: %s did not answer JSON" % (self.role, path))
        if not isinstance(obj, dict):
            raise NodeError("%s: %s did not answer an object" % (self.role, path))
        return obj

    def identifier(self):
        if self.ident is None:
            listing = self.post("/network/list", {})
            try:
                (one,) = listing["network_identifiers"]
                self.ident = {"blockchain": one["blockchain"], "network": one["network"]}
            except (KeyError, TypeError, ValueError):
                raise NodeError("%s: /network/list did not name exactly one network" % self.role)
        return self.ident

    def status(self):
        reply = self.post("/network/status", {"network_identifier": self.identifier()})
        try:
            meta = reply["metadata"]
            out = {"tip": reply["current_block_identifier"]["index"],
                   "tip_hash": reply["current_block_identifier"]["hash"],
                   "genesis": reply["genesis_block_identifier"]["hash"],
                   "chain_id": meta["chain_id"],
                   "synced": reply["sync_status"]["synced"],
                   "finalized": meta.get("finalized_height")}
        except (KeyError, TypeError):
            raise NodeError("%s: /network/status is not shaped as the specification says" % self.role)
        for key in ("tip", "chain_id"):
            if not _is_int(out[key]):
                raise NodeError("%s: /network/status has a bad %s" % (self.role, key))
        if out["finalized"] is not None and not _is_int(out["finalized"]):
            raise NodeError("%s: /network/status has a bad finalized_height" % self.role)
        if not isinstance(out["synced"], bool):
            raise NodeError("%s: /network/status has a bad synced" % self.role)
        out["network"] = self.identifier()["network"]
        return out

    def block_id(self, height):
        reply = self.post("/block", {"network_identifier": self.identifier(), "block_identifier": {"index": height}},
                          allow_not_found=True)
        if reply is None:
            return None
        try:
            return reply["block"]["block_identifier"]["hash"]
        except (KeyError, TypeError):
            raise NodeError("%s: /block is not shaped as the specification says" % self.role)


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def compare_at(relay, reference, height):
    """(relay id, reference id) at the height, or None when either node cannot return the block."""
    a, b = relay.block_id(height), reference.block_id(height)
    return None if a is None or b is None else (a, b)


def identity_difference(a, b):
    if a["network"] != b["network"]:
        return "different network: relay %s, reference %s" % (a["network"], b["network"])
    if a["chain_id"] != b["chain_id"]:
        return "different chain id: relay %d, reference %d" % (a["chain_id"], b["chain_id"])
    if a["genesis"] != b["genesis"]:
        return "different genesis block: relay %s, reference %s" % (a["genesis"][:16], b["genesis"][:16])
    return None


def block_heights(a, b):
    """The heights to compare for two statuses: the lower tip, then the lower finalized height."""
    heights = [("tip", min(a["tip"], b["tip"]))]
    if a["finalized"] is not None and b["finalized"] is not None:
        heights.append(("finalized", min(a["finalized"], b["finalized"])))
    return [(name, h) for name, h in heights if h >= 1]


def run(relay, reference, window, interval, max_lag, max_finalized_lag, sleep=time.sleep):
    start = time.monotonic()
    first = last = None
    suspects = {}   # height -> kind ("tip" or "finalized") of a difference seen
    compared = 0
    while True:
        a, b = relay.status(), reference.status()
        first = first or (a, b)
        last = (a, b)
        different = identity_difference(a, b)
        if different:
            return "forked", different
        for kind, height in block_heights(a, b):
            ids = compare_at(relay, reference, height)
            if ids is None:
                continue
            compared += 1
            if ids[0] != ids[1]:
                suspects[height] = "finalized" if kind == "finalized" or suspects.get(height) == "finalized" else "tip"
        remaining = window - (time.monotonic() - start)
        if remaining <= 0:
            break
        sleep(min(interval, remaining))
    for height in sorted(suspects, key=lambda h: (suspects[h] != "finalized", -h)):
        ids = compare_at(relay, reference, height)
        if ids is not None and ids[0] != ids[1]:
            what = "a finalized block" if suspects[height] == "finalized" else "a block"
            return "forked", "%s differs at height %d: relay %s, reference %s" % (
                what, height, ids[0][:16], ids[1][:16])
    if compared == 0:
        raise NodeError("no block could be compared (neither node returned a block at a common height)")
    a, b = last
    lag = b["tip"] - a["tip"]
    notes, behind = [], []
    if lag > max_lag:
        behind.append("relay tip %d is %d blocks below the reference's %d (limit %d)" % (a["tip"], lag, b["tip"], max_lag))
    if not a["synced"]:
        behind.append("relay reports not synced")
    if a["finalized"] is not None and b["finalized"] is not None:
        flag = b["finalized"] - a["finalized"]
        if flag > max_finalized_lag:
            behind.append("relay finalized height %d is %d below the reference's %d (limit %d)" % (
                a["finalized"], flag, b["finalized"], max_finalized_lag))
    elif a["finalized"] is None and b["finalized"] is None:
        notes.append("finalized height not compared")
    else:
        missing = "relay" if a["finalized"] is None else "reference"
        notes.append(f"finality unverified ({missing} did not report a finalized height)")
    if a["tip"] == first[0]["tip"] and b["tip"] > first[1]["tip"]:
        notes.append("relay not advancing (stayed at %d while the reference moved %d to %d)" % (
            a["tip"], first[1]["tip"], b["tip"]))
    if behind:
        return "behind", "; ".join(behind + notes)
    detail = "relay tip %d, reference %d (lag %d)" % (a["tip"], b["tip"], lag)
    if a["finalized"] is not None and b["finalized"] is not None:
        detail += ", finalized %d, reference %d" % (a["finalized"], b["finalized"])
    detail += ", %d block ids compared" % compared
    return "in sync", "; ".join([detail] + notes)


def number(text, name, minimum, integer=False, strictly_above=False):
    try:
        value = int(text) if integer else float(text)
    except ValueError:
        raise argparse.ArgumentTypeError("%s is not a number" % name)
    if (not integer and not math.isfinite(value)) or value < minimum or (strictly_above and value == minimum):
        raise argparse.ArgumentTypeError("%s is out of range" % name)
    return value


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def main(argv):
    parser = Parser(prog="sync_check.py", add_help=False)
    parser.add_argument("--relay", required=True)
    parser.add_argument("--reference", required=True)
    parser.add_argument("--window", default=20.0, type=lambda t: number(t, "window", 0))
    parser.add_argument("--interval", default=4.0, type=lambda t: number(t, "interval", 0, strictly_above=True))
    parser.add_argument("--max-lag", default=2, type=lambda t: number(t, "max-lag", 0, integer=True))
    parser.add_argument("--max-finalized-lag", default=4, type=lambda t: number(t, "max-finalized-lag", 0, integer=True))
    parser.add_argument("--timeout", default=5.0, type=lambda t: number(t, "timeout", 0, strictly_above=True))
    try:
        args = parser.parse_args(argv)
        nodes = []
        for role in ("relay", "reference"):
            try:
                nodes.append(Node(role, parse_url(getattr(args, role)), args.timeout))
            except ValueError as failure:
                raise ValueError("%s URL %s" % (role, failure))
    except (ValueError, SystemExit) as failure:
        print("sync_check: %s" % failure, file=sys.stderr)
        print("usage: sync_check.py --relay URL --reference URL [--window S] [--interval S] [--max-lag N] "
              "[--max-finalized-lag N] [--timeout S]", file=sys.stderr)
        return 1
    try:
        verdict, detail = run(nodes[0], nodes[1], args.window, args.interval, args.max_lag, args.max_finalized_lag)
    except NodeError as failure:
        print("sync_check: error: %s" % failure, file=sys.stderr)
        return 1
    print("sync_check: %s: %s (window %gs)" % (verdict, detail, args.window))
    return {"in sync": 0, "behind": 2, "forked": 3}[verdict]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
