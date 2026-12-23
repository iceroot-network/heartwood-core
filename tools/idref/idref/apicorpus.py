"""The route corpus of the node API (docs/spec/api.md): requests and the reference's answers on fixed chains.

    python3 -m idref.apicorpus generate   write tools/difftest/api-corpus-v2/*.jsonl and harness.json
    python3 -m idref.apicorpus check      regenerate in memory and compare with the files (no write)

The chains are three of the stored chains of `vectors/id` (`tour`: every operation type; `devnet-53`: votes,
53 validators and a full ranking; `donations`: the block-level DONATION operations). Every case is a request
that is well-formed or an ordinary refusal of one (an unknown route, a method that is not accepted, the
wrong network, a page over the limit, an address of another network, a missing or unknown field, an
unknown name, block or transaction). The answers come from `apiref.py`.

A case is one JSON object per line: `{id, method, path, request, status, response}`, or for the one route
whose document is not compared byte for byte (`GET /api.json`), `{id, method, path, status, check}`.
The first line of a file is `{"meta": {...}}` with the chain, the harness values and the case count.
"""

from __future__ import annotations

import json
import os
import re
import sys
from typing import Any, Dict, List, Optional

from . import address as A
from . import apiref as R
from . import model as M

OUT_DIR = os.path.join(R.REPO, "tools", "difftest", "api-corpus-v2")
CHAINS = ("tour", "devnet-53", "donations")
# the chains of the finality release (vectors/fin), whose rounds are counted by slot; built by the lockstep
# producer (`difftest fin-lockstep write`) and replayed here with the rules model by slot
FIN_DIR = os.path.join(R.REPO, "vectors", "fin")
FIN_CHAINS = ("slots",)
FIN_SPEC_POINTS = {
    10: "rounds by slot: the current round of /round/validators is the round of the tip's slot, first_height is the "
        "height of the block that opened it (1 for round 1), each seat also holds consensus_key_id, vote_weight "
        "(the weight at the round's start, taken on the state after the opener's parent) and ranking_rank",
    11: "rounds by slot: the round of a block, and of the tip in network/status, is the round of the block's slot "
        "(a function of the slot, not of the height)",
}
FORMAT = "heartwood-api-corpus/2"
# well-formed identifiers that name nothing on the chain: hashes of a label
OTHER_ASSET = M.sha256(b"api corpus: an asset that does not exist").hex()
UNKNOWN_HASH = M.sha256(b"api corpus: a block that is not on the chain").hex()


def dumps(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


# Routes of the asset release that the specification section 4 names but the served api.json keeps out until that release is
# switched on. They are skipped here, one named list, and removed from it when the release lands; `check` prints each
# skipped route, so a skipped route is listed as not shown and never passes by omission.
SKIPPED_ROUTES = ("/asset/exits", "/lock", "/account/locks")


def route_paths() -> List[str]:
    """The paths of the routes api.md section 4 names (`### 4.N `/path``), the one GET route and SKIPPED_ROUTES excluded."""
    with open(os.path.join(R.SPEC_DIR, "api.md"), encoding="utf-8") as f:
        text = f.read()
    paths = []
    for m in re.finditer(r"^### 4\.\d+ (.+)$", text, re.M):
        for p in re.findall(r"`(/[a-z/-]+)`", m.group(1)):
            if p not in SKIPPED_ROUTES:
                paths.append(p)
    return paths


class Builder:
    def __init__(self, w: R.World, h: R.Harness):
        self.w, self.h = w, h
        self.cases: List[dict] = []
        self.net = R.network_identifier(w)

    def add(self, name: str, path: str, req: Optional[dict] = None, with_network: bool = True) -> dict:
        req = dict(req or {})
        if with_network:
            req["network_identifier"] = self.net
        status, body = R.answer(self.w, self.h, path, req)
        case = {"id": "%s/%s" % (self.w.name, name), "method": "POST", "path": "/api" + path, "request": req,
                "status": status, "response": body}
        self.cases.append(case)
        return case

    def raw(self, name: str, method: str, path: str, req: Optional[dict], error: str) -> None:
        status, body = R.error_body(R.refuse(error))
        case = {"id": "%s/%s" % (self.w.name, name), "method": method, "path": path, "status": status,
                "response": body}
        if req is not None:
            case["request"] = req
        self.cases.append(case)


def interesting_accounts(w: R.World) -> List[bytes]:
    """Every account of the final state that has a key, a name, a vote, a validator record or a balance,
    in address order, capped so that a chain of many plain accounts stays a corpus of a few hundred cases."""
    st = w.state
    special = [a for a in sorted(st.accounts)
               if (st.accounts[a].auth is not None or st.accounts[a].name is not None or st.accounts[a].vote
                   or a in st.validators or st.accounts[a].ever_validator)]
    plain = [a for a in sorted(st.accounts) if a not in special]
    return special[:40] + plain[:6]


def build(name: str) -> tuple:
    by_slot = name in FIN_CHAINS
    w = R.load_world(name, FIN_DIR) if by_slot else R.load_world(name)
    R.check_data_model(w)
    st = w.state
    first_validator = min(st.validators)
    version = "0.2.1+hw.v0.2.1-testnet.1" if name == "donations" else "0.1.1"
    h = R.Harness(attestations={first_validator: (st.round.number, version)})
    b = Builder(w, h)
    tip = w.tip
    bid = R.block_identifier

    # the network
    b.add("network/list", "/network/list", {}, with_network=False)
    b.add("network/list-metadata", "/network/list", {"metadata": {}}, with_network=False)
    b.add("network/status", "/network/status")
    b.add("network/options", "/network/options")
    b.add("network/configuration", "/network/configuration")
    b.add("network/fees", "/network/fees")
    b.add("network/fees-estimates", "/network/fees", {"estimates": [
        {"operation": "TRANSFER", "size": 5426, "signatures": 1},
        {"operation": "BURN", "size": 300, "signatures": 1},
        {"operation": "VALIDATOR_REGISTER", "size": 10700, "signatures": 3},
        {"operation": "NAME_REGISTER", "size": 5338, "signatures": 1}]})

    # blocks
    heights = list(range(1, tip.height + 1))
    if len(heights) > 20:
        with_txs = [blk.height for blk in w.blocks if blk.txs]
        heights = sorted(set([1, 2, 3, tip.height - 1, tip.height] + with_txs[:6]))
    b.add("block/tip", "/block", {"block_identifier": {}})
    b.add("block/no-identifier", "/block")  # block_identifier is required: {} names the tip
    raw_done = 0
    for height in heights:
        blk = w.blocks[height - 1]
        b.add("block/index-%d" % height, "/block", {"block_identifier": {"index": height}})
        if blk.txs and raw_done < 3 and sum(len(r.frame) for r in blk.txs) < 60_000:
            raw_done += 1
            b.add("block/raw-%d" % height, "/block", {"block_identifier": {"index": height}, "include_raw": True})
    for height in (1, tip.height):
        b.add("block/hash-%d" % height, "/block", {"block_identifier": {"hash": R.hexs(w.blocks[height - 1].id)}})
    b.add("block/index-and-hash", "/block", {"block_identifier": bid(w.blocks[1])})
    b.add("block/conflict", "/block", {"block_identifier": {"index": 2, "hash": R.hexs(w.blocks[2].id)}})
    b.add("block/above-tip", "/block", {"block_identifier": {"index": tip.height + 1}})
    b.add("block/index-zero", "/block", {"block_identifier": {"index": 0}})
    b.add("block/unknown-hash", "/block", {"block_identifier": {"hash": UNKNOWN_HASH}})

    # transactions of blocks
    tx_done = 0
    for blk in w.blocks:
        if blk.height not in heights:
            continue
        for i, rec in enumerate(blk.txs):
            b.add("block-transaction/%d-%d" % (blk.height, i), "/block/transaction",
                  {"block_identifier": bid(blk), "transaction_identifier": {"hash": R.hexs(rec.id)}})
            if tx_done < 2:
                tx_done += 1
                b.add("block-transaction/raw-%d-%d" % (blk.height, i), "/block/transaction",
                      {"block_identifier": bid(blk), "transaction_identifier": {"hash": R.hexs(rec.id)},
                       "include_raw": True})
        if R.block_level(w, blk) is not None and blk.height in (2, tip.height):
            b.add("block-transaction/block-level-%d" % blk.height, "/block/transaction",
                  {"block_identifier": bid(blk), "transaction_identifier": {"hash": R.hexs(blk.id)}})
    first_tx = next((blk, rec) for blk in w.blocks for rec in blk.txs)
    other_block = w.blocks[-1] if w.blocks[-1] is not first_tx[0] else w.blocks[1]
    b.add("block-transaction/in-another-block", "/block/transaction",
          {"block_identifier": bid(other_block), "transaction_identifier": {"hash": R.hexs(first_tx[1].id)}})
    b.add("block-transaction/unknown-block", "/block/transaction",
          {"block_identifier": {"index": tip.height + 1, "hash": UNKNOWN_HASH},
           "transaction_identifier": {"hash": R.hexs(first_tx[1].id)}})

    # the pool (empty in the corpus)
    b.add("mempool/empty", "/mempool")
    b.add("mempool/page", "/mempool", {"offset": 0, "limit": 10})
    b.add("mempool/limit-over", "/mempool", {"limit": 101})
    b.add("mempool-transaction/confirmed", "/mempool/transaction",
          {"transaction_identifier": {"hash": R.hexs(first_tx[1].id)}})

    # accounts
    accounts = interesting_accounts(w)
    for n, addr in enumerate(accounts):
        ident = {"address": R.addr_text(addr)}
        b.add("account/balance-%d" % n, "/account/balance", {"account_identifier": ident})
        b.add("account/details-%d" % n, "/account/details", {"account_identifier": ident})
        acct = st.accounts[addr]
        if acct.auth is not None:
            b.add("account/details-keys-%d" % n, "/account/details",
                  {"account_identifier": ident, "include_keys": True})
    a0 = {"address": R.addr_text(accounts[0])}
    nobody = {"address": R.addr_text(M.address_of(M.example_key("nobody")))}
    b.add("account/balance-never-credited", "/account/balance", {"account_identifier": nobody})
    b.add("account/details-never-credited", "/account/details", {"account_identifier": nobody})
    b.add("account/all-balances", "/account/all-balances", {"account_identifier": a0})
    b.add("account/all-balances-never-credited", "/account/all-balances", {"account_identifier": nobody})
    b.add("account/balance-at-tip", "/account/balance", {"account_identifier": a0, "block_identifier": bid(tip)})
    b.add("account/balance-at-tip-index", "/account/balance",
          {"account_identifier": a0, "block_identifier": {"index": tip.height}})
    b.add("account/balance-earlier-block", "/account/balance",
          {"account_identifier": a0, "block_identifier": {"index": 1}})
    b.add("account/balance-block-not-found", "/account/balance",
          {"account_identifier": a0, "block_identifier": {"index": tip.height + 1}})
    root = R.currency()
    b.add("account/balance-root", "/account/balance", {"account_identifier": a0, "currencies": [root]})
    b.add("account/balance-unknown-currency", "/account/balance",
          {"account_identifier": a0, "currencies": [R.currency(bytes.fromhex(OTHER_ASSET))]})
    b.add("account/balance-currency-mismatch", "/account/balance", {
        "account_identifier": a0,
        "currencies": [{"symbol": "ROOT", "decimals": 6, "metadata": {"asset_id": "00" * 32}}]})
    b.add("account/all-balances-currency", "/account/all-balances", {"account_identifier": a0, "currencies": [root]})
    other_net = {"address": A.address_text(accounts[0], A.PREFIX_MAINNET)}
    b.add("account/balance-other-network-address", "/account/balance", {"account_identifier": other_net})
    b.add("account/balance-sub-account", "/account/balance",
          {"account_identifier": {"address": a0["address"], "sub_account": {"address": "x"}}})
    b.add("account/balance-no-account", "/account/balance")

    # validators
    b.add("validator/list", "/validator/list")
    b.add("validator/list-active", "/validator/list", {"status": ["active"]})
    b.add("validator/list-resigned", "/validator/list", {"status": ["resigned_temporary", "resigned_permanent"]})
    b.add("validator/list-keys", "/validator/list", {"include_keys": True, "limit": 3})
    b.add("validator/list-page-1", "/validator/list", {"limit": 2})
    b.add("validator/list-page-2", "/validator/list", {"limit": 2, "offset": 2})
    b.add("validator/list-offset-past-end", "/validator/list", {"offset": 1000})
    b.add("validator/list-limit-over", "/validator/list", {"limit": 101})
    b.add("validator/list-limit-zero", "/validator/list", {"limit": 0})
    by_name = sorted(st.validators, key=lambda a: st.validators[a].name)
    shown = by_name[:4] if len(by_name) > 4 else by_name
    with_votes = [a for a in by_name if any(any(n == st.validators[a].name for n, _ in acct.vote)
                                            for acct in st.accounts.values() if acct.vote)]
    for n, addr in enumerate(dict.fromkeys(shown + with_votes[:4])):
        v = st.validators[addr]
        b.add("validator/by-name-%d" % n, "/validator", {"validator_identifier": {"name": R.name_text(v.name)}})
        b.add("validator/by-address-%d" % n, "/validator", {"validator_identifier": {"address": R.addr_text(addr)}})
        b.add("validator/keys-%d" % n, "/validator",
              {"validator_identifier": {"name": R.name_text(v.name)}, "include_keys": True})
        b.add("validator/voters-%d" % n, "/validator/voters",
              {"validator_identifier": {"name": R.name_text(v.name)}})
    if with_votes:
        top = R.name_text(st.validators[with_votes[0]].name)
        b.add("validator/voters-page", "/validator/voters",
              {"validator_identifier": {"name": top}, "limit": 1})
        b.add("validator/voters-page-2", "/validator/voters",
              {"validator_identifier": {"name": top}, "limit": 1, "offset": 1})
    b.add("validator/unknown-name", "/validator", {"validator_identifier": {"name": "nobodyatall"}})
    b.add("validator/unknown-address", "/validator", {"validator_identifier": {"address": nobody["address"]}})
    b.add("validator/both-identifiers", "/validator",
          {"validator_identifier": {"name": R.name_text(st.validators[by_name[0]].name),
                                    "address": R.addr_text(by_name[0])}})
    b.add("validator/no-identifier", "/validator", {"validator_identifier": {}})
    b.add("validator/voters-unknown", "/validator/voters", {"validator_identifier": {"name": "nobodyatall"}})

    # the round
    b.add("round/current", "/round/validators")
    b.add("round/current-by-number", "/round/validators", {"round": st.round.number})
    b.add("round/earlier", "/round/validators", {"round": 1})
    b.add("round/later", "/round/validators", {"round": st.round.number + 1})

    # finality: no corpus chain enforces it
    b.add("finality/stall", "/finality/stall")
    b.add("finality/configuration", "/finality/configuration")
    b.add("finality/stall-unknown-field", "/finality/stall", {"metadata": {}})
    first = sorted(st.validators, key=lambda a: st.validators[a].name)[0]
    b.add("finality/validator", "/finality/validator",
          {"validator_identifier": {"name": R.name_text(st.validators[first].name)}})
    b.add("finality/validator-by-address", "/finality/validator",
          {"validator_identifier": {"address": R.addr_text(first)}})
    b.add("finality/validator-unknown", "/finality/validator", {"validator_identifier": {"name": "nobodyatall"}})
    b.add("finality/validator-missing", "/finality/validator")
    b.add("finality/evidence", "/finality/evidence",
          {"validator_identifier": {"name": R.name_text(st.validators[first].name)}})
    b.add("finality/evidence-page", "/finality/evidence",
          {"validator_identifier": {"address": R.addr_text(first)}, "offset": 1, "limit": 2})
    b.add("finality/evidence-unknown", "/finality/evidence", {"validator_identifier": {"name": "nobodyatall"}})
    b.add("finality/evidence-limit-zero", "/finality/evidence",
          {"validator_identifier": {"address": R.addr_text(first)}, "limit": 0})
    # Two faults in one request: the identifier names neither key and the page is out of range; the
    # identifier's shape is judged before the page.
    b.add("finality/evidence-no-identifier-limit-zero", "/finality/evidence",
          {"validator_identifier": {}, "limit": 0})
    b.add("finality/election", "/finality/election")
    b.add("finality/election-page", "/finality/election", {"offset": 2, "limit": 2})
    b.add("finality/election-limit-zero", "/finality/election", {"limit": 0})
    first_block = R.block_identifier(w.blocks[0])
    b.add("finality/proof", "/finality/proof",
          {"block_identifier": {"index": tip.height}, "trusted_block_identifier": first_block})
    b.add("finality/proof-by-hash-successor", "/finality/proof",
          {"block_identifier": {"hash": R.hexs(tip.id)}, "trusted_block_identifier": first_block, "successor": True})
    b.add("finality/proof-trusted-at-target", "/finality/proof",
          {"block_identifier": {"index": 1}, "trusted_block_identifier": first_block})
    b.add("finality/proof-target-above-tip", "/finality/proof",
          {"block_identifier": {"index": tip.height + 1}, "trusted_block_identifier": first_block})
    b.add("finality/proof-trusted-unknown", "/finality/proof",
          {"block_identifier": {}, "trusted_block_identifier": {"index": tip.height + 1, "hash": UNKNOWN_HASH}})
    b.add("finality/proof-trusted-index-only", "/finality/proof",
          {"block_identifier": {}, "trusted_block_identifier": {"index": 1}})
    b.add("finality/proof-missing-trusted", "/finality/proof", {"block_identifier": {}})

    # names
    names = sorted(st.names)
    for n, nm in enumerate(names[:14]):
        b.add("name/%d" % n, "/name", {"name": nm.decode("ascii")})
    b.add("name/unknown", "/name", {"name": "nobodyatall"})
    b.add("name/not-a-name", "/name", {"name": "Alice"})

    # assets
    b.add("asset/list", "/asset/list")
    b.add("asset/list-limit-over", "/asset/list", {"limit": 101})
    b.add("asset/root", "/asset", {"asset_id": "00" * 32})
    b.add("asset/unknown", "/asset", {"asset_id": OTHER_ASSET})

    # the edge and the request's shape
    b.raw("edge/unknown-route", "POST", "/api/nothing", {"network_identifier": b.net}, "route_not_found")
    b.raw("edge/get-on-a-post-route", "GET", "/api/block", None, "method_not_allowed")
    b.raw("edge/post-on-the-get-route", "POST", "/api/api.json", {}, "method_not_allowed")
    other = dict(b.net)
    other["network"] = "iceroot-other"
    for path in ("/network/status", "/block", "/validator/list", "/asset/list"):
        request = {"network_identifier": other}
        if path == "/block":
            request["block_identifier"] = {}
        status, body = R.answer(w, h, path, request)
        b.cases.append({"id": "%s/network-mismatch%s" % (name, path.replace("/", "-")), "method": "POST",
                        "path": "/api" + path, "request": request, "status": status, "response": body})
    b.add("request/missing-network", "/block", {}, with_network=False)
    b.add("request/unknown-field", "/network/status", {"also": 1})
    b.add("request/missing-account", "/account/details")
    b.add("request/missing-name", "/name")

    b.cases.append({"id": "%s/api-json" % name, "method": "GET", "path": "/api/api.json", "status": 200,
                    "check": {"openapi_prefix": "3.0.", "paths": route_paths()}})
    meta = {"format": FORMAT, "chain": name, "network": w.network_name, "tip": tip.height,
            "tip_id": R.hexs(tip.id), "cases": len(b.cases), "harness": h.to_json(),
            "spec_points": {**R.SPEC_POINTS, **FIN_SPEC_POINTS} if by_slot else R.SPEC_POINTS}
    return meta, b.cases


def render(name: str) -> str:
    meta, cases = build(name)
    lines = [dumps({"meta": meta})] + [dumps(c) for c in cases]
    return "\n".join(lines) + "\n"


def render_parts(name: str) -> List[tuple]:
    """The files of a chain: (file stem, text).  A chain by slot has two: the rows that every route answers
    (`<chain>.jsonl`) and the rows of `/round/validators` (`<chain>-round.jsonl`), whose answer by slot carries
    the fields that group 1.5 adds (`consensus_key_id`, `vote_weight`, `ranking_rank`) and is judged apart."""
    if name not in FIN_CHAINS:
        return [(name, render(name))]
    meta, cases = build(name)
    parts = []
    for stem, part, keep in ((name, "routes", lambda c: not c["path"].endswith("/round/validators")),
                             (name + "-round", "round", lambda c: c["path"].endswith("/round/validators"))):
        rows = [c for c in cases if keep(c)]
        lines = [dumps({"meta": {**meta, "part": part, "cases": len(rows)}})] + [dumps(c) for c in rows]
        parts.append((stem, "\n".join(lines) + "\n"))
    return parts


def main(argv: List[str]) -> int:
    mode = argv[0] if argv else "check"
    if mode not in ("generate", "check"):
        print("usage: python3 -m idref.apicorpus generate|check", file=sys.stderr)
        return 2
    bad = 0
    if mode == "check":
        print("api-corpus: routes skipped (not shown, asset release): %s" % ", ".join(SKIPPED_ROUTES))
    for chain in CHAINS + FIN_CHAINS:
        for name, text in render_parts(chain):
            path = os.path.join(OUT_DIR, name + ".jsonl")
            if mode == "generate":
                os.makedirs(OUT_DIR, exist_ok=True)
                with open(path, "w", encoding="ascii", newline="\n") as f:
                    f.write(text)
                print("wrote %s (%d cases)" % (path, text.count("\n") - 1))
            else:
                try:
                    with open(path, encoding="ascii") as f:
                        same = f.read() == text
                except FileNotFoundError:
                    same = False
                print("%s: %s" % (name, "ok" if same else "DIFFERS"))
                bad += 0 if same else 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
