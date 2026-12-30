"""The route corpus of the indexer (docs/spec/indexer.md): requests and the reference's answers on fixed chains.

    python3 -m idref.indexcorpus generate   write packages/indexer/tests/corpus/*.jsonl
    python3 -m idref.indexcorpus check      regenerate in memory and compare with the files (no write)

The chains are the three stored chains of `vectors/id` that the node API's corpus uses. Every case is a
request that is well-formed or an ordinary refusal of one (an unknown validator, a bound above the tip,
an address of another network, a field the route does not list, a page over the limit). The answers
come from `indexref.py`, which reads no Rust.

A case is `{id, path, request, status, response}`; the first line of a file is `{"meta": {...}}`.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, List, Optional, Tuple

from . import apiref as R
from . import indexref as I
from . import model as M

OUT_DIR = os.path.join(R.REPO, "packages", "indexer", "tests", "corpus")
CHAINS = ("tour", "devnet-53", "donations")
FORMAT = "heartwood-indexer-corpus/1"
OTHER_HRP_ADDRESS = None


def dumps(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


class Builder:
    def __init__(self, w: R.World):
        self.w = w
        self.net = R.network_identifier(w)
        self.cases: List[dict] = []

    def add(self, name: str, path: str, req: Optional[dict] = None) -> None:
        req = dict(req or {})
        req["network_identifier"] = self.net
        status, body = I.answer(self.w, path, req)
        self.cases.append({"id": "%s/%s" % (self.w.name, name), "path": path, "request": req, "status": status,
                           "response": body})

    def raw(self, name: str, path: str, req: dict) -> None:
        status, body = I.answer(self.w, path, req)
        self.cases.append({"id": "%s/%s" % (self.w.name, name), "path": path, "request": req, "status": status,
                           "response": body})


def ident_name(w: R.World, addr: bytes) -> dict:
    return {"name": R.name_text(w.state.validators[addr].name)}


def ident_address(addr: bytes) -> dict:
    return {"address": R.addr_text(addr)}


def build(name: str) -> Tuple[dict, List[dict]]:
    w = R.load_world(name)
    b = Builder(w)
    tip = w.tip
    validators = sorted(w.state.validators)
    producers = sorted({blk.header.producer for blk in w.blocks[1:]})
    mid = max(2, tip.height // 2)
    root = R.currency()

    # events
    b.add("events/last", "/events/blocks")
    b.add("events/limit", "/events/blocks", {"limit": 5})
    b.add("events/from-zero", "/events/blocks", {"offset": 0, "limit": 7})
    b.add("events/from-middle", "/events/blocks", {"offset": mid, "limit": 4})
    b.add("events/past-the-end", "/events/blocks", {"offset": 10_000})
    b.add("events/limit-over", "/events/blocks", {"limit": 101})

    # blocks
    b.add("blocks/all", "/search/blocks")
    b.add("blocks/page", "/search/blocks", {"limit": 5, "offset": 3})
    b.add("blocks/heights", "/search/blocks", {"min_block": 2, "max_block": mid})
    for n, addr in enumerate(producers[:4]):
        b.add("blocks/producer-name-%d" % n, "/search/blocks", {"validator_identifier": ident_name(w, addr)})
        b.add("blocks/producer-address-%d" % n, "/search/blocks",
              {"validator_identifier": ident_address(addr), "limit": 3})
    start = R.millis(w, w.blocks[mid - 1].header.timestamp)
    b.add("blocks/from-time", "/search/blocks", {"min_time_ms": start})
    b.add("blocks/until-time", "/search/blocks", {"max_time_ms": start})
    b.add("blocks/between", "/search/blocks", {"min_time_ms": start - 1, "max_time_ms": start + 1})
    b.add("blocks/before-the-epoch", "/search/blocks", {"max_time_ms": 1000})
    b.add("blocks/behind", "/search/blocks", {"max_block": tip.height + 1})
    b.add("blocks/behind-min", "/search/blocks", {"min_block": tip.height + 1})
    b.add("blocks/unknown-validator", "/search/blocks", {"validator_identifier": {"name": "nobodyatall"}})
    b.add("blocks/not-a-validator", "/search/blocks", {"validator_identifier": ident_address(M.sha256(b"x"))})
    b.add("blocks/limit-over", "/search/blocks", {"limit": 101})
    # a request with two faults is refused for the first of the order: the shape and the values, then the
    # indexed tip, then the validator
    b.add("blocks/two-faults-bound-first", "/search/blocks",
          {"validator_identifier": {"name": "nobodyatall"}, "max_block": tip.height + 1})
    b.add("blocks/two-faults-paging-first", "/search/blocks",
          {"validator_identifier": {"name": "nobodyatall"}, "limit": 101})
    b.add("blocks/unknown-field", "/search/blocks", {"colour": 1})

    # missed slots
    b.add("missed/all", "/search/missed-slots")
    b.add("missed/page", "/search/missed-slots", {"limit": 3, "offset": 1})
    for n, addr in enumerate(validators[:3]):
        b.add("missed/validator-%d" % n, "/search/missed-slots", {"validator_identifier": ident_name(w, addr)})
    b.add("missed/heights", "/search/missed-slots", {"min_block": 3, "max_block": mid})
    b.add("missed/from-time", "/search/missed-slots", {"min_time_ms": start})
    b.add("missed/behind", "/search/missed-slots", {"max_block": tip.height + 5})

    # votes
    voters = sorted({blk.txs[i].tx.sender for blk in w.blocks for i in range(len(blk.txs))
                     if blk.txs[i].tx.kind == M.VOTE})
    named = sorted({n for blk in w.blocks for r in blk.txs if r.tx.kind == M.VOTE for n, _ in r.tx.body["entries"]})
    b.add("votes/all", "/search/votes")
    b.add("votes/page", "/search/votes", {"limit": 2, "offset": 1})
    for n, voter in enumerate(voters[:3]):
        b.add("votes/voter-%d" % n, "/search/votes", {"voter": R.addr_text(voter)})
    for n, vname in enumerate(named[:3]):
        b.add("votes/validator-%d" % n, "/search/votes", {"validator_identifier": {"name": R.name_text(vname)}})
    b.add("votes/unknown-validator", "/search/votes", {"validator_identifier": {"name": "nobodyatall"}})
    b.add("votes/wrong-network-address", "/search/votes",
          {"voter": R.A.address_text(voters[0] if voters else M.sha256(b"v"), "ice")})

    # transactions
    types = sorted({M.TYPE_NAMES[r.tx.kind] for blk in w.blocks for r in blk.txs})
    senders = sorted({r.tx.sender for blk in w.blocks[1:] for r in blk.txs})
    b.add("transactions/all", "/search/transactions")
    b.add("transactions/page", "/search/transactions", {"limit": 4, "offset": 2})
    for t in types + ["FEE", "REWARD", "DONATION", "NO_SUCH_TYPE"]:
        b.add("transactions/type-%s" % t.lower(), "/search/transactions", {"type": t, "limit": 6})
    for n, s in enumerate(senders[:4]):
        b.add("transactions/sender-%d" % n, "/search/transactions", {"sender": R.addr_text(s), "limit": 8})
        b.add("transactions/account-%d" % n, "/search/transactions",
              {"account_identifier": ident_address(s), "limit": 8})
        b.add("transactions/account-fee-and-%d" % n, "/search/transactions",
              {"address": R.addr_text(s), "type": "FEE", "limit": 8})
        b.add("transactions/account-fee-or-%d" % n, "/search/transactions",
              {"operator": "or", "address": R.addr_text(s), "type": "FEE", "limit": 8})
        b.add("transactions/recipient-%d" % n, "/search/transactions", {"recipient": R.addr_text(s), "limit": 8})
    memos = sorted({r.tx.memo.decode("utf-8") for blk in w.blocks for r in blk.txs if r.tx.memo})
    for n, memo in enumerate(memos[:2]):
        b.add("transactions/memo-%d" % n, "/search/transactions", {"memo": memo})
    first = w.blocks[1].txs[0].id if w.blocks[1].txs else tip.txs[0].id
    b.add("transactions/by-id", "/search/transactions", {"transaction_identifier": {"hash": R.hexs(first)}})
    b.add("transactions/by-block-id", "/search/transactions",
          {"transaction_identifier": {"hash": R.hexs(w.blocks[mid - 1].id)}})
    b.add("transactions/success", "/search/transactions", {"success": True, "type": "TRANSFER", "limit": 3})
    b.add("transactions/not-success", "/search/transactions", {"success": False})
    b.add("transactions/status", "/search/transactions", {"status": "SUCCESS", "limit": 3})
    b.add("transactions/other-status", "/search/transactions", {"status": "FAILED"})
    b.add("transactions/currency", "/search/transactions", {"currency": root, "type": "BURN"})
    b.add("transactions/or-everything", "/search/transactions",
          {"operator": "or", "type": "BURN", "memo": memos[0] if memos else "none", "limit": 5})
    b.add("transactions/heights", "/search/transactions", {"min_block": 2, "max_block": 3})
    b.add("transactions/behind", "/search/transactions", {"max_block": tip.height + 1})
    # A search that names a block below the tip is answered as if that block were the tip.
    b.add("transactions/as-of-middle", "/search/transactions", {"max_block": mid, "limit": 5})
    b.add("transactions/as-of-two", "/search/transactions", {"max_block": 2, "limit": 5})
    b.add("transactions/as-of-with-sender", "/search/transactions",
          {"max_block": mid, "sender": R.addr_text(senders[0]), "limit": 5})
    b.add("transactions/as-of-zero", "/search/transactions", {"max_block": 0, "limit": 5})
    b.add("blocks/as-of-two", "/search/blocks", {"max_block": 2})
    b.add("missed/as-of-middle", "/search/missed-slots", {"max_block": mid})
    b.add("votes/as-of-middle", "/search/votes", {"max_block": mid})
    b.add("transactions/sub-account", "/search/transactions",
          {"account_identifier": {"address": R.addr_text(senders[0]), "sub_account": {}}})
    wrong = dict(root, decimals=6)
    b.add("transactions/currency-mismatch", "/search/transactions", {"currency": wrong})
    other = {"symbol": "ROOT", "decimals": 18, "metadata": {"asset_id": M.sha256(b"no asset").hex()}}
    b.add("transactions/currency-unknown", "/search/transactions", {"currency": other})

    # the received table
    credited = []
    seen = set()
    for blk in w.blocks:
        for row in I.received_table(w, blk):
            if row["address"] not in seen:
                seen.add(row["address"])
                credited.append(bytes.fromhex(row["address"]))
    for n, addr in enumerate(credited[:6]):
        b.add("received/default-%d" % n, "/account/received", {"account_identifier": ident_address(addr), "limit": 7})
        b.add("received/all-kinds-%d" % n, "/account/received",
              {"account_identifier": ident_address(addr), "kinds": list(I.KINDS), "limit": 7})
    for n, addr in enumerate(producers[:2]):
        b.add("received/reward-%d" % n, "/account/received",
              {"account_identifier": ident_address(addr), "kinds": ["reward"], "limit": 4, "offset": 1})
    donated = sorted({a for blk in w.blocks for a, _ in blk.donations})
    for n, addr in enumerate(donated[:2]):
        b.add("received/donation-%d" % n, "/account/received",
              {"account_identifier": ident_address(addr), "kinds": ["donation"]})
    b.add("received/currency", "/account/received",
          {"account_identifier": ident_address(credited[0]), "currency": root, "kinds": list(I.KINDS), "limit": 3})
    b.add("received/heights", "/account/received",
          {"account_identifier": ident_address(credited[0]), "kinds": list(I.KINDS), "min_block": 2, "max_block": mid})
    b.add("received/nothing", "/account/received", {"account_identifier": ident_address(M.sha256(b"nobody"))})
    b.add("received/no-kinds", "/account/received",
          {"account_identifier": ident_address(credited[0]), "kinds": []})
    b.add("received/bad-kind", "/account/received",
          {"account_identifier": ident_address(credited[0]), "kinds": ["gift"]})
    b.add("received/missing-account", "/account/received")
    b.add("received/sub-account", "/account/received",
          {"account_identifier": {"address": R.addr_text(credited[0]), "sub_account": {}}})

    # the key history
    holders = sorted({e["account"] for e in _key_holders(w)})
    for n, addr in enumerate(holders[:8]):
        b.add("keys/account-%d" % n, "/account/keys", {"account_identifier": ident_address(addr)})
        b.add("keys/with-keys-%d" % n, "/account/keys",
              {"account_identifier": ident_address(addr), "include_keys": True})
    if holders:
        b.add("keys/early", "/account/keys", {"account_identifier": ident_address(holders[0]), "max_block": 2})
        b.add("keys/late", "/account/keys", {"account_identifier": ident_address(holders[0]), "min_block": mid})
        b.add("keys/page", "/account/keys", {"account_identifier": ident_address(holders[0]), "limit": 1})
        b.add("keys/page-past-the-end", "/account/keys",
              {"account_identifier": ident_address(holders[0]), "offset": 1000})
    b.add("keys/limit-over", "/account/keys", {"account_identifier": ident_address(M.sha256(b"nobody")),
                                               "limit": 101})
    b.add("keys/none", "/account/keys", {"account_identifier": ident_address(M.sha256(b"nobody"))})
    b.add("keys/behind", "/account/keys", {"account_identifier": ident_address(M.sha256(b"nobody")),
                                           "max_block": tip.height + 1})

    # the round history
    for n, addr in enumerate(validators[:4]):
        b.add("rounds/name-%d" % n, "/validator/rounds", {"validator_identifier": ident_name(w, addr), "limit": 5})
        b.add("rounds/address-%d" % n, "/validator/rounds",
              {"validator_identifier": ident_address(addr), "min_round": 2, "max_round": 3})
    b.add("rounds/page", "/validator/rounds", {"validator_identifier": ident_name(w, validators[0]), "limit": 2,
                                               "offset": 1})
    b.add("rounds/unknown", "/validator/rounds", {"validator_identifier": {"name": "nobodyatall"}})
    b.add("rounds/two-faults", "/validator/rounds",
          {"validator_identifier": {"name": "nobodyatall"}, "limit": 0})
    b.add("rounds/missing", "/validator/rounds")

    # the finality history (no corpus chain enforces finality: every list is empty)
    b.add("penalties/name", "/validator/penalties", {"validator_identifier": ident_name(w, validators[0])})
    founding = [a for a in validators if w.state.validators[a].registered <= 2]
    b.add("penalties/as-of-two", "/validator/penalties",
          {"validator_identifier": ident_address(founding[0]), "block_identifier": {"index": 2}, "limit": 3})
    late = [a for a in validators if w.state.validators[a].registered > 2]
    if late:
        # A validator registered after the block the answer is read at is not found there.
        b.add("penalties/registered-later", "/validator/penalties",
              {"validator_identifier": ident_address(late[0]), "block_identifier": {"index": 2}})
    b.add("penalties/behind", "/validator/penalties",
          {"validator_identifier": ident_address(validators[0]), "block_identifier": {"index": tip.height + 1}})
    b.add("penalties/unknown", "/validator/penalties", {"validator_identifier": {"name": "nobodyatall"}})
    b.add("penalties/limit-zero", "/validator/penalties",
          {"validator_identifier": ident_name(w, validators[0]), "limit": 0})
    b.add("penalties/missing", "/validator/penalties")
    b.add("finality-rounds/all", "/finality/rounds")
    b.add("finality-rounds/range", "/finality/rounds", {"min_round": 1, "max_round": 3, "offset": 1, "limit": 2})
    b.add("finality-rounds/limit-zero", "/finality/rounds", {"limit": 0})

    # the edge
    other_net = dict(b.net, network="iceroot-other")
    for path in ("/search/blocks", "/account/received", "/validator/rounds"):
        b.raw("network-mismatch%s" % path.replace("/", "-"), path, {"network_identifier": other_net})
    meta = {"format": FORMAT, "chain": name, "network": w.network_name, "tip": tip.height, "tip_id": R.hexs(tip.id),
            "cases": len(b.cases), "spec_points": I.SPEC_POINTS}
    return meta, b.cases


def _key_holders(w: R.World) -> List[dict]:
    """The accounts that have a key event, found by the reference's own replay."""
    out = []
    for blk in w.blocks:
        for rec in blk.txs:
            t = rec.tx
            if t.nonce == 1 or t.kind in (M.SECOND_KEY_REGISTER, M.KEY_ROTATE, M.MULTISIG_REGISTER):
                out.append({"account": t.sender})
    return out


def render(name: str) -> str:
    meta, cases = build(name)
    return "\n".join([dumps({"meta": meta})] + [dumps(c) for c in cases]) + "\n"


def main(argv: List[str]) -> int:
    mode = argv[0] if argv else "check"
    if mode not in ("generate", "check"):
        print("usage: python3 -m idref.indexcorpus generate|check", file=sys.stderr)
        return 2
    bad = 0
    for name in CHAINS:
        text = render(name)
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
