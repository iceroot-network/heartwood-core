"""The reference answers of the indexer's search, received, key and round routes (docs/spec/indexer.md).

Like `apiref.py` it replays a stored chain with the rules model and answers a request the way the
specification says, from the chain alone: no database, no Rust. Only the routes that read the
history are answered here (`/search/transactions`, `/search/blocks`, `/search/missed-slots`,
`/search/votes`, `/events/blocks`, `/account/received`, `/account/keys`, `/validator/rounds`); the
status of the indexer depends on a relay and is not a function of the chain.

Where the specification is silent the choice made here is written beside the code as `SPEC POINT n`
and listed in `SPEC_POINTS`.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Dict, List, Optional, Tuple

from . import apiref as R
from . import model as M
from . import vecref as V
from .apiref import Refused, bad, refuse
from .model import GENESIS_ISSUE, KEY_ROTATE, MULTISIG_REGISTER, ROOT, SECOND_KEY_REGISTER, TRANSFER, VOTE

SPEC_POINTS = {
    1: "a search bound above the indexed tip (min_block or max_block) is indexer_behind",
    2: "a status other than SUCCESS matches no transaction; an unknown operation type matches none",
    3: "an empty log of /events/blocks has max_sequence 0 and no events",
    4: "an entry of `kinds` that is not a kind of the received table is invalid_request/bad_json for kinds[i]; an empty "
       "list matches nothing",
    5: "/account/keys reads the authentication record at the stamp and filters only the events by min_block and max_block",
    6: "a key carried by a nonce-1 transaction is an event only when the account has no earlier key event",
    7: "round 1's snapshot block is the genesis block; round r's is the last block of round r - 1",
    8: "a /search/* request with max_block below the tip is answered as if that block were the tip: the stamp is that "
       "block's and a transaction's confirmations count to it; max_block 0 names no block and changes nothing; "
       "/account/received and /account/keys keep the indexed tip's stamp",
}

NET = "network_identifier"
KINDS = ("issue", "transfer", "donation", "reward")
TX_KINDS = ("issue", "transfer")


# ---- the request ----------------------------------------------------------------------------------------

ROUTES: Dict[str, Tuple[List[str], List[str]]] = {
    "/search/transactions": ([NET, "operator", "max_block", "min_block", "offset", "limit", "transaction_identifier",
                              "account_identifier", "address", "currency", "status", "type", "success", "sender",
                              "recipient", "memo"], [NET]),
    "/events/blocks": ([NET, "offset", "limit"], [NET]),
    "/search/blocks": ([NET, "validator_identifier", "min_block", "max_block", "min_time_ms", "max_time_ms",
                        "offset", "limit"], [NET]),
    "/search/missed-slots": ([NET, "validator_identifier", "min_block", "max_block", "min_time_ms", "max_time_ms",
                              "offset", "limit"], [NET]),
    "/search/votes": ([NET, "voter", "validator_identifier", "min_block", "max_block", "offset", "limit"], [NET]),
    "/account/received": ([NET, "account_identifier", "kinds", "currency", "min_block", "max_block", "offset",
                           "limit"], [NET, "account_identifier"]),
    "/account/keys": ([NET, "account_identifier", "include_keys", "min_block", "max_block", "offset", "limit"],
                      [NET, "account_identifier"]),
    "/validator/rounds": ([NET, "validator_identifier", "min_round", "max_round", "offset", "limit"],
                          [NET, "validator_identifier"]),
    "/validator/penalties": ([NET, "validator_identifier", "block_identifier", "offset", "limit"],
                             [NET, "validator_identifier"]),
    "/finality/rounds": ([NET, "min_round", "max_round", "offset", "limit"], [NET]),
}


def heights(w: R.World, req: dict) -> Tuple[int, int]:
    tip = w.tip.height
    lo, hi = req.get("min_block"), req.get("max_block")
    for name, value in (("min_block", lo), ("max_block", hi)):
        if value is not None and (not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 2**32 - 1):
            raise bad("bad_number", name)
    if (lo is not None and lo > tip) or (hi is not None and hi > tip):
        raise refuse("indexer_behind")  # SPEC POINT 1
    return (0 if lo is None else lo), (tip if hi is None else hi)


def as_of(w: R.World, req: dict) -> R.World:
    """The world as if the block named by max_block were the tip (the world itself with no such block)."""
    hi = req.get("max_block")
    if hi is None or hi == 0 or hi >= w.tip.height:
        return w
    return replace(w, blocks=w.blocks[:hi])


def seconds_range(w: R.World, req: dict) -> Optional[Tuple[int, int]]:
    """min_time_ms rounded up and max_time_ms rounded down to protocol seconds; None when nothing can match."""
    lo, hi = req.get("min_time_ms"), req.get("max_time_ms")
    low = 0 if lo is None else max(0, -(-lo // 1000) - w.epoch)
    high = 2**32 - 1 if hi is None else hi // 1000 - w.epoch
    return (low, high) if high >= 0 else None


def validator_key(w: R.World, req: dict) -> Optional[Tuple[str, Any]]:
    """The validator identifier of the request, judged for its shape only: ("name", text) or ("address", bytes)."""
    ident = req.get("validator_identifier")
    if ident is None:
        return None
    if "name" in ident and "address" in ident:
        raise Refused("invalid_request", refusal="unknown_field")  # SPEC POINT 8 of apiref
    if "name" in ident:
        return "name", ident["name"]
    if "address" in ident:
        return "address", R.account_of(w, ident, "validator_identifier")
    raise bad("missing_field", "validator_identifier.name")


def find_validator(w: R.World, key: Optional[Tuple[str, Any]]) -> Optional[Tuple[bytes, bytes]]:
    """(account, name) of the validator the key names; validator_not_found when it names none."""
    if key is None:
        return None
    kind, value = key
    if kind == "name":
        rec = w.state.names.get(value.encode("ascii"))
        if rec is None or rec.holder not in w.state.validators:
            raise refuse("validator_not_found")
        addr = rec.holder
    else:
        addr = value
        if addr not in w.state.validators:
            raise refuse("validator_not_found")
    return addr, w.state.validators[addr].name


def address_field(w: R.World, req: dict, name: str) -> Optional[bytes]:
    """An address in the text field `name` of the request (the field itself is named in a refusal)."""
    if name not in req:
        return None
    try:
        return R.A.parse_address_text(req[name], R.HRP)
    except R.A.AddressError as e:
        raise bad(e.code, name) from None


def stamped(w: R.World) -> dict:
    return R.stamp(w)


def paged(items: list, req: dict, key: str, out: dict) -> None:
    shown, page = R.page_of(items, req)
    out[key] = shown
    out.update(page)


# ---- the routes -----------------------------------------------------------------------------------------


def block_rows(w: R.World, lo: int, hi: int) -> List[R.BlockRec]:
    return [b for b in reversed(w.blocks) if lo <= b.height <= hi]


def search_blocks(w: R.World, req: dict) -> dict:
    key = validator_key(w, req)
    window = seconds_range(w, req)
    R.paging(req)
    lo, hi = heights(w, req)
    w = as_of(w, req)  # SPEC POINT 8
    who = find_validator(w, key)
    out = dict(stamped(w))
    items = []
    if window is not None:
        for b in block_rows(w, lo, hi):
            if who is not None and b.header.producer != who[0]:
                continue
            if not window[0] <= b.header.timestamp <= window[1]:
                continue
            h = b.header
            items.append({
                "block_identifier": R.block_identifier(b), "timestamp": R.millis(w, h.timestamp),
                "producer": R.addr_text(h.producer), "round": R.round_of(w, b.height),
                "number_of_transactions": h.number_of_transactions, "payload_length": h.payload_length,
                "total_fee": str(h.total_fee), "reward": str(h.reward), "forger_payout": str(b.payout)})
    paged(items, req, "blocks", out)
    return out


def search_missed(w: R.World, req: dict) -> dict:
    key = validator_key(w, req)
    window = seconds_range(w, req)
    R.paging(req)
    lo, hi = heights(w, req)
    w = as_of(w, req)  # SPEC POINT 8
    who = find_validator(w, key)
    out = dict(stamped(w))
    items = []
    if window is not None:
        for b in block_rows(w, lo, hi):
            for start, account in w.states[b.height - 1].missed:
                if who is not None and account != who[0]:
                    continue
                if not window[0] <= start <= window[1]:
                    continue
                items.append({
                    "slot": start // w.cfg.block_time, "time_ms": R.millis(w, start), "time_seconds": start,
                    "validator": {"name": R.name_text(w.state.validators[account].name),
                                  "address": R.addr_text(account)},
                    "next_block_identifier": R.block_identifier(b)})
    items.sort(key=lambda m: -m["time_seconds"])
    paged(items, req, "missed_slots", out)
    return out


def search_votes(w: R.World, req: dict) -> dict:
    voter = address_field(w, req, "voter")
    key = validator_key(w, req)
    R.paging(req)
    lo, hi = heights(w, req)
    w = as_of(w, req)  # SPEC POINT 8
    who = find_validator(w, key)
    out = dict(stamped(w))
    items = []
    for b in block_rows(w, lo, hi):
        for pos in range(len(b.txs) - 1, -1, -1):
            tx = b.txs[pos].tx
            if tx.kind != VOTE:
                continue
            if voter is not None and tx.sender != voter:
                continue
            entries = tx.body["entries"]
            if who is not None and not any(n == who[1] for n, _ in entries):
                continue
            items.append({
                "block_identifier": R.block_identifier(b), "timestamp": R.millis(w, b.header.timestamp),
                "transaction_identifier": {"hash": R.hexs(b.txs[pos].id)}, "position": pos,
                "voter": R.addr_text(tx.sender),
                "votes": [{"validator": R.name_text(n), "basis_points": bp} for n, bp in entries]})
    paged(items, req, "votes", out)
    return out


def ops_of(w: R.World, b: R.BlockRec, pos: int) -> List[Tuple[str, bytes, Optional[bytes]]]:
    """(type, address, asset or None) of each operation of the transaction at `pos` (block-level: pos == len(txs))."""
    if pos == len(b.txs):
        ops = [("DONATION", a, ROOT) for a, _ in b.donations]
        if b.payout > 0:
            ops.append(("REWARD", b.header.producer, ROOT))
        return ops
    tx = b.txs[pos].tx
    ops: List[Tuple[str, bytes, Optional[bytes]]] = []
    if tx.fee > 0:
        ops.append(("FEE", tx.sender, ROOT))
    if tx.kind == GENESIS_ISSUE:
        ops += [("GENESIS_ISSUE", rec, tx.body["asset"]) for rec, _ in tx.body["lines"]]
    elif tx.kind == TRANSFER:
        for _, rec in tx.body["lines"]:
            ops += [("TRANSFER", tx.sender, tx.body["asset"]), ("TRANSFER", rec, tx.body["asset"])]
    elif tx.kind == M.BURN:
        ops.append(("BURN", tx.sender, tx.body["asset"]))
    else:
        ops.append((M.TYPE_NAMES[tx.kind], tx.sender, None))
    return ops


def currency_of(req: dict, name: str) -> Optional[bytes]:
    cur = req.get(name)
    if cur is None:
        return None
    asset = bytes.fromhex(cur["metadata"]["asset_id"])
    if asset != ROOT:
        raise refuse("currency_unknown")
    if cur.get("symbol") != R.SYMBOL or cur.get("decimals") != R.DECIMALS:
        raise refuse("currency_mismatch")
    return asset


def search_transactions(w: R.World, req: dict) -> dict:
    or_ = req.get("operator", "and") == "or"
    tx_id = bytes.fromhex(req["transaction_identifier"]["hash"]) if "transaction_identifier" in req else None
    accounts = []
    if "account_identifier" in req:
        accounts.append(R.account_of(w, req["account_identifier"]))
    if "address" in req:
        accounts.append(address_field(w, req, "address"))
    asset = currency_of(req, "currency")
    sender = address_field(w, req, "sender")
    recipient = address_field(w, req, "recipient")
    memo = req.get("memo")
    status, success = req.get("status"), req.get("success")
    R.paging(req)
    lo, hi = heights(w, req)
    w = as_of(w, req)  # SPEC POINT 8
    never = (status is not None and status != "SUCCESS") or success is False  # SPEC POINT 2
    ok_status = status == "SUCCESS" or success is True
    kind = req.get("type")

    def op_conditions() -> List:
        conds = [lambda op, a=a: op[1] == a for a in accounts]
        if asset is not None:
            conds.append(lambda op: op[2] == asset)
        if kind is not None:
            conds.append(lambda op: op[0] == kind)
        if ok_status:
            conds.append(lambda op: True)
        if never:
            conds.append(lambda op: False)
        return conds

    def credited(b: R.BlockRec, pos: int) -> bool:
        if pos >= len(b.txs):
            return False
        tx = b.txs[pos].tx
        if tx.kind == GENESIS_ISSUE:
            return any(r == recipient for r, _ in tx.body["lines"])
        return tx.kind == TRANSFER and any(r == recipient for _, r in tx.body["lines"])

    def matches(b: R.BlockRec, pos: int) -> bool:
        block = pos == len(b.txs)
        tx = None if block else b.txs[pos].tx
        conds = []  # one boolean per given condition
        if tx_id is not None:
            conds.append((b.id if block else b.txs[pos].id) == tx_id)
        if sender is not None:
            conds.append(tx is not None and tx.sender == sender)
        if memo is not None:
            conds.append(tx is not None and tx.memo.decode("utf-8") == memo)
        if recipient is not None:
            conds.append(credited(b, pos))
        ops = ops_of(w, b, pos)
        oc = op_conditions()
        if or_:
            conds += [any(c(op) for op in ops) for c in oc]
            return True if not conds else any(conds)
        if oc:
            conds.append(any(all(c(op) for c in oc) for op in ops))
        return all(conds)

    out = dict(stamped(w))
    items = []
    for b in block_rows(w, lo, hi):
        positions = list(range(len(b.txs) - 1, -1, -1))
        if R.block_level(w, b) is not None:
            positions.insert(0, len(b.txs))
        for pos in positions:
            if matches(b, pos):
                tx = R.block_level(w, b) if pos == len(b.txs) else R.render_tx(w, b, pos, False)
                items.append({"block_identifier": R.block_identifier(b), "transaction": tx})
    paged(items, req, "transactions", out)
    return out


def events_blocks(w: R.World, req: dict) -> dict:
    offset, limit = req.get("offset"), req.get("limit", 100)
    if offset is not None and not 0 <= offset <= 2**53 - 1:
        raise bad("bad_number", "offset")
    if not 1 <= limit <= 100:
        raise bad("bad_number", "limit")
    events = [{"sequence": i, "block_identifier": R.block_identifier(b), "type": "block_added"}
              for i, b in enumerate(w.blocks)]
    top = len(events) - 1 if events else 0  # SPEC POINT 3
    first = max(top - limit + 1, 0) if offset is None else offset
    return {"max_sequence": top, "events": events[first:first + limit]}


def received_table(w: R.World, b: R.BlockRec) -> List[dict]:
    txs = []
    for rec in b.txs:
        t = rec.tx
        if t.kind == GENESIS_ISSUE:
            outs = list(t.body["lines"])
        elif t.kind == TRANSFER:
            outs = [(r, a) for a, r in t.body["lines"]]
        else:
            outs = []
        txs.append({"txid": rec.id, "kind": M.TYPE_NAMES[t.kind], "sender": t.sender, "outputs": outs,
                    "asset": t.body.get("asset", ROOT)})
    return V.received_rows(b.height, b.header.timestamp, txs, b.donations, b.header.producer, b.payout)


def account_received(w: R.World, req: dict) -> dict:
    account = R.account_of(w, req["account_identifier"])
    kinds = req.get("kinds")
    if kinds is None:
        kinds = list(TX_KINDS)
    for i, kind in enumerate(kinds):
        if kind not in KINDS:
            raise bad("bad_json", "kinds[%d]" % i)  # SPEC POINT 4
    asset = currency_of(req, "currency")
    R.paging(req)
    lo, hi = heights(w, req)
    out = dict(stamped(w))
    items = []
    for b in block_rows(w, lo, hi):
        for row in reversed(received_table(w, b)):
            if row["address"] != account.hex() or row["kind"] not in kinds:
                continue
            if asset is not None and row["currency"] != asset.hex():
                continue
            item = {"block_identifier": R.block_identifier(b), "timestamp": R.millis(w, b.header.timestamp),
                    "transaction_identifier": {"hash": row["transaction"] or R.hexs(b.id)}, "index": row["index"],
                    "kind": row["kind"], "address": R.addr_text(account)}
            if "sender" in row:
                item["sender"] = R.addr_text(bytes.fromhex(row["sender"]))
            item["amount"] = R.amount(int(row["amount"]), bytes.fromhex(row["currency"]))
            items.append(item)
    paged(items, req, "rows", out)
    return out


def key_events(w: R.World, account: bytes) -> List[dict]:
    """The key events of `account` in chain order, with the keys."""
    events: List[dict] = []
    for b in w.blocks:
        for pos, rec in enumerate(b.txs):
            t = rec.tx
            if t.sender != account:
                continue
            found = []
            if t.nonce == 1 and t.witness and t.witness[0].key is not None:
                found.append(("account_key_carried", t.witness[0].key))
            if t.kind == SECOND_KEY_REGISTER:
                found.append(("second_key_registered", t.body["key"]))
            elif t.kind == KEY_ROTATE:
                found.append(("account_key_rotated" if t.body["target"] == 0 else "second_key_rotated", t.body["key"]))
            elif t.kind == MULTISIG_REGISTER:
                found.append(("multisig_registered", list(t.body["keys"]), t.body["threshold"]))
            for event in found:
                if event[0] == "account_key_carried" and events:
                    continue  # SPEC POINT 6
                events.append({"height": b.height, "block": b, "position": pos, "tx": rec.id, "event": event[0],
                               "key": event[1], "threshold": event[2] if len(event) > 2 else None})
    return events


KEY_EVENTS_MAX = 1000  # the most events of an answer to a request that asks for no page


def account_keys(w: R.World, req: dict) -> dict:
    account = R.account_of(w, req["account_identifier"])
    include = req.get("include_keys", False)
    asked = "offset" in req or "limit" in req
    if asked:
        R.paging(req)
    lo, hi = heights(w, req)
    key, second, multisig = None, None, None
    out_events = []
    for e in key_events(w, account):
        replaced = None
        if e["event"] == "account_key_carried":
            key = e["key"]
        elif e["event"] == "account_key_rotated":
            replaced, key = key, e["key"]
        elif e["event"] in ("second_key_registered", "second_key_rotated"):
            replaced, second = second, e["key"]
        else:
            multisig, key, second = (e["threshold"], e["key"]), None, None
        if not lo <= e["height"] <= hi:
            continue
        b = e["block"]
        item = {"block_identifier": R.block_identifier(b), "timestamp": R.millis(w, b.header.timestamp),
                "transaction_identifier": {"hash": R.hexs(e["tx"])}, "event": e["event"]}
        if e["event"] == "multisig_registered":
            item["threshold"] = e["threshold"]
            item["members"] = [R.hexs(M.key_id(k)) for k in e["key"]]
        else:
            item["key_id"] = R.hexs(M.key_id(e["key"]))
            if include:
                item["public_key"] = R.hexs(e["key"])
        if replaced is not None:
            item["replaced_key_id"] = R.hexs(M.key_id(replaced))
        out_events.append(item)
    if multisig is not None:
        members = []
        for i, k in enumerate(multisig[1]):
            m = {"member": i, "key_id": R.hexs(M.key_id(k))}
            if include:
                m["public_key"] = R.hexs(k)
            members.append(m)
        auth = {"state": "multisig", "threshold": multisig[0], "members": members}
    elif key is None:
        auth = {"state": "none"}
    elif second is None:
        auth = {"state": "key", "key_id": R.hexs(M.key_id(key))}
        if include:
            auth["key"] = R.hexs(key)
    else:
        auth = {"state": "key_and_second", "key_id": R.hexs(M.key_id(key)), "second_key_id": R.hexs(M.key_id(second))}
        if include:
            auth["key"], auth["second_key"] = R.hexs(key), R.hexs(second)
    out = dict(stamped(w))
    out["authentication"] = auth
    if asked:
        paged(out_events, req, "events", out)
    else:
        out["events"] = out_events[:KEY_EVENTS_MAX]
        if len(out_events) > KEY_EVENTS_MAX:
            out["total_count"], out["next_offset"] = len(out_events), KEY_EVENTS_MAX
    return out


def validator_rounds(w: R.World, req: dict) -> dict:
    key = validator_key(w, req)
    lo, hi = req.get("min_round"), req.get("max_round")
    R.paging(req)
    addr, _ = find_validator(w, key)  # type: ignore[misc]
    seats = w.cfg.active_validators
    items = []
    for number in sorted(w.model.snapshots, reverse=True):
        entry = w.model.snapshots[number].entries.get(addr)
        if entry is None or (lo is not None and number < lo) or (hi is not None and number > hi):
            continue
        block = w.blocks[(1 if number == 1 else (number - 1) * seats) - 1]  # SPEC POINT 7
        items.append({
            "round": number, "snapshot_block_identifier": R.block_identifier(block),
            "snapshot_time_ms": R.millis(w, block.header.timestamp), "snapshot_time_seconds": block.header.timestamp,
            "rank": entry["rank"], "seated": entry["seated"], "within_cutoff": entry["seated"],
            "vote_weight": str(entry["weight"]),
            "voters": entry["voters"]})
    out = dict(stamped(w))
    paged(items, req, "rounds", out)
    return out


def validator_penalties(w: R.World, req: dict) -> dict:
    """No network the reference models enforces finality, so no evidence is recorded: the list is empty. The page,
    the block and the validator are judged on every network, in that order."""
    assert "finality.rulesFrom" not in R.milestone_entry(w.cfg)
    R.paging(req)
    at = w
    if "block_identifier" in req:
        index = req["block_identifier"].get("index")
        if isinstance(index, int) and not isinstance(index, bool) and index > w.tip.height:
            raise refuse("indexer_behind")
        at = replace(w, blocks=w.blocks[:R.find_block(w, req["block_identifier"]).height])
    # The validator as registered at or before the block the answer is read at.
    addr, _ = find_validator(w, validator_key(w, req))  # type: ignore[misc]
    if w.state.validators[addr].registered > at.tip.height:
        raise refuse("validator_not_found")
    out = dict(stamped(at))
    paged([], req, "penalties", out)
    return out


def finality_rounds(w: R.World, req: dict) -> dict:
    """No network the reference models enforces finality, so no round is saved: the list is empty."""
    assert "finality.rulesFrom" not in R.milestone_entry(w.cfg)
    for name in ("min_round", "max_round"):
        value = req.get(name)
        if value is not None and (not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 2**32 - 1):
            raise bad("bad_number", name)
    out = dict(stamped(w))
    paged([], req, "rounds", out)
    return out


HANDLERS = {
    "/search/transactions": search_transactions, "/events/blocks": events_blocks, "/search/blocks": search_blocks,
    "/search/missed-slots": search_missed, "/search/votes": search_votes, "/account/received": account_received,
    "/account/keys": account_keys, "/validator/rounds": validator_rounds,
    "/validator/penalties": validator_penalties, "/finality/rounds": finality_rounds,
}


def answer(w: R.World, path: str, req: dict) -> Tuple[int, dict]:
    """The reference answer of `POST /api` + path with the JSON object `req`: (HTTP status, body)."""
    try:
        if path not in ROUTES:
            raise refuse("route_not_found")
        allowed, required = ROUTES[path]
        for key in req:
            if key not in allowed:
                raise bad("unknown_field", key)
        for key in required:
            if key not in req:
                raise bad("missing_field", key)
        R.check_network(w, req)
        return 200, HANDLERS[path](w, req)
    except Refused as error:
        return R.error_body(error)
