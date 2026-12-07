"""Scripted chains for the measurements: a plain script of valid operations, run through the rules model.

A script is a dictionary (JSON-able) that names the milestone values it needs, the genesis balances, a list of
events in chain time and the times at which validators are down.  `build` runs it over `vecworld.World` with the
rules model, one block per slot, and returns the facts the measurements read (`measure.Chain`).  Every
transaction is valid and built by the reference's builders: no signature, frame or block is altered.  The
reference has no ML-DSA, so keys and signatures are the model's stand-ins (they verify under nothing and are
never shown as real); a script is therefore data, and a node built over production keys replays the same
operations to the same figures.  Accounts are named by short labels (`a`, `p0`, `v1`), never by address.

Script keys
    name, about            text
    seats                  activeValidators (the genesis registers this many validators, labels v0, v1, ...)
    block_time             seconds per slot
    donations              [[address hex, basis points]], optional
    accounts               {label: genesis balance in base units}; the rest of the supply goes to `treasury`
    events                 [{at, kind, ...}], times in seconds since the epoch; an event enters the first block
                           whose timestamp is at or after `at`.  Kinds:
        vote        who, entries [[validator label, basis points]]   (empty entries withdraw the vote)
        transfer    from, outputs [[label, amount]], memo (optional text)
        declare     validator, bp, days, payout, memo (optional)     (SHARE_DECLARE)
        memo        validator, memo                                  (a transfer of 1 base unit to `sink`)
        register    validator (a label v<N> beyond the seats)       (VALIDATOR_REGISTER)
        resign      validator, resign_kind (0 temporary, 1 permanent, 2 revoke)
        pay         at, from, validator, interval_start, voter, pct  (resolved by the generator into a transfer
                    of pct percent of the voter's expected share in that interval, from a first run without it)
    down                   [{validator, from, to}]: the validator forges no block for slots in [from, to)
    end                    the last slot time to produce (a block is made for every slot start <= end)
    asof                   [seconds]: the as-of blocks are the last blocks at or before these times
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from . import banned as BANNED
from . import measure as MS
from . import model as M
from . import vecworld as W

ONE = W.ONE
TREASURY = "dev/account/0"
CAP_BLOCKS = 100_000


def _stand_in(label: str, attempt: int = 0) -> bytes:
    return M.example_key("measure/%s/%d" % (label, attempt))


class ScriptSigner(W.Signer):
    """Stand-in keys only.  The accounts of the validators get keys whose addresses ascend with their number, so
    that two validators of equal weight rank in the order v0, v1, ...; a node built over production keys does the
    same (the script's rule: validator addresses ascend in script order)."""

    def __init__(self, validators: int):
        super().__init__(W.Seeds(), None)
        keys = sorted((_stand_in("validator/%d" % i) for i in range(validators)), key=M.address_of)
        self.fixed: Dict[str, bytes] = {val_label(i): k for i, k in enumerate(keys)}

    def key(self, label: str) -> bytes:
        self.used_labels.add(label)
        return self.fixed.get(label) or _stand_in(label)


def val_label(i: int) -> str:
    return "dev/val/%d/account" % i


def world_label(short: str) -> str:
    """The world's label of an account's short label."""
    if short == "treasury":
        return TREASURY
    if short.startswith("v") and short[1:].isdigit():
        return val_label(int(short[1:]))
    return "acct/" + short


def validator_name(short: str) -> str:
    return W.vname(int(short[1:])).decode("ascii")


@dataclass
class Built:
    chain: MS.Chain
    world: W.World
    spec: dict
    shorts: Dict[bytes, str]
    heights_at: Dict[int, int]       # as-of time -> height of the as-of block


def _short_map(w: W.World, spec: dict) -> Dict[bytes, str]:
    out: Dict[bytes, str] = {}
    for label, addr in w.addr.items():
        if label == TREASURY:
            out[addr] = "treasury"
        elif label.startswith("dev/val/"):
            out[addr] = "v" + label.split("/")[2]
        elif label.startswith("acct/"):
            out[addr] = label[5:]
    for addr, _bp in w.cfg.donations:
        out.setdefault(addr, "donation-" + addr.hex()[:8])
    return out


def _snap_state(w: W.World, st: M.State, shorts: Dict[bytes, str]) -> MS.SnapState:
    def short(a: bytes) -> str:
        return shorts.get(a, a.hex()[:16])

    balances = {short(a): acct.root() for a, acct in st.accounts.items()}
    votes = {short(a): [(n.decode("ascii"), bp) for n, bp in acct.vote] for a, acct in st.accounts.items() if acct.vote}
    validators = {short(a): (v.name.decode("ascii"), v.status, a) for a, v in st.validators.items()}
    names = {n.decode("ascii"): short(rec.holder) for n, rec in st.names.items() if rec.holder in st.validators}
    return MS.SnapState(M.supply_now(st), w.cfg.supply_threshold_bp, w.cfg.active_validators, balances, votes, validators,
                        names)


def _fresh(spec: dict) -> Tuple[W.World, ScriptSigner]:
    seats = spec["seats"]
    extra = len([k for k in spec.get("events", []) if k["kind"] == "register"])
    signer = ScriptSigner(seats + extra)
    cfg = M.Config(block_time=spec["block_time"], vote_min_entries=1, vote_max_bp=10_000, revoke_delay=2 * seats,
                   banned_roots=tuple(BANNED.load_list()),
                   donations=sorted((bytes.fromhex(a), bp) for a, bp in spec.get("donations", [])))
    cfg.validate()
    lines = {world_label(k): v for k, v in spec.get("accounts", {}).items()}
    w = W.World(signer, spec["name"], seats=seats, cfg=cfg, allocations=(1,), extra_lines=lines)
    return w, signer


def _nonce(w: W.World, pending: Dict[bytes, int], addr: bytes) -> int:
    acct = w.state.accounts.get(addr)
    return (acct.nonce if acct else 0) + pending.get(addr, 0) + 1


def _make_tx(w: W.World, ev: dict, pending: Dict[bytes, int]) -> M.Tx:
    kind = ev["kind"]
    memo = ev.get("memo", "").encode("ascii")

    def sender(short: str) -> Tuple[str, bytes]:
        label = world_label(short)
        addr = w.addr[label] if label in w.addr else w.account(label)
        return label, addr

    if kind == "vote":
        label, addr = sender(ev["who"])
        entries = [(validator_name(v), bp) for v, bp in ev["entries"]]
        tx = w.vote(label, entries, nonce=_nonce(w, pending, addr), memo=memo)
    elif kind == "transfer":
        label, addr = sender(ev["from"])
        outs = [(amount, world_label(to)) for to, amount in ev["outputs"]]
        tx = w.transfer(label, outs, nonce=_nonce(w, pending, addr), memo=memo)
    elif kind == "memo":
        label, addr = sender(ev["validator"])
        tx = w.transfer(label, [(1, world_label("sink"))], nonce=_nonce(w, pending, addr), memo=memo)
    elif kind == "declare":
        label, addr = sender(ev["validator"])
        tx = w.share_declare(label, ev["bp"], ev["days"], world_label(ev["payout"]), nonce=_nonce(w, pending, addr),
                             memo=memo)
    elif kind == "resign":
        label, addr = sender(ev["validator"])
        tx = w.resign(label, ev["resign_kind"], nonce=_nonce(w, pending, addr), memo=memo)
    elif kind == "register":
        i = int(ev["validator"][1:])
        al, cl, nl = val_label(i), "dev/val/%d/consensus" % i, "dev/val/%d/node" % i
        addr = w.account(al)
        ck, nk = w.signer.key(cl), w.signer.key(nl)
        w.kid_label[M.key_id(ck)] = cl
        w.kid_label[M.key_id(nk)] = nl
        tx = w.mk(al, M.VALIDATOR_REGISTER, {"name": W.vname(i), "consensus_key": ck, "node_key": nk},
                  nonce=_nonce(w, pending, addr), memo=memo, pops=[(2, ck, cl), (3, nk, nl)])
    else:
        raise ValueError("unknown event kind " + kind)
    pending[tx.sender] = pending.get(tx.sender, 0) + 1
    return tx


def run(spec: dict) -> Built:
    """Run the script (no `pay` events: resolve them first) and collect the facts."""
    w, _signer = _fresh(spec)
    cfg = w.cfg
    seats, bt = cfg.active_validators, cfg.block_time
    events = sorted(enumerate(spec.get("events", [])), key=lambda p: (p[1]["at"], p[0]))
    events = [e for _i, e in events]
    down = [(world_label(d["validator"]), d["from"], d["to"]) for d in spec.get("down", [])]
    produced: List[Tuple[int, int, bytes, int, list]] = []   # height, time, producer, payout, txs
    slot = 1
    while slot * bt <= spec["end"]:
        ts = slot * bt
        producer = w.producer_for(slot)
        if any(w.addr[lab] == producer and lo <= ts < hi for lab, lo, hi in down):
            slot += 1
            continue
        pending: Dict[bytes, int] = {}
        txs = []
        while events and events[0]["at"] <= ts:
            txs.append(_make_tx(w, events.pop(0), pending))
        blk, res = w.block(txs, slot=slot)
        produced.append((blk.header.height, ts, blk.header.producer, res.forger_payout, txs))
        slot += 1
        if len(produced) > CAP_BLOCKS:
            raise ValueError("script runs too long")
    if events:
        raise ValueError("events after the end of the chain: %r" % events[0])
    return _facts(w, spec, produced)


def _facts(w: W.World, spec: dict, produced: list) -> Built:
    cfg = w.cfg
    seats = cfg.active_validators
    shorts = _short_map(w, spec)

    def short(a: bytes) -> str:
        return shorts.get(a, a.hex()[:16])

    validators: Dict[str, MS.ValInfo] = {}
    for a, rec in w.states[-1].validators.items():
        validators[short(a)] = MS.ValInfo(rec.name.decode("ascii"), 1)
    blocks: List[MS.BlockFact] = []
    transfers: List[MS.Transfer] = []
    memos: List[MS.MemoFact] = []
    decls: Dict[str, List[MS.Decl]] = {}
    for height, ts, producer, payout, txs in produced:
        blocks.append(MS.BlockFact(height, ts, short(producer), payout))
        for pos, tx in enumerate(txs):
            who = short(tx.sender)
            if tx.memo:
                memos.append(MS.MemoFact(height, ts, pos, who, tx.memo.decode("ascii")))
            if tx.kind == M.TRANSFER:
                transfers.append(MS.Transfer(height, ts, pos, who, tuple((short(r), amount) for amount, r in tx.body["lines"])))
            elif tx.kind == M.SHARE_DECLARE:
                lst = decls.setdefault(who, [])
                lst.append(MS.Decl(len(lst), height, ts, tx.body["share_bp"], tx.body["days"], short(tx.body["payout"])))
            elif tx.kind == M.VALIDATOR_REGISTER:
                validators[who].registered = height
                validators[who].statuses = [(height, "active")]
            elif tx.kind == M.VALIDATOR_RESIGN:
                kind = tx.body["kind"]
                validators[who].statuses.append((height, ("resigned_temporary", "resigned_permanent", "active")[kind]))
                if kind == 1:
                    validators[who].permanent_resignation = height
    top = len(produced) + 1
    snaps: List[MS.Snap] = []
    orders: Dict[int, List[str]] = {}
    r = 1
    while r == 1 or (r - 1) * seats <= top:
        h = 1 if r == 1 else (r - 1) * seats
        st = w.states[h - 1]
        time = 0 if h == 1 else produced[h - 2][1]
        snaps.append(MS.snapshot_of(_snap_state(w, st, shorts), r, h, time))
        orders[r] = [short(a) for a in st.round.order]
        r += 1
    # the validators registered later are ranked from their registration; registered keeps the height
    chain = MS.Chain(seats, cfg.block_time, validators, blocks, snaps, transfers, decls, memos, orders)
    heights_at = {}
    for t in spec.get("asof", []):
        heights_at[t] = max([1] + [b.height for b in blocks if b.time <= t])
    return Built(chain, w, spec, shorts, heights_at)


# ---- the generator's `pay` events ---------------------------------------------------------------------------------------


def resolve(spec: dict) -> dict:
    """The script with every `pay` event replaced by a transfer of pct percent of the voter's expected share.

    The amounts come from a first run of the script without its `pay` events; the voters' balances differ a little
    in the second run (they hold what they were paid), so a percentage above 100 covers the share with margin."""
    pays = [e for e in spec.get("events", []) if e["kind"] == "pay"]
    if not pays:
        return spec
    first = copy.deepcopy(spec)
    first["events"] = [e for e in spec["events"] if e["kind"] != "pay"]
    built = run(first)
    chain, tip = built.chain, built.chain.tip_height()
    cache: Dict[str, List[dict]] = {}
    out = copy.deepcopy(spec)
    grouped: Dict[Tuple[int, str], dict] = {}
    events = []
    for e in spec["events"]:
        if e["kind"] != "pay":
            events.append(e)
            continue
        if e["validator"] not in cache:
            cache[e["validator"]] = MS.measure(chain, e["validator"], tip)
        ivs = cache[e["validator"]]
        match = [iv for iv in ivs if iv["start_seconds"] == e["interval_start"]]
        if not match:
            raise ValueError("no interval starts at %d for %s" % (e["interval_start"], e["validator"]))
        line = match[0]["voters"].get(e["voter"], {"expected": 0})
        if line["expected"] == 0:
            continue                                  # nothing to pay
        amount = line["expected"] * e["pct"] // 100 + (1 if e["pct"] >= 100 else 0)
        key = (e["at"], e["from"])
        if key not in grouped:
            grouped[key] = {"at": e["at"], "kind": "transfer", "from": e["from"], "outputs": [],
                            "memo": e.get("memo", "")}
            events.append(grouped[key])
        grouped[key]["outputs"].append([e["voter"], amount])
    out["events"] = events
    return out
