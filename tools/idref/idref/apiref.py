"""The reference answers of the node API (docs/spec/api.md), computed from the rules model.

Given a stored chain (`vectors/id/genesis/<name>.json` and `vectors/id/chains/<name>.json`), this module
replays it with the rules model and answers the requests of the relay's routes the way the specification
says: the models of section 2, the errors of section 3, the routes of section 4, the operations of a
transaction (section 5) and the view form of its body (section 6.2). It reads no Rust, runs no process
and opens no socket; the route corpus (`apicorpus.py`) stores its answers and the difftest subject
compares the in-process router with them.

What the chain does not decide is the harness's: the software version, the peers, the pool and the
attestations a node holds are values of `Harness`. The relay of the corpus has no peer, an empty pool and
the attestations the harness names.

Where the specification is silent or contradicts itself, the choice made here is written beside the code
as `SPEC POINT n` and listed in `SPEC_POINTS`.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import address as A
from . import config as CF
from . import enc as E
from . import model as M
from .model import (
    BURN, GENESIS_ISSUE, KEY_ROTATE, MULTISIG_REGISTER, NAME_CLAIM, NAME_REGISTER, ROOT, SECOND_KEY_REGISTER,
    SHARE_DECLARE, TRANSFER, VALIDATOR_REGISTER, VALIDATOR_RESIGN, VALIDATOR_UPDATE, VOTE, ZERO32,
    Config, SigContext,
)

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
VEC_DIR = os.path.join(REPO, "vectors", "id")
SPEC_DIR = os.path.join(REPO, "docs", "spec")

SYMBOL = "ROOT"
DECIMALS = 18
HRP = "tice"
MAX_OPERATIONS = 2000
MAX_LIMIT = 100
MAX_OFFSET = 1_000_000
PAGE_DEFAULT = 100

# The listing of the specification's open points; the corpus README repeats it.
SPEC_POINTS = {
    1: "metadata.operations of /network/options lists all thirteen registered operations, GENESIS_ISSUE included "
       "(the text says 'the operations active at the next height'; the registry says every type is active from height 1)",
    2: "the current round of /round/validators is the round the state is in (the round of the next block); the "
       "example of 4.17 (tip 2, round 2, one produced block, one seat) cannot occur under that reading",
    3: "an /account/all-balances entry holds balance_type, balances and a metadata object, empty: the table lists "
       "metadata without 'optional' (section 1: every other field is always present) and the example leaves it out",
    4: "network/status without a peer: target_index is absent and synced is true",
    5: "a validator without an entry in the round's ranking shows no rank, seated false, weight 0 and 0 voters",
    6: "the voters of /validator/voters are every account whose recorded vote names the validator, validator accounts "
       "included; counts is false for the accounts that were above the supply threshold at the snapshot",
    7: "the configuration's milestone object holds the entry's keys without height",
    8: "a validator identifier that holds both name and address is invalid_request/unknown_field; which key is 'the "
       "second' depends on the order a parser reads the object in, so the corpus compares the refusal and not the field",
    9: "block_identifier of /block is required ({} for the tip): the table lists only include_raw as optional",
}

OPERATION_TYPES = [
    "GENESIS_ISSUE", "SECOND_KEY_REGISTER", "VALIDATOR_REGISTER", "TRANSFER", "VALIDATOR_RESIGN", "BURN", "VOTE",
    "KEY_ROTATE", "VALIDATOR_UPDATE", "MULTISIG_REGISTER", "NAME_REGISTER", "NAME_CLAIM", "SHARE_DECLARE",
    "FEE", "REWARD", "DONATION",
]
# the surcharge key of an operation in milestones.json (config.md); the operations without one have none
ADDON_NAMES = {
    TRANSFER: "transfer", SECOND_KEY_REGISTER: "secondKeyRegister", KEY_ROTATE: "keyRotate",
    MULTISIG_REGISTER: "multiSignature", VOTE: "vote", VALIDATOR_UPDATE: "validatorUpdate",
    VALIDATOR_REGISTER: "validatorRegistration", NAME_REGISTER: "nameRegister", NAME_CLAIM: "nameClaim",
    SHARE_DECLARE: "shareDeclare",
}
STATUS_NAMES = {0: "active", 1: "resigned_temporary", 2: "resigned_permanent"}
RESIGN_KINDS = {0: "temporary", 1: "permanent", 2: "revoke"}
ROTATE_TARGETS = {0: "account", 1: "second"}


# ---- the errors (api.md section 3) -------------------------------------------------------------------


def error_table() -> Dict[str, Tuple[int, int, bool]]:
    """name -> (code, HTTP status, retriable), read from the table of api.md section 3."""
    with open(os.path.join(SPEC_DIR, "api.md"), encoding="utf-8") as f:
        text = f.read()
    start = text.index("## 3. Errors")
    end = text.index("## 4. Routes of the relay")
    rows = re.findall(r"^\| (\d+) \| `(\w+)` \| (\d+) \| (yes|no) \|", text[start:end], re.M)
    return {name: (int(code), int(http), retry == "yes") for code, name, http, retry in rows}


ERRORS = error_table()


class Refused(Exception):
    """A refusal of the API: the error name of the table and the details."""

    def __init__(self, name: str, **details: Any):
        super().__init__(name)
        self.name = name
        self.details = details


def refuse(name: str, **details: Any) -> Refused:
    return Refused(name, **details)


def bad(refusal: str, field_name: str, **more: Any) -> Refused:
    """An `invalid_request` with the stable refusal code and the field it concerns."""
    return Refused("invalid_request", refusal=refusal, field=field_name, **more)


def error_body(error: Refused) -> Tuple[int, dict]:
    code, http, retriable = ERRORS[error.name]
    body: Dict[str, Any] = {"code": code, "message": error.name, "retriable": retriable}
    if error.details:
        body["details"] = dict(error.details)
    return http, body


# ---- the harness: what a node holds besides the chain --------------------------------------------------


@dataclass
class Harness:
    """The values of the relay that are not the chain's: software version, peers, attestations."""

    software_version: str = "0.2.1"
    attestations: Dict[bytes, Tuple[int, str]] = field(default_factory=dict)  # validator account -> (round, version)

    def to_json(self) -> dict:
        return {
            "software_version": self.software_version,
            "peers": [],
            "pool": [],
            "attestations": [
                {"validator": a.hex(), "round": r, "software_version": v}
                for a, (r, v) in sorted(self.attestations.items())
            ],
        }


# ---- the chain ----------------------------------------------------------------------------------------


@dataclass
class Snapshot:
    """The ranking of a round (votes.md), taken from the state as the last block of the round before left it."""

    round: int
    entries: Dict[bytes, dict]  # validator account -> {rank, seated, weight, voters}
    over: List[bytes]  # accounts above the supply threshold at the snapshot


def voters_by_name(accounts: Dict[bytes, Any], eligible: Callable[[bytes], bool], over: Sequence[bytes]) -> Dict[bytes, int]:
    """How many accounts vote for each validator name at a snapshot.  A voter counts for a validator when its
    share toward it is above 0 (indexer.md 6.4): a balance too small to give an entry even one base unit names the
    validator and does not count.  Accounts above the supply threshold and validator accounts that are not
    resigned carry no weight and do not count."""
    counts: Dict[bytes, int] = {}
    for a, acct in accounts.items():
        if not acct.vote or not eligible(a) or a in over:
            continue
        given: Dict[bytes, int] = {}
        for (n, _bp), share in zip(acct.vote, M.split_shares(acct.root(), [bp for _, bp in acct.vote])):
            given[n] = given.get(n, 0) + share
        for n, share in given.items():
            if share > 0:
                counts[n] = counts.get(n, 0) + 1
    return counts


class SnapshotModel(M.ChainModel):
    """The chain model that keeps the ranking of every round it starts."""

    def __init__(self, cfg: Config):
        super().__init__(cfg)
        self.snapshots: Dict[int, Snapshot] = {}

    def start_round(self, st: M.State, number: int, parent=None) -> None:
        weights = self.vote_weights(st)
        threshold = M.mul_div(M.supply_now(st), self.cfg.supply_threshold_bp, 10_000)
        ranked = sorted((a for a, v in st.validators.items() if v.status == 0),
                        key=lambda a: (-weights.get(a, 0), a))

        def eligible(addr: bytes) -> bool:
            v = st.validators.get(addr)
            return v is None or v.status == 2

        over = sorted(a for a, acct in st.accounts.items() if acct.vote and eligible(a) and acct.root() > threshold)
        counts = voters_by_name(st.accounts, eligible, over)
        entries = {}
        for index, addr in enumerate(ranked):
            name = st.validators[addr].name
            voters = counts.get(name, 0)
            entries[addr] = {"rank": index + 1, "seated": index < self.cfg.active_validators,
                             "weight": weights.get(addr, 0), "voters": voters}
        self.snapshots[number] = Snapshot(number, entries, over)
        super().start_round(st, number, parent)


@dataclass
class TxRec:
    tx: M.Tx
    frame: bytes
    id: bytes


@dataclass
class BlockRec:
    height: int
    raw: bytes
    header: M.Header
    id: bytes
    txs: List[TxRec]
    burned: int
    donations: List[Tuple[bytes, int]]
    payout: int


@dataclass
class World:
    name: str
    cfg: Config
    network_name: str
    epoch: int
    ceremony: bytes
    genesis_hash: bytes
    blocks: List[BlockRec]
    state: M.State
    model: SnapshotModel
    states: List[M.State]  # the state after each block, by height - 1

    @property
    def tip(self) -> BlockRec:
        return self.blocks[-1]

    def snapshot(self) -> Snapshot:
        return self.model.snapshots[self.state.round.number]

    @cached_property
    def need_vote_attestation(self) -> set[bytes]:
        """Active seats without production credit at this fixed tip (operations.md section 7.7)."""
        st = self.state
        seats = set(st.round.seated)
        # By height, the last block of a round already opened the next one in the state.
        # By slot, plan the next round on a copy without changing the replay's snapshots.
        if self.cfg.rounds_by_slot:
            planned = st.copy()
            M.ChainModel(self.cfg).start_round(planned, st.round.number + 1, (st.height, st.round.number))
            seats.update(planned.round.seated)
        need = {a for a in seats if st.validators[a].status == 0}
        current = round_of(self, self.tip.height)
        for block in self.blocks[-3 * self.cfg.active_validators:]:
            if block.height == 1 or not 0 <= current - round_of(self, block.height) < 3:
                continue
            # The key that signed the block is in the state after it by slot, before it by height.
            at = self.states[block.height - (1 if self.cfg.rounds_by_slot else 2)]
            account = block.header.producer
            if at.validators[account].consensus == st.validators[account].consensus:
                need.discard(account)
        return need


def config_from_dict(c: dict) -> Config:
    """The milestone values of a genesis file as a Config."""
    return Config(
        chain_id=c["chain_id"], active_validators=c["active_validators"], block_time=c["block_time"],
        max_transactions=c["max_transactions"], max_payload=c["max_payload"], max_tx_bytes=c["max_tx_bytes"],
        reward_tiers=tuple(int(x) for x in c["reward_tiers"]), reward_secondary=int(c["reward_secondary"]),
        donations=[(bytes.fromhex(a), bp) for a, bp in c["donations"]], fee_basis_points=c["fee_basis_points"],
        burn_minimum=int(c["burn_minimum"]), vote_min_entries=c["vote_min_entries"],
        vote_max_entries=c["vote_max_entries"], vote_max_bp=c["vote_max_bp"],
        vote_max_content=c["vote_max_content"], supply_threshold_bp=c["supply_threshold_bp"],
        multisig_max_keys=c["multisig_max_keys"], min_fee=int(c["min_fee"]),
        witness_allowance=c["witness_allowance"],
        addon_bytes={tuple(int(x) for x in k.split(",")): v for k, v in c["addon_bytes"].items()},
        revoke_delay=c["revoke_delay"], reserved_names=frozenset(c["reserved_names"]),
        banned_roots=tuple(c["banned_roots"]), genesis_supply=int(c["genesis_supply"]),
        rounds_by_slot=bool(c.get("rounds_by_slot", False)), fields_from=bool(c.get("fields_from", False)),
        rules_from=bool(c.get("rules_from", False)), stall_alert_rounds=c.get("stall_alert_rounds", 4),
        stall_pause_rounds=c.get("stall_pause_rounds", 24),
        election_check_rounds=c.get("election_check_rounds", 24))


def config_to_dict(c: Config) -> dict:
    """The inverse of `config_from_dict`: the milestone values of a genesis file.  `rounds_by_slot` is
    written only when it is true, so the files of the chains by height keep their bytes."""
    out = {
        "chain_id": c.chain_id, "active_validators": c.active_validators, "block_time": c.block_time,
        "max_transactions": c.max_transactions, "max_payload": c.max_payload, "max_tx_bytes": c.max_tx_bytes,
        "reward_tiers": [str(x) for x in c.reward_tiers], "reward_secondary": str(c.reward_secondary),
        "donations": [[a.hex(), bp] for a, bp in c.donations], "fee_basis_points": c.fee_basis_points,
        "burn_minimum": str(c.burn_minimum), "vote_min_entries": c.vote_min_entries,
        "vote_max_entries": c.vote_max_entries, "vote_max_bp": c.vote_max_bp,
        "vote_max_content": c.vote_max_content, "supply_threshold_bp": c.supply_threshold_bp,
        "multisig_max_keys": c.multisig_max_keys, "min_fee": str(c.min_fee),
        "witness_allowance": c.witness_allowance,
        "addon_bytes": {"%d,%d" % k: v for k, v in sorted(c.addon_bytes.items())},
        "revoke_delay": c.revoke_delay, "reserved_names": sorted(c.reserved_names),
        "banned_roots": list(c.banned_roots), "genesis_supply": str(c.genesis_supply),
    }
    if c.rounds_by_slot:
        out["rounds_by_slot"] = True
    if c.fields_from:   # the finality keys are written only when set, so the files of the other chains keep their bytes
        out["fields_from"] = True
    if c.rules_from:
        out["rules_from"] = True
        out["stall_alert_rounds"] = c.stall_alert_rounds
        out["stall_pause_rounds"] = c.stall_pause_rounds
        if c.election_check_rounds != 24:   # written only when it is not the value of an absent key
            out["election_check_rounds"] = c.election_check_rounds
    return out


def load_world(name: str, vec_dir: str = VEC_DIR) -> World:
    """Replay `genesis/<name>.json` and `chains/<name>.json` with the rules model."""
    with open(os.path.join(vec_dir, "genesis", name + ".json"), encoding="ascii") as f:
        g = json.load(f)
    with open(os.path.join(vec_dir, "chains", name + ".json"), encoding="ascii") as f:
        c = json.load(f)
    cfg = config_from_dict(g["config"])
    model = SnapshotModel(cfg)
    ceremony = bytes.fromhex(g["ceremony_id"])
    raw = bytes.fromhex(g["block"])
    frames = E.decode_block(raw)["frames"]
    txs = [M.decode_t(fr) for fr in frames]
    st, block = model.apply_genesis(txs, ceremony)
    gsc = SigContext(cfg.chain_id, ceremony)
    if block.encode(gsc) != raw:
        raise ValueError("the genesis block does not re-encode to the stored bytes")
    genesis_id = block.header.block_id()
    sc = SigContext(cfg.chain_id, genesis_id)
    recs = [BlockRec(1, raw, block.header, genesis_id, [TxRec(t, fr, M.txid_of(M.encode_u(t, gsc)))
                                                       for t, fr in zip(txs, frames)], 0, [], 0)]
    states = [st]
    for hx in c["blocks"]:
        raw_b = bytes.fromhex(hx)
        d = E.decode_block(raw_b)
        header = M.decode_header(d["header_bytes"])
        blk = M.Block(header, M.block_witness(d["signature"]), [M.decode_t(fr) for fr in d["frames"]])
        if blk.encode(sc) != raw_b:
            raise ValueError("block %d does not re-encode to the stored bytes" % header.height)
        st, res = model.apply_block(st, blk)
        recs.append(BlockRec(header.height, raw_b, header, res.block_id,
                             [TxRec(t, fr, i) for t, fr, i in zip(blk.txs, d["frames"], res.txids)],
                             res.burned_fees, sorted(res.donations), res.forger_payout))
        states.append(st)
    return World(name, cfg, g["network_name"], g["epoch"], ceremony, genesis_id, recs, st, model, states)


# ---- text forms ---------------------------------------------------------------------------------------


def addr_text(addr: bytes) -> str:
    return A.address_text(addr, HRP)


def hexs(b: bytes) -> str:
    return b.hex()


def currency(asset: bytes = ROOT) -> dict:
    return {"symbol": SYMBOL, "decimals": DECIMALS, "metadata": {"asset_id": hexs(asset)}}


def amount(value: int, asset: bytes = ROOT) -> dict:
    return {"value": str(value), "currency": currency(asset)}


def network_identifier(w: World) -> dict:
    return {"blockchain": "iceroot", "network": w.network_name}


def block_identifier(b: BlockRec) -> dict:
    return {"index": b.height, "hash": hexs(b.id)}


def millis(w: World, seconds: int) -> int:
    """A protocol timestamp (seconds since the network epoch) in milliseconds since 1970."""
    return (w.epoch + seconds) * 1000


def stamp(w: World) -> dict:
    return {"block_identifier": block_identifier(w.tip), "timestamp": millis(w, w.tip.header.timestamp)}


def round_of(w: World, height: int) -> int:
    """The round of the block at `height` (api.md section 2).  By height a function of the height; by slot
    the round the state is in after the block, which is the round of the block's slot."""
    if w.cfg.rounds_by_slot:
        return w.states[height - 1].round.number
    return (height - 1) // w.cfg.active_validators + 1


def opening_height(w: World, number: int) -> int:
    """By slot, the height of the block that opened round `number`: the first block in it (round 1 is
    opened by the genesis block)."""
    return next(i + 1 for i, s in enumerate(w.states) if s.round.number == number)


def name_text(name: bytes) -> str:
    return name.decode("ascii")


# ---- the operations of a transaction (section 5) and the view form (section 6.2) --------------------------


def view_body(tx: M.Tx) -> dict:
    k, b = tx.kind, tx.body
    key = lambda raw: hexs(M.key_id(raw))  # noqa: E731
    if k == GENESIS_ISSUE:
        return {"asset_id": hexs(b["asset"]),
                "records": [{"recipient": addr_text(r), "amount": str(a)} for r, a in b["lines"]]}
    if k == TRANSFER:
        return {"asset_id": hexs(b["asset"]),
                "outputs": [{"amount": str(a), "recipient": addr_text(r)} for a, r in b["lines"]]}
    if k == BURN:
        return {"asset_id": hexs(b["asset"]), "amount": str(b["amount"])}
    if k == VOTE:
        return {"votes": [{"validator": name_text(n), "basis_points": bp} for n, bp in b["entries"]]}
    if k == VALIDATOR_REGISTER:
        r1, r2 = b.get("roles", (M.ROLE_CONSENSUS, M.ROLE_NODE))
        return {"name": name_text(b["name"]),
                "keys": [{"role": r1, "scheme": 2, "key_id": key(b["consensus_key"])},
                         {"role": r2, "scheme": 2, "key_id": key(b["node_key"])}]}
    if k == VALIDATOR_RESIGN:
        return {"kind": RESIGN_KINDS[b["kind"]]}
    if k == SECOND_KEY_REGISTER:
        return {"scheme": 2, "key_id": key(b["key"])}
    if k == KEY_ROTATE:
        return {"target": ROTATE_TARGETS[b["target"]], "scheme": 2, "key_id": key(b["key"])}
    if k == VALIDATOR_UPDATE:
        return {"role": b["role"], "scheme": 2, "key_id": key(b["key"])}
    if k == MULTISIG_REGISTER:
        return {"threshold": b["threshold"], "members": [{"scheme": 2, "key_id": key(x)} for x in b["keys"]]}
    if k == NAME_REGISTER:
        return {"name": name_text(b["name"])}
    if k == NAME_CLAIM:
        return {"name": name_text(b["name"]), "holder": addr_text(b["holder"]), "holder_nonce": str(b["holder_nonce"]),
                "expiry": b["expiry"],
                "authorization": [{"member": e.member, "scheme": 2, "signature_length": len(e.sig)}
                                  for e in b["authorization"]]}
    if k == SHARE_DECLARE:
        return {"share_basis_points": b["share_bp"], "interval_days": b["days"], "payout": addr_text(b["payout"])}
    raise ValueError("no view form for %r" % (k,))


def view_witness(tx: M.Tx) -> List[dict]:
    out = []
    for e in tx.witness:
        entry = {"member": e.member, "scheme": 2, "signature_length": len(e.sig)}
        if e.key is not None:
            entry["key_id"] = hexs(M.key_id(e.key))
        out.append(entry)
    return out


def operations_of(tx: M.Tx, status: bool = True) -> List[dict]:
    """Section 5: the fee, then the body's operations."""
    ops: List[dict] = []

    def add(kind: str, account: bytes, amt: Optional[dict] = None, related: Optional[int] = None) -> int:
        op: Dict[str, Any] = {"operation_identifier": {"index": len(ops)}}
        if related is not None:
            op["related_operations"] = [{"index": related}]
        op["type"] = kind
        if status:
            op["status"] = "SUCCESS"
        op["account"] = {"address": addr_text(account)}
        if amt is not None:
            op["amount"] = amt
        ops.append(op)
        return len(ops) - 1

    k, b = tx.kind, tx.body
    if tx.fee > 0:
        add("FEE", tx.sender, amount(-tx.fee))
    if k == GENESIS_ISSUE:
        for rec, amt in b["lines"]:
            add("GENESIS_ISSUE", rec, amount(amt, b["asset"]))
    elif k == TRANSFER:
        for amt, rec in b["lines"]:
            debit = add("TRANSFER", tx.sender, amount(-amt, b["asset"]))
            add("TRANSFER", rec, amount(amt, b["asset"]), related=debit)
    elif k == BURN:
        add("BURN", tx.sender, amount(-b["amount"], b["asset"]))
    else:
        add(M.TYPE_NAMES[k], tx.sender)
    return ops


def render_tx(w: World, blk: BlockRec, position: int, include_raw: bool) -> dict:
    rec = blk.txs[position]
    tx = rec.tx
    meta: Dict[str, Any] = {
        "kind": "transaction", "position": position, "format": tx.fmt, "type_group": tx.group, "type": tx.typ,
        "type_name": M.TYPE_NAMES[tx.kind], "nonce": str(tx.nonce), "sender": addr_text(tx.sender),
        "fee": str(tx.fee), "memo": tx.memo.decode("utf-8"), "size": len(rec.frame), "body": view_body(tx),
        "witness": view_witness(tx), "confirmations": w.tip.height - blk.height + 1,
    }
    if include_raw:
        meta["raw"] = hexs(rec.frame)
    return {"transaction_identifier": {"hash": hexs(rec.id)}, "operations": operations_of(tx), "metadata": meta}


def block_level(w: World, blk: BlockRec) -> Optional[dict]:
    """Section 5, item 3: the block's credits as one more transaction, when there are any."""
    ops: List[dict] = []
    for addr, amt in blk.donations:
        ops.append({"operation_identifier": {"index": len(ops)}, "type": "DONATION", "status": "SUCCESS",
                    "account": {"address": addr_text(addr)}, "amount": amount(amt)})
    if blk.payout > 0:
        ops.append({"operation_identifier": {"index": len(ops)}, "type": "REWARD", "status": "SUCCESS",
                    "account": {"address": addr_text(blk.header.producer)}, "amount": amount(blk.payout)})
    if not ops:
        return None
    return {"transaction_identifier": {"hash": hexs(blk.id)}, "operations": ops,
            "metadata": {"kind": "block", "position": len(blk.txs)}}


def render_block(w: World, blk: BlockRec, include_raw: bool) -> dict:
    h = blk.header
    parent = w.blocks[max(blk.height - 2, 0)]
    shown: List[dict] = []
    left: List[dict] = []
    items = [(render_tx(w, blk, i, include_raw), len(operations_of(blk.txs[i].tx)))
             for i in range(len(blk.txs))]
    credits = block_level(w, blk)
    if credits is not None:
        items.append((credits, len(credits["operations"])))
    count = 0
    full = False
    for item, n in items:
        if not full and count + n <= MAX_OPERATIONS:
            shown.append(item)
            count += n
        else:
            full = True
            left.append({"hash": item["transaction_identifier"]["hash"]})
    out: Dict[str, Any] = {"block": {
        "block_identifier": block_identifier(blk), "parent_block_identifier": block_identifier(parent),
        "timestamp": millis(w, h.timestamp), "transactions": shown,
        "metadata": {
            "header_version": h.version, "timestamp_seconds": h.timestamp, "previous_block": hexs(h.previous),
            "number_of_transactions": h.number_of_transactions, "total_fee": str(h.total_fee),
            "reward": str(h.reward), "burned_fees": str(blk.burned), "forger_payout": str(blk.payout),
            "payload_length": h.payload_length, "payload_root": hexs(h.payload_root),
            "witness_root": hexs(h.witness_root), "economics_hash": hexs(h.economics_hash),
            "producer": addr_text(h.producer), "round": round_of(w, blk.height),
            "confirmations": w.tip.height - blk.height + 1, "size": len(blk.raw),
        }}}
    if left:
        out["other_transactions"] = left
    return out


# ---- the configuration (config.md) ----------------------------------------------------------------------


def milestone_entry(cfg: Config) -> dict:
    """The one milestone entry (height 1) that holds the values of `cfg`, in the spelling of milestones.json."""
    addon = {}
    for kind, name in ADDON_NAMES.items():
        if kind in cfg.addon_bytes:
            addon[name] = cfg.addon_bytes[kind]
    return {
        "height": 1,
        "block.headerVersions": [1], "transaction.formats": [1],
        "activeValidators": cfg.active_validators, "blockTime": cfg.block_time,
        "feeBasisPoints": cfg.fee_basis_points, "block.maxTransactions": cfg.max_transactions,
        "block.maxPayload": cfg.max_payload, "block.maxTransactionBytes": cfg.max_tx_bytes,
        "validator.revokeDelay": cfg.revoke_delay, "names.listVersion": 1,
        "vote": {"minEntries": cfg.vote_min_entries, "maxEntries": cfg.vote_max_entries,
                 "maxBasisPointsPerValidator": cfg.vote_max_bp, "maxContentBytes": cfg.vote_max_content},
        "dynamicFees.minFee": str(cfg.min_fee),
        "dynamicFees.witnessAllowance": {"ml-dsa-65": cfg.witness_allowance},
        "dynamicFees.addonBytes": addon,
        "burn.minimumAmount": str(cfg.burn_minimum),
        "reward.tiers": [str(t) for t in cfg.reward_tiers], "reward.secondary": str(cfg.reward_secondary),
        "voteWeight.supplyThresholdBasisPoints": cfg.supply_threshold_bp, "multisig.maxKeys": cfg.multisig_max_keys,
        "donations": [{"address": addr_text(a), "basisPoints": bp} for a, bp in cfg.donations],
        **({"finality.roundsBySlot": True} if cfg.rounds_by_slot else {}),
        **({"finality.fieldsFrom": True} if cfg.fields_from else {}),
        **({"finality.rulesFrom": True, "finality.stallAlertRounds": cfg.stall_alert_rounds,
            "finality.stallPauseRounds": cfg.stall_pause_rounds} if cfg.rules_from else {}),
        # the cadence of the election check only when it is not the value of an absent key (24)
        **({"finality.electionCheckRounds": cfg.election_check_rounds}
           if cfg.rules_from and cfg.election_check_rounds != 24 else {}),
    }


# ---- the request: fields, paging, identifiers ----------------------------------------------------------

NET = "network_identifier"
# route -> (fields it may carry, fields it must carry), from the tables of section 4
ROUTE_FIELDS: Dict[str, Tuple[List[str], List[str]]] = {
    "/network/list": (["metadata"], []),
    "/network/status": ([NET, "metadata"], [NET]),
    "/network/options": ([NET, "metadata"], [NET]),
    "/network/configuration": ([NET], [NET]),
    "/network/fees": ([NET, "estimates"], [NET]),
    "/block": ([NET, "block_identifier", "include_raw"], [NET, "block_identifier"]),
    "/block/transaction": ([NET, "block_identifier", "transaction_identifier", "include_raw"],
                           [NET, "block_identifier", "transaction_identifier"]),
    "/mempool": ([NET, "offset", "limit"], [NET]),
    "/mempool/transaction": ([NET, "transaction_identifier", "include_raw"], [NET, "transaction_identifier"]),
    "/account/balance": ([NET, "account_identifier", "block_identifier", "currencies"], [NET, "account_identifier"]),
    "/account/all-balances": ([NET, "account_identifier", "block_identifier", "currencies"],
                              [NET, "account_identifier"]),
    "/account/details": ([NET, "account_identifier", "include_keys"], [NET, "account_identifier"]),
    "/validator/list": ([NET, "status", "offset", "limit", "include_keys"], [NET]),
    "/validator": ([NET, "validator_identifier", "include_keys"], [NET, "validator_identifier"]),
    "/validator/voters": ([NET, "validator_identifier", "offset", "limit"], [NET, "validator_identifier"]),
    "/round/validators": ([NET, "round"], [NET]),
    "/finality/stall": ([NET], [NET]),
    "/finality/validator": ([NET, "validator_identifier"], [NET, "validator_identifier"]),
    "/finality/evidence": ([NET, "validator_identifier", "offset", "limit"], [NET, "validator_identifier"]),
    "/finality/election": ([NET, "offset", "limit"], [NET]),
    "/finality/configuration": ([NET], [NET]),
    "/finality/proof": ([NET, "block_identifier", "trusted_block_identifier", "successor"],
                        [NET, "block_identifier", "trusted_block_identifier"]),
    "/name": ([NET, "name"], [NET, "name"]),
    "/asset/list": ([NET, "offset", "limit"], [NET]),
    "/asset": ([NET, "asset_id"], [NET, "asset_id"]),
}


def check_shape(path: str, req: dict) -> None:
    allowed, required = ROUTE_FIELDS[path]
    for key in req:
        if key not in allowed:
            raise bad("unknown_field", key)
    for key in required:
        if key not in req:
            raise bad("missing_field", key)


def check_network(w: World, req: dict) -> None:
    if NET in req and req[NET] != network_identifier(w):
        raise refuse("network_mismatch")


def paging(req: dict) -> Tuple[int, int]:
    offset = req.get("offset", 0)
    limit = req.get("limit", PAGE_DEFAULT)
    if not 0 <= offset <= MAX_OFFSET:
        raise bad("bad_number", "offset")
    if not 1 <= limit <= MAX_LIMIT:
        raise bad("bad_number", "limit")
    return offset, limit


def page_of(items: list, req: dict) -> Tuple[list, dict]:
    offset, limit = paging(req)
    shown = items[offset:offset + limit]
    out: Dict[str, Any] = {"total_count": len(items)}
    if offset + len(shown) < len(items):
        out["next_offset"] = offset + len(shown)
    return shown, out


def account_of(w: World, ident: dict, field_name: str = "account_identifier") -> bytes:
    if "sub_account" in ident:
        raise refuse("sub_account_unknown")
    text = ident["address"]
    try:
        return A.parse_address_text(text, HRP)
    except A.AddressError as e:
        raise bad(e.code, field_name + ".address") from None


def find_block(w: World, ident: dict, field_name: str = "block_identifier") -> BlockRec:
    """A partial block identifier on the canonical chain; the tip when it names neither field."""
    index = ident.get("index")
    hash_text = ident.get("hash")
    by_index = None
    if index is not None:
        if not isinstance(index, int) or isinstance(index, bool) or index < 1 or index > w.tip.height:
            by_index = False
        else:
            by_index = w.blocks[index - 1]
    by_hash = None
    if hash_text is not None:
        h = bytes.fromhex(hash_text)
        by_hash = next((b for b in w.blocks if b.id == h), False)
    if by_index is False or by_hash is False:
        raise refuse("block_not_found")
    if by_index is not None and by_hash is not None and by_index is not by_hash:
        raise refuse("block_identifier_conflict")
    return by_index or by_hash or w.tip


def validator_shape(w: World, ident: dict) -> None:
    """The shape of a `{name}` or `{address}` identifier, judged before any lookup: exactly one of the
    two, and an address that reads as one. A route that judges the identifier before its page calls
    this first and `validator_of` after the page."""
    if "name" in ident and "address" in ident:
        raise Refused("invalid_request", refusal="unknown_field")  # SPEC POINT 8
    if "address" in ident:
        account_of(w, ident, "validator_identifier")
    elif "name" not in ident:
        raise bad("missing_field", "validator_identifier.name")


def validator_of(w: World, ident: dict) -> bytes:
    """The validator account named by `{name}` or `{address}`."""
    if "name" in ident and "address" in ident:
        raise Refused("invalid_request", refusal="unknown_field")  # SPEC POINT 8
    if "name" in ident:
        rec = w.state.names.get(ident["name"].encode("ascii"))
        if rec is None or rec.holder not in w.state.validators:
            raise refuse("validator_not_found")
        return rec.holder
    if "address" in ident:
        addr = account_of(w, ident, "validator_identifier")
        if addr not in w.state.validators:
            raise refuse("validator_not_found")
        return addr
    raise bad("missing_field", "validator_identifier.name")


# ---- the routes -----------------------------------------------------------------------------------------


def balances_of(acct: Optional[M.Account], req: dict) -> List[dict]:
    held = acct.balances if acct is not None else {}
    currencies = req.get("currencies")
    if currencies is None:
        out = [amount(held.get(ROOT, 0))]
        out += [amount(v, a) for a, v in sorted(held.items()) if a != ROOT and v > 0]
        return out
    out = []
    for cur in currencies:
        asset_id = bytes.fromhex(cur["metadata"]["asset_id"])
        if asset_id != ROOT:
            raise refuse("currency_unknown")
        if cur.get("symbol") != SYMBOL or cur.get("decimals") != DECIMALS:
            raise refuse("currency_mismatch")
        out.append(amount(held.get(asset_id, 0), asset_id))
    return out


def tip_only(w: World, req: dict) -> None:
    if "block_identifier" in req:
        blk = find_block(w, req["block_identifier"])
        if blk is not w.tip:
            raise refuse("historical_lookup_unsupported")


def auth_view(w: World, acct: Optional[M.Account], include_keys: bool) -> dict:
    auth = acct.auth if acct is not None else None
    key = lambda kid: w.state.key_bytes[kid]  # noqa: E731
    if auth is None:
        return {"state": "none"}
    if auth[0] == "key":
        out = {"state": "key", "key_id": hexs(auth[1])}
        if include_keys:
            out["key"] = hexs(key(auth[1]))
        return out
    if auth[0] == "key2":
        out = {"state": "key_and_second", "key_id": hexs(auth[1]), "second_key_id": hexs(auth[2])}
        if include_keys:
            out["key"], out["second_key"] = hexs(key(auth[1])), hexs(key(auth[2]))
        return out
    members = []
    for i, kid in enumerate(auth[2]):
        m = {"member": i, "key_id": hexs(kid)}
        if include_keys:
            m["public_key"] = hexs(key(kid))
        members.append(m)
    return {"state": "multisig", "threshold": auth[1], "members": members}


def validator_view(w: World, h: Harness, addr: bytes, include_keys: bool) -> dict:
    v = w.state.validators[addr]
    snap = w.snapshot()
    keys = w.state.key_bytes

    def key_obj(kid: bytes, since: int, extra: Optional[dict] = None) -> dict:
        o = {"key_id": hexs(kid), "since_height": since}
        if extra:
            o.update(extra)
        if include_keys:
            o["public_key"] = hexs(keys[kid])
        return o

    out: Dict[str, Any] = {
        "name": name_text(v.name), "address": addr_text(addr), "status": STATUS_NAMES[v.status],
        "registration_height": v.registered,
        "keys": {"consensus": key_obj(*v.consensus), "node": key_obj(*v.node)},
    }
    if v.pending is not None:
        out["keys"]["pending_consensus"] = key_obj(v.pending[0], v.pending[1], {"active_from_round": v.pending[2]})
    if v.terms is not None:
        out["terms"] = {"share_basis_points": v.terms[0], "interval_days": v.terms[1],
                        "payout_address": addr_text(v.terms[2]), "change_height": v.terms[3]}
    e = snap.entries.get(addr)
    if e is not None:
        out["ranking"] = {"round": snap.round, "rank": e["rank"], "seated": e["seated"],
                          "vote_weight": str(e["weight"]), "voters": e["voters"]}
    else:
        out["ranking"] = {"round": snap.round, "seated": False, "vote_weight": "0", "voters": 0}
    out["ranking"]["within_cutoff"] = out["ranking"]["seated"]
    entry = h.attestations.get(addr)
    retained = entry is not None and w.state.round.number <= entry[0] + 5
    out["vote_offline"] = addr in w.need_vote_attestation and not retained
    if entry is not None and 0 <= w.state.round.number - entry[0] <= 1:
        r, version = entry
        # The harness holds the complete version text signed in the v2 object.
        triple = r"[0-9]+\.[0-9]+\.[0-9]+"
        label = rf"v?{triple}(?:-[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?"
        pair = re.fullmatch(rf"({triple})\+hw\.({label})", version) if len(version) <= 32 else None
        if pair:
            out["attestation"] = {"round": r, "software_version": pair[1], "release": pair[2]}
        else:
            out["attestation"] = {"round": r, "software_version": version}
    return out


def asset_view(w: World) -> dict:
    s = w.state.supply[ROOT]
    return {"currency": currency(),
            "counters": {k: str(s[k]) for k in ("issued", "burned", "migrated_out", "hosted")},
            "supply": str(s["issued"] - s["burned"] - s["migrated_out"]),
            "root": {k: str(s[k]) for k in ("block_rewards", "burned_fees", "donations")}}


def fee_floor_units(w: World, operation: str, size: int, signatures: int) -> int:
    """fees.md: the surcharge plus half the size beyond the allowance, rounded up; none for a ROOT BURN
    or a VALIDATOR_RESIGN."""
    if operation in ("BURN", "VALIDATOR_RESIGN"):
        return 0
    kind = next(k for k, n in M.TYPE_NAMES.items() if n == operation)
    beyond = max(size - w.cfg.witness_allowance * signatures, 0)
    return w.cfg.addon_bytes.get(kind, 0) + (beyond + 1) // 2


def answer(w: World, h: Harness, path: str, req: dict) -> Tuple[int, dict]:
    """The reference answer of `POST /api` + path with the JSON object `req`: (HTTP status, body)."""
    try:
        body = route(w, h, path, req)
        return 200, body
    except Refused as error:
        return error_body(error)


def route(w: World, h: Harness, path: str, req: dict) -> dict:
    if path not in ROUTE_FIELDS:
        raise refuse("route_not_found")
    check_shape(path, req)
    check_network(w, req)
    st = w.state
    include_keys = req.get("include_keys", False)
    if path == "/network/list":
        return {"network_identifiers": [network_identifier(w)]}
    if path == "/network/status":
        tip = w.tip
        sync = {"current_index": tip.height, "stage": "idle", "synced": True}  # SPEC POINT 4
        return {"current_block_identifier": block_identifier(tip),
                "current_block_timestamp": millis(w, tip.header.timestamp),
                "genesis_block_identifier": block_identifier(w.blocks[0]), "sync_status": sync,
                "metadata": {"chain_id": w.cfg.chain_id, "protocol_version": 1,
                             "software_version": h.software_version, "round": round_of(w, tip.height),
                             "seats": w.cfg.active_validators}}
    if path == "/network/options":
        errors = [{"code": c, "message": n, "retriable": r} for n, (c, _, r) in sorted(ERRORS.items(), key=lambda kv: kv[1][0])]
        ops = sorted(M.NETWORK_TYPE_NAMES.items())  # SPEC POINT 1
        return {"version": {"api_version": "2", "node_version": h.software_version},
                "allow": {"operation_statuses": [{"status": "SUCCESS", "successful": True}],
                          "operation_types": OPERATION_TYPES, "errors": errors, "historical_balance_lookup": False,
                          "call_methods": [], "balance_exemptions": [], "mempool_coins": False,
                          "block_hash_case": "lower_case", "transaction_hash_case": "lower_case"},
                "metadata": {"transaction_formats": [1], "header_versions": [1],
                             "operations": [{"type_group": g, "type": t, "type_name": n} for (g, t), n in ops]}}
    if path == "/network/configuration":
        entry = milestone_entry(w.cfg)
        CF.check_entry(entry, HRP)  # the entry is one the loader accepts
        values = {k: v for k, v in entry.items() if k != "height"}  # SPEC POINT 7
        return {"chain_id": w.cfg.chain_id, "network": w.network_name, "hrp": HRP,
                "epoch": time_text(w.epoch), "epoch_unix": w.epoch, "genesis_hash": hexs(w.genesis_hash),
                "ceremony_id": hexs(w.ceremony), "token": {"symbol": SYMBOL, "decimals": DECIMALS},
                "crypto": {"signature_scheme": "ml-dsa-65", "scheme_id": 2, "public_key_bytes": 1952,
                           "signature_bytes": 3309, "address_bytes": 32},
                "milestones": [{"height": 1, "fingerprint": hexs(CF.fingerprint(entry, HRP))}],
                "milestone": values}
    if path == "/network/fees":
        c = w.cfg
        fees = {"min_fee": str(c.min_fee), "witness_allowance": {"ml-dsa-65": c.witness_allowance},
                "fee_basis_points": c.fee_basis_points, "burn_minimum": str(c.burn_minimum),
                "add_on_bytes": {M.TYPE_NAMES[k]: c.addon_bytes.get(k, 0) for k in sorted(M.NETWORK_TYPE_NAMES)}}
        out = dict(stamp(w))
        out["fees"] = fees
        if "estimates" in req:
            ests = req["estimates"]
            if len(ests) > 20:
                raise bad("bad_number", "estimates")
            rows = []
            for i, e in enumerate(ests):
                if e["operation"] not in M.NETWORK_TYPE_NAMES.values():
                    raise bad("unknown_type", "estimates[%d].operation" % i)
                if e["size"] > c.max_tx_bytes:
                    raise bad("tx_too_large", "estimates[%d].size" % i)
                units = fee_floor_units(w, e["operation"], e["size"], e["signatures"])
                rows.append({"operation": e["operation"], "size": e["size"], "signatures": e["signatures"],
                             "fee_units": units, "fee": str(units * c.min_fee)})
            out["estimates"] = rows
        return out
    if path == "/block":
        blk = find_block(w, req.get("block_identifier", {}))
        return render_block(w, blk, req.get("include_raw", False))
    if path == "/block/transaction":
        ident = req["block_identifier"]
        if "index" not in ident or "hash" not in ident:
            raise bad("missing_field", "block_identifier")
        blk = find_block(w, ident)
        want = bytes.fromhex(req["transaction_identifier"]["hash"])
        if want == blk.id:
            credits = block_level(w, blk)
            if credits is None:
                raise refuse("transaction_not_found")
            return {"transaction": credits}
        for i, rec in enumerate(blk.txs):
            if rec.id == want:
                return {"transaction": render_tx(w, blk, i, req.get("include_raw", False))}
        raise refuse("transaction_not_found")
    if path == "/mempool":
        shown, paging_fields = page_of([], req)
        return {"transaction_identifiers": shown, **paging_fields}
    if path == "/mempool/transaction":
        raise refuse("transaction_not_found")
    if path in ("/account/balance", "/account/all-balances", "/account/details"):
        addr = account_of(w, req["account_identifier"])
        acct = st.accounts.get(addr)
        exists = acct is not None and acct.exists()
        if path == "/account/details":
            out = dict(stamp(w))
            out.update({"address": addr_text(addr), "exists": exists, "nonce": str(acct.nonce if acct else 0),
                        "mempool_nonce": str(acct.nonce if acct else 0),
                        "authentication": auth_view(w, acct, include_keys)})
            if acct is not None and acct.name is not None:
                out["name"] = name_text(acct.name)
            if acct is not None and acct.vote:
                out["vote"] = [{"validator": name_text(n), "basis_points": bp} for n, bp in acct.vote]
            v = st.validators.get(addr)
            if v is not None:
                out["validator"] = {"name": name_text(v.name), "status": STATUS_NAMES[v.status]}
            out["ever_validator"] = bool(acct is not None and acct.ever_validator)
            return out
        tip_only(w, req)
        out = dict(stamp(w))
        if path == "/account/balance":
            out["balances"] = balances_of(acct, req)
            out["metadata"] = {"nonce": str(acct.nonce if acct else 0), "exists": exists}
        else:
            out["account_balances"] = [{"balance_type": "spendable", "balances": balances_of(acct, req),
                                        "metadata": {}}]  # SPEC POINT 3
        return out
    if path == "/validator/list":
        wanted = req.get("status")
        if wanted is not None:
            for i, s in enumerate(wanted):
                if s not in STATUS_NAMES.values():
                    raise bad("bad_json", "status[%d]" % i)
        snap = w.snapshot()
        everyone = list(st.validators)
        active = sorted((a for a in everyone if st.validators[a].status == 0 and a in snap.entries),
                        key=lambda a: snap.entries[a]["rank"])
        unranked = sorted((a for a in everyone if a not in active),
                          key=lambda a: (st.validators[a].status != 0, st.validators[a].name))
        order = [a for a in active + unranked if not wanted or STATUS_NAMES[st.validators[a].status] in wanted]
        shown, fields = page_of(order, req)
        out = dict(stamp(w))
        out["validators"] = [validator_view(w, h, a, include_keys) for a in shown]
        out.update(fields)
        return out
    if path == "/validator":
        addr = validator_of(w, req["validator_identifier"])
        out = dict(stamp(w))
        out["validator"] = validator_view(w, h, addr, include_keys)
        return out
    if path == "/validator/voters":
        addr = validator_of(w, req["validator_identifier"])
        name = st.validators[addr].name
        snap = w.snapshot()
        rows = []
        for a, acct in st.accounts.items():
            if not acct.vote:
                continue
            for i, (n, bp) in enumerate(acct.vote):
                if n == name:
                    weight = M.split_shares(acct.root(), [b for _, b in acct.vote])[i]
                    rows.append({"address": addr_text(a), "balance": str(acct.root()), "basis_points": bp,
                                 "weight": str(weight), "counts": a not in snap.over, "_key": (-weight, a)})
        rows.sort(key=lambda r: r["_key"])
        for r in rows:
            del r["_key"]
        shown, fields = page_of(rows, req)
        out = dict(stamp(w))
        out["voters"] = shown
        out.update(fields)
        return out
    if path == "/round/validators":
        current = st.round.number
        if "round" in req and req["round"] != current:
            raise refuse("round_not_found", current_round=current)
        produced = sum(st.round.produced.values())
        out = dict(stamp(w))
        rows = [{"rank": i + 1, "name": name_text(st.validators[a].name), "address": addr_text(a),
                 "forging_position": st.round.order.index(a), "blocks_produced": st.round.produced.get(a, 0)}
                for i, a in enumerate(st.round.seated)]
        first_height = st.height + 1 - produced
        if w.cfg.rounds_by_slot:
            # api.md 4.17, rounds by slot: the current round is the tip's round, first_height is the height of
            # the block that opened it, and each seat holds the key in force, the weight at the round's start
            # (taken on the state after the opener's parent) and the rank in the ranking of all validators
            first_height = opening_height(w, current)
            entries = w.snapshot().entries
            for row, a in zip(rows, st.round.seated):
                row["consensus_key_id"] = hexs(st.validators[a].consensus[0])
                row["vote_weight"] = str(entries[a]["weight"])
                row["ranking_rank"] = entries[a]["rank"]
        out.update({"round": current, "first_height": first_height, "seats": w.cfg.active_validators,
                    "validators": rows})
        return out
    if path == "/name":
        text = req["name"]
        if not re.fullmatch(r"[a-z]{1,20}", text):
            raise bad("bad_name", "name")
        rec = st.names.get(text.encode("ascii"))
        if rec is None:
            raise refuse("name_not_found")
        holder = st.accounts.get(rec.holder)
        out = dict(stamp(w))
        out["name"] = {"name": text, "holder": addr_text(rec.holder), "registration_height": rec.registered,
                       "transfer_count": rec.transfers, "last_claim_height": rec.last_claim,
                       "validator": rec.holder in st.validators or bool(holder and holder.ever_validator)}
        return out
    if path == "/asset/list":
        shown, fields = page_of([asset_view(w)], req)
        out = dict(stamp(w))
        out["assets"] = shown
        out.update(fields)
        return out
    if path == "/finality/evidence":
        # No network the reference models enforces finality, so no EVIDENCE is ever taken: the list is
        # empty. The page and the validator are judged on every network: the identifier's shape first,
        # then the page, then the lookup (the node's order).
        assert "finality.rulesFrom" not in milestone_entry(w.cfg)
        validator_shape(w, req["validator_identifier"])
        paging(req)
        validator_of(w, req["validator_identifier"])
        shown, fields = page_of([], req)
        out = dict(stamp(w))
        out["evidence"] = shown
        out.update(fields)
        return out
    if path == "/finality/proof":
        # No network the reference models enforces finality, so no proof is built. The trusted point
        # needs both its index and its hash (the shapes are judged before any lookup); both blocks are
        # looked up and the trusted block must lie below the target on every network (the node's
        # order), then the answer is the stamp and enforced: false.
        assert "finality.rulesFrom" not in milestone_entry(w.cfg)
        trusted = req["trusted_block_identifier"]
        for key in ("index", "hash"):
            if key not in trusted:
                raise bad("missing_field", "trusted_block_identifier." + key)
        target = find_block(w, req["block_identifier"])
        if find_block(w, trusted).height >= target.height:
            raise bad("trusted_above_target", "trusted_block_identifier")
        out = dict(stamp(w))
        out["enforced"] = False
        return out
    if path in ("/finality/stall", "/finality/validator", "/finality/election", "/finality/configuration"):
        # The reference models no network that enforces finality: its milestone entry never sets
        # finality.rulesFrom (milestone_entry), so the routes answer the network that does not. The
        # validator is looked up and the page judged on every network.
        assert "finality.rulesFrom" not in milestone_entry(w.cfg)
        if path == "/finality/validator":
            validator_of(w, req["validator_identifier"])
        if path == "/finality/election":
            paging(req)
        out = dict(stamp(w))
        if path != "/finality/configuration":
            out["enforced"] = False
        else:
            out["rules_from"] = False
            out["rules_from_height"] = None
        return out
    if path == "/asset":
        text = req["asset_id"]
        if not re.fullmatch(r"[0-9a-f]*", text):
            raise bad("bad_hex", "asset_id")
        if len(text) != 64:
            raise bad("bad_length", "asset_id")
        if bytes.fromhex(text) != ROOT:
            raise refuse("asset_not_found")
        out = dict(stamp(w))
        out["asset"] = asset_view(w)
        return out
    raise refuse("route_not_found")


def time_text(epoch: int) -> str:
    import datetime
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---- the checks of section 7.3, computed over the reference answers ------------------------------------


def check_data_model(w: World) -> None:
    """C1 to C6 over every block of the chain, and C3 at the tip (balances against the operations)."""
    sums: Dict[bytes, int] = {}
    for blk in w.blocks:
        out = render_block(w, blk, False)
        if "other_transactions" in out:
            continue
        b = out["block"]
        fee_sum = 0
        credit_sum = 0
        root_sum = 0
        for tx in b["transactions"]:
            ops = tx["operations"]
            for i, op in enumerate(ops):
                assert op["operation_identifier"]["index"] == i, "C2: indexes run without gaps"
                for rel in op.get("related_operations", []):
                    assert rel["index"] < i, "C2: a related operation has a smaller index"
                assert op["type"] in OPERATION_TYPES, "C8"
                if "amount" in op:
                    cur = op["amount"]["currency"]
                    assert cur == currency(bytes.fromhex(cur["metadata"]["asset_id"])), "C1"
                    v = int(op["amount"]["value"])
                    root_sum += v
                    addr = A.parse_address_text(op["account"]["address"], HRP)
                    sums[addr] = sums.get(addr, 0) + v
                    if op["type"] == "FEE":
                        fee_sum += v
                    if op["type"] in ("DONATION", "REWARD"):
                        credit_sum += v
        meta = b["metadata"]
        assert fee_sum == -int(meta["total_fee"]), "C5: fees"
        assert credit_sum == int(meta["reward"]) + int(meta["total_fee"]) - int(meta["burned_fees"]), "C5: credits"
        has_block_tx = bool(b["transactions"]) and b["transactions"][-1]["metadata"]["kind"] == "block"
        assert has_block_tx == (bool(blk.donations) or blk.payout > 0), "C6"
        # C4: the ROOT operations of a block change issued - burned by exactly their sum
        before = w.states[blk.height - 2].supply[ROOT] if blk.height > 1 else None
        after = w.states[blk.height - 1].supply[ROOT]
        delta = (after["issued"] - after["burned"]) - (before["issued"] - before["burned"] if before else 0)
        assert root_sum == delta, "C4"
    for addr, total in sums.items():
        acct = w.state.accounts.get(addr)
        assert total == (acct.root() if acct else 0), "C3: the balance is the sum of the operations"
