"""Vector classes ac-rules and ac-swap: single operations from fixed states, and short chains.

Each case states the result it intends (`expect`); the generator fails when the model answers otherwise, so a
setup mistake cannot slip into a published vector as a different refusal. The expectation is not published:
the model's output is.
"""

import copy
import json
import os

from . import base, codec, fields, ids
from .state import digest
from .base import Refusal
from .jsonform import offer_to_json
from .offerfile import dumps, from_file, to_file
from .scenario import World

ROOT = 10 ** 18
NAMES = ("alice", "bob", "carol", "dave", "erin")
GOLD = "native:alice:6"
GOLD_DECIMALS = 2
MD = {"uri": "https://example.org/gold.json", "content_hash": "ab" * 32}
CTX = {"height": 20, "slot": 20, "finalized_height": 0}


def T(kind, sender, nonce, body, **kw):
    d = {"kind": kind, "sender": sender, "nonce": nonce, "fee": "auto", "body": body}
    d.update(kw)
    return d


def base_setup(extra=(), gold=True, balance=1000):
    steps = [{"fund": {"account": n, "amount": str(balance * ROOT)}} for n in NAMES]
    steps += [{"auth": {"account": n, "kind": "key", "nonce": 5}} for n in NAMES]
    steps.append({"fund": {"account": "forger", "amount": "0"}})
    if gold:
        steps.append({"block": {"height": 5, "slot": 5, "txs": [
            T("asset_create", "alice", 6, {"name": "Gold", "symbol": "GLD", "decimals": GOLD_DECIMALS, "supply": str(10 ** 12),
                                           "metadata": MD})]}})
        steps.append({"block": {"height": 6, "slot": 6, "txs": [
            T("transfer", "alice", 7, {"asset": GOLD, "items": [{"amount": "1000000", "recipient": n} for n in ("bob", "carol", "dave", "erin")]})]}})
    steps += list(extra)
    return steps


FAILURES = []
SETUPS = {}            # canonical JSON of the steps -> {"id", "steps", "transactions_hex", "digest"}
OMITTED = []           # the stand-in records left out while AC_VECTORS_NO_STANDIN is 1: class, kind, expected code, note
STANDIN_SWITCH = "AC_VECTORS_NO_STANDIN"
MODEL_ONLY_CODE = "offer_invalid_signature"      # a record that expects this code is model-level too, whatever its description says


SIGNED = [False]       # True while the signed set is built (`signed.py`)


def signed():
    """True while the signed set (`vectors/ac-signed`) is built: the generator then leaves the same records out as under
    AC_VECTORS_NO_STANDIN=1, and keeps their places: a record that is left out leaves a gap in the numbering and its setup
    is numbered all the same, so every record of the signed set has the id of its twin in `vectors/ac`."""
    return SIGNED[0]


def no_standin():
    """True while the environment variable AC_VECTORS_NO_STANDIN is 1: the generator then leaves out every record whose
    transaction or offer description has a signer with `valid: false` (a signature made over another message, a model-level
    stand-in that the automated tooling does not write as real bytes) and every record that expects `offer_invalid_signature`
    (its offers are signed by too few, the wrong or another key, which a node-side runner would build with real keys)."""
    return os.environ.get(STANDIN_SWITCH) == "1"


def has_standin(x):
    if isinstance(x, dict):
        return x.get("valid") is False or any(has_standin(v) for v in x.values())
    if isinstance(x, list):
        return any(has_standin(v) for v in x)
    return False


def setup_ref(steps):
    """Intern a setup and return its id; the table is published beside the records."""
    key = json.dumps(steps, sort_keys=True, separators=(",", ":"))
    if key not in SETUPS:
        world = World().setup(steps)
        SETUPS[key] = {"id": f"S{len(SETUPS):03d}", "steps": steps, "transactions_hex": world.setup_log, "digest": digest(world.state, world.params.features)}
    return SETUPS[key]["id"]


class Collector:
    def __init__(self, cls):
        self.cls = cls
        self.recs = []
        self.codes = {}

    def case(self, op, setup, ctx, tx, expect, note, params=None):
        if signed() and (has_standin(tx) or expect == MODEL_ONLY_CODE):
            OMITTED.append({"class": self.cls, "id": f"{self.cls}:{len(self.recs)}", "kind": tx["kind"], "expect": expect, "note": note})
            setup_ref(setup)
            self.recs.append(None)
            return None, None
        if no_standin() and (has_standin(tx) or expect == MODEL_ONLY_CODE):
            OMITTED.append({"class": self.cls, "kind": tx["kind"], "expect": expect, "note": note})
            return None, None
        w = World().setup(setup)
        if params:
            w.step({"params": params})
        out = w.run_tx(tx, ctx)
        got = "ok" if out["result"].get("ok") else out["result"]["error"]
        if got != expect and not os.environ.get("SEEDBED_NO_EXPECT"):
            FAILURES.append(f"{self.cls} {note}: expected {expect}, model says {got}")
        self.codes[got] = self.codes.get(got, 0) + 1
        inp = {"setup": setup_ref(setup), "context": ctx, "transaction": tx}
        if params:
            inp["params_for_transaction"] = params
        self.recs.append({"op": op, "input": inp, "output": out, "note": note})
        return w, out

    def chain(self, setup, blocks, note, params=None, milestones=None):
        """A short chain: blocks applied in order; the record carries each block's results and digest.
        Strings "@htlc:<sender>:<nonce>" and "@entry:<sender>:<nonce>:<index>" name the escrow id of an earlier
        transaction; they are replaced by the id before the chain is run and recorded.
        `milestones` is a milestone file with a round schedule (`rounds.Schedule`): each block is then judged under the
        entries in force for it, and the record carries the file under `milestones`."""
        if signed() and has_standin(blocks):
            OMITTED.append({"class": self.cls, "id": f"{self.cls}:{len(self.recs)}", "kind": "replay", "expect": "", "note": note})
            setup_ref(setup)
            self.recs.append(None)
            return None
        if no_standin() and has_standin(blocks):
            OMITTED.append({"class": self.cls, "kind": "replay", "expect": "", "note": note})
            return None
        w = World().setup(setup)
        if params:
            w.step({"params": params})
        if milestones:
            w.use_schedule(milestones)
        outs, concrete = [], []
        for b in blocks:
            w.enter_block(b)
            res = []
            ctx = {k: b[k] for k in ("height", "slot", "finalized_height", "paused") if k in b}
            txs = []
            for t in b["txs"]:
                t = resolve_refs(w, t)
                txs.append(t)
                o = w.run_tx(t, ctx)
                w.note_txid(t, o)
                tx_info = {"tx_hex": o["tx_hex"], "tx_sha256": o["tx_sha256"]}
                if not o["result"].get("ok"):
                    res.append({"error": o["result"]["error"], **tx_info})
                    self.codes[o["result"]["error"]] = self.codes.get(o["result"]["error"], 0) + 1
                else:
                    res.append({"ok": True, "txid": o["txid"], "escrow_opened": o["escrow_opened"],
                                "escrow_closed": o["escrow_closed"], **tx_info})
                    self.codes["ok"] = self.codes.get("ok", 0) + 1
            concrete.append({**b, "txs": txs})
            outs.append({"height": ctx.get("height"), "results": res, "digest": o["digest"]})
        self.recs.append({"op": "replay", "input": {"setup": setup_ref(setup), "blocks": concrete, **({"params_for_blocks": params} if params else {}),
                                                    **({"milestones": milestones} if milestones else {})},
                          "output": {"blocks": outs}, "note": note})
        return w


def resolve_refs(w, x):
    if isinstance(x, str) and x.startswith("@"):
        kind, *rest = x[1:].split(":")
        if kind == "htlc":
            return w.txids[(rest[0], int(rest[1]))].hex()
        if kind == "entry":
            return ids.time_lock_entry_id(w.txids[(rest[0], int(rest[1]))], int(rest[2])).hex()
        raise ValueError(x)
    if isinstance(x, list):
        return [resolve_refs(w, i) for i in x]
    if isinstance(x, dict):
        return {k: resolve_refs(w, v) for k, v in x.items()}
    return x


def lock_setup(kind="time", n=3, htlc_expiry=200, secret="11" * 32, finalized=0):
    """Alice (nonce 8, 9) locks entries; bob is the recipient."""
    if kind == "time":
        tx = T("time_lock_transfer", "alice", 8, {"asset": GOLD, "entries": [
            {"amount": str(1000 + i), "recipient": "bob", "unlock_slot": 100 + 10 * i} for i in range(n)]})
    else:
        tx = T("htlc_lock", "alice", 8, {"asset": GOLD, "recipient": "bob", "amount": "5000", "secret": secret,
                                         "expiry_height": htlc_expiry})
    return [{"block": {"height": 8, "slot": 8, "txs": [tx]}}]


def lock_ids(setup_steps, params=None):
    w = World().setup(setup_steps if not params else [{"params": params}] + setup_steps)
    return w, sorted(w.state.escrow)


# ---------------------------------------------------------------------------------------------------------

def class_rules():
    C = Collector("ac-rules")
    case = C.case
    # --- ASSET_CREATE ---------------------------------------------------------------------------------
    def create(body, nonce=8, sender="alice", **kw):
        return T("asset_create", sender, nonce, body, **kw)

    mini = {"name": "A", "symbol": "A", "decimals": 0, "supply": "1", "metadata": None}
    for why, body in (("minimal asset", mini),
                      ("asset with metadata", {"name": "Silver", "symbol": "SLV", "decimals": 6, "supply": str(10 ** 15), "metadata": MD}),
                      ("largest supply", {"name": "Max", "symbol": "MAX", "decimals": 18, "supply": str(2 ** 128 - 1), "metadata": None}),
                      ("eighteen decimals", {"name": "Wei", "symbol": "WEI", "decimals": 18, "supply": "1000", "metadata": None}),
                      ("longest name and symbol", {"name": "n" * 32, "symbol": "S" * 12, "decimals": 2, "supply": "5",
                                                    "metadata": {"uri": "https://" + "a" * 248, "content_hash": "00" * 32}}),
                      ("a name with accents", {"name": "Caf\u00e9 Cr\u00e8me", "symbol": "CAFE", "decimals": 2, "supply": "5", "metadata": None})):
        case("apply", base_setup(), CTX, create(body), "ok", "ASSET_CREATE: " + why)
    case("apply", base_setup(), CTX, create(mini, 8), "ok", "ASSET_CREATE: second asset by the same account")
    case("apply", base_setup(), CTX, create(mini, 6, "bob"), "ok", "ASSET_CREATE: another creator")
    case("apply", base_setup(extra=[{"fund": {"account": "zed", "amount": str(200 * ROOT)}}]), CTX,
         create(mini, 1, "zed"), "ok", "ASSET_CREATE: as the account's first transaction, the key is carried")
    # refusals of the common checks, shown on the creation
    s = base_setup()
    case("apply", s, CTX, create(mini, 8, fee=str(75 * ROOT - 1)), "fee_too_low", "ASSET_CREATE: fee one below the floor")
    case("apply", s, CTX, create(mini, 8, fee="1"), "fee_too_low", "ASSET_CREATE: fee far below the floor")
    case("apply", s, CTX, create(mini, 8, fee=str(2 ** 128 - 1)), "insufficient_balance", "ASSET_CREATE: fee above the balance")
    case("apply", s, CTX, create(mini, 9), "bad_nonce", "ASSET_CREATE: nonce too high")
    case("apply", s, CTX, create(mini, 7), "bad_nonce", "ASSET_CREATE: nonce repeated")
    case("apply", s, CTX, create(mini, 8, "nobody"), "bad_nonce", "ASSET_CREATE: the sender has never received, nonce 8 (an account without a key can only send nonce 1)")
    case("apply", s, CTX, create(mini, 1, "nobody"), "insufficient_balance", "ASSET_CREATE: the sender has never received, nonce 1 with its key carried (no separate refusal for a missing account)")
    case("apply", s, CTX, create(mini, 8, signers=[{"member": 1}]), "witness_members", "ASSET_CREATE: wrong member")
    case("apply", s, CTX, create(mini, 8, signers=[{"member": 0, "valid": False}]), "bad_signature", "ASSET_CREATE: bad signature")
    case("apply", s, CTX, create(mini, 8, signers=[{"member": 0, "key": "bob"}]), "bad_signature", "ASSET_CREATE: signed by another key")
    case("apply", s, {**CTX, "paused": True}, create(mini, 8), "paused", "ASSET_CREATE: during a pause")
    case("apply", s, CTX, create(mini, 8), "reserved_type", "ASSET_CREATE: feature not active",
         params={"features": {"assets": False, "timeLocks": False, "htlc": False, "swaps": False}})
    case("apply", s, CTX, create({**mini, "name_hex": "00"}, 8), "invalid_asset_name", "ASSET_CREATE: control character in the name (decode)")
    case("apply", s, CTX, create({**mini, "name_hex": "476f6ce280ae64"}, 8), "invalid_asset_name", "ASSET_CREATE: right-to-left override in the name (decode)")
    case("apply", s, CTX, create({**mini, "symbol": "\u0410\u0411"}, 8), "invalid_asset_symbol", "ASSET_CREATE: Cyrillic letters in the symbol (decode)")
    case("apply", s, CTX, create({**mini, "decimals": 19}, 8), "invalid_decimals", "ASSET_CREATE: nineteen decimals (decode)")
    case("apply", s, CTX, create({**mini, "supply": "0"}, 8), "invalid_supply", "ASSET_CREATE: zero supply (decode)")
    case("apply", s, CTX, create({**mini, "metadata": {"uri": "http://example.org/x", "content_hash": "00" * 32}}, 8),
         "invalid_metadata_uri", "ASSET_CREATE: http scheme (decode)")
    # the devnet fee floor is paid exactly
    case("apply", s, CTX, create(mini, 8, fee_extra=12345), "ok", "ASSET_CREATE: a fee above the floor is accepted")

    # --- ASSET_METADATA_UPDATE -------------------------------------------------------------------------
    s = base_setup()
    md2 = {"uri": "https://example.org/gold2.json", "content_hash": "cd" * 32}
    upd = lambda nonce=8, sender="alice", asset=GOLD, md=md2, **kw: T("asset_metadata_update", sender, nonce, {"asset": asset, "metadata": md}, **kw)
    case("apply", s, CTX, upd(), "ok", "METADATA_UPDATE: a new document")
    case("apply", s, CTX, upd(md=None), "ok", "METADATA_UPDATE: remove the document")
    case("apply", s, CTX, upd(md={"uri": "https://example.org/gold.json", "content_hash": "cd" * 32}), "ok", "METADATA_UPDATE: same uri, new hash")
    case("apply", s, CTX, upd(md={"uri": "https://example.org/other.json", "content_hash": "ab" * 32}), "ok", "METADATA_UPDATE: new uri, same hash")
    case("apply", s, CTX, upd(md=MD), "metadata_unchanged", "METADATA_UPDATE: identical to the current document")
    case("apply", s, CTX, upd(asset="native:alice:99"), "asset_not_found", "METADATA_UPDATE: unknown asset")
    case("apply", s, CTX, upd(asset="ROOT"), "asset_has_no_authority", "METADATA_UPDATE: ROOT has no authority")
    case("apply", s, CTX, upd(5 + 1, "bob"), "not_authority_holder", "METADATA_UPDATE: not the holder")
    case("apply", s, CTX, upd(5 + 1, "bob", md=MD), "not_authority_holder", "METADATA_UPDATE: the holder is judged before the document (a non-holder sends the current document)")
    case("apply", s, CTX, upd(fee="1"), "fee_too_low", "METADATA_UPDATE: fee below the floor")
    case("apply", s, CTX, upd(md=None, asset=GOLD), "ok", "METADATA_UPDATE: clearing the document")
    s_none = base_setup(extra=[{"block": {"height": 9, "slot": 9, "txs": [upd(8, md=None)]}}])
    case("apply", s_none, CTX, upd(9, md=None), "metadata_unchanged", "METADATA_UPDATE: clearing when none is set")
    case("apply", s_none, CTX, upd(9), "ok", "METADATA_UPDATE: setting after clearing")
    prop = lambda nonce, who, role, to, **kw: T("authority_propose", who, nonce, {"asset": GOLD, "role": role, "holder": to}, **kw)
    acc = lambda nonce, who, role, **kw: T("authority_accept", who, nonce, {"asset": GOLD, "role": role}, **kw)
    can = lambda nonce, who, role, **kw: T("authority_cancel", who, nonce, {"asset": GOLD, "role": role}, **kw)
    ren = lambda nonce, who, role, **kw: T("authority_renounce", who, nonce, {"asset": GOLD, "role": role}, **kw)
    blk = lambda h, *txs: {"block": {"height": h, "slot": h, "txs": list(txs)}}
    s_pend = base_setup(extra=[blk(9, prop(8, "alice", 0, "bob"))])
    s_held_b = base_setup(extra=[blk(9, prop(8, "alice", 0, "bob")), blk(10, acc(6, "bob", 0))])
    s_ren = base_setup(extra=[blk(9, ren(8, "alice", 0))])
    case("apply", s_pend, CTX, upd(6, "bob"), "not_authority_holder", "METADATA_UPDATE: a pending holder cannot update yet")
    case("apply", s_held_b, CTX, upd(7, "bob"), "ok", "METADATA_UPDATE: the new holder updates")
    case("apply", s_held_b, CTX, upd(9), "not_authority_holder", "METADATA_UPDATE: the old holder can no longer update")
    case("apply", s_ren, CTX, upd(9), "authority_renounced", "METADATA_UPDATE: after the asset authority was renounced")

    # --- the four authority operations over every slot state (one role) ---------------------------------
    states = {"held": base_setup(), "pending bob": s_pend, "renounced": s_ren}
    for role in (0,):
        sp = base_setup(extra=[blk(9, prop(8, "alice", role, "bob"))])
        sr = base_setup(extra=[blk(9, ren(8, "alice", role))])
        sh = base_setup(extra=[blk(9, prop(8, "alice", role, "bob")), blk(10, acc(6, "bob", role))])
        roles = {"held": base_setup(), "pending bob": sp, "renounced": sr, "moved to bob": sh}
        n_alice = {"held": 8, "pending bob": 9, "renounced": 9, "moved to bob": 9}
        for state, setup in roles.items():
            na = n_alice[state]
            rn = "asset"
            holder = "bob" if state == "moved to bob" else "alice"
            nh = 7 if holder == "bob" else na
            other = "alice" if holder == "bob" else "bob"
            no = 6 if other == "bob" else na
            # propose
            if state == "renounced":
                case("apply", setup, CTX, prop(nh, "alice", role, "carol"), "authority_renounced", f"AUTHORITY_PROPOSE {rn}: {state}")
            else:
                case("apply", setup, CTX, prop(nh, holder, role, "carol"), "ok", f"AUTHORITY_PROPOSE {rn}: {state}, to a third account")
                case("apply", setup, CTX, prop(nh, holder, role, holder), "proposal_to_holder", f"AUTHORITY_PROPOSE {rn}: {state}, to the holder")
                case("apply", setup, CTX, prop(no, other, role, "carol"), "not_authority_holder", f"AUTHORITY_PROPOSE {rn}: {state}, by a non-holder")
            # accept
            if state == "pending bob":
                case("apply", setup, CTX, acc(6, "bob", role), "ok", f"AUTHORITY_ACCEPT {rn}: the pending holder accepts")
                case("apply", setup, CTX, acc(6, "carol", role), "not_pending_holder", f"AUTHORITY_ACCEPT {rn}: another account")
                case("apply", setup, CTX, acc(na, "alice", role), "not_pending_holder", f"AUTHORITY_ACCEPT {rn}: the holder itself")
            elif state == "renounced":
                case("apply", setup, CTX, acc(6, "bob", role), "authority_renounced", f"AUTHORITY_ACCEPT {rn}: {state}")
            else:
                case("apply", setup, CTX, acc(6, "dave", role), "not_pending_holder", f"AUTHORITY_ACCEPT {rn}: {state}, nothing pending")
            # cancel
            if state == "pending bob":
                case("apply", setup, CTX, can(na, "alice", role), "ok", f"AUTHORITY_CANCEL {rn}: cancel the proposal")
                case("apply", setup, CTX, can(6, "bob", role), "not_authority_holder", f"AUTHORITY_CANCEL {rn}: the pending holder cannot cancel")
            elif state == "renounced":
                case("apply", setup, CTX, can(na, "alice", role), "authority_renounced", f"AUTHORITY_CANCEL {rn}: {state}")
            else:
                case("apply", setup, CTX, can(nh, holder, role), "no_pending_proposal", f"AUTHORITY_CANCEL {rn}: {state}, nothing to cancel")
            # renounce
            if state == "renounced":
                case("apply", setup, CTX, ren(na, "alice", role), "authority_renounced", f"AUTHORITY_RENOUNCE {rn}: twice")
            else:
                case("apply", setup, CTX, ren(nh, holder, role), "ok", f"AUTHORITY_RENOUNCE {rn}: {state}")
                case("apply", setup, CTX, ren(no, other, role), "not_authority_holder", f"AUTHORITY_RENOUNCE {rn}: {state}, by a non-holder")
    s = base_setup()
    for kind, body in (("authority_propose", {"asset": "ROOT", "role": 0, "holder": "bob"}), ("authority_accept", {"asset": "ROOT", "role": 0}),
                       ("authority_cancel", {"asset": "ROOT", "role": 0}), ("authority_renounce", {"asset": "ROOT", "role": 0})):
        case("apply", s, CTX, T(kind, "alice", 8, body), "asset_has_no_authority", f"{kind.upper()}: ROOT has no authority")
        case("apply", s, CTX, T(kind, "alice", 8, {**body, "asset": "native:alice:99"}), "asset_not_found", f"{kind.upper()}: unknown asset")
        for bad_role in (1, 2):
            case("apply", s, CTX, T(kind, "alice", 8, {**body, "role": bad_role}), "invalid_role", f"{kind.upper()}: role {bad_role} (decode)")
        case("apply", s, CTX, T(kind, "alice", 8, {**body, "asset": GOLD, "role": 1}), "invalid_role", f"{kind.upper()}: role 1 on a native asset (decode, before any state rule)")
    case("apply", s, CTX, prop(8, "alice", 0, "bob"), "reserved_type", "AUTHORITY_PROPOSE: feature not active",
         params={"features": {"assets": False, "timeLocks": True, "htlc": True, "swaps": True}})
    # a second proposal replaces the first
    sp = base_setup(extra=[blk(9, prop(8, "alice", 0, "bob"))])
    w, out = case("apply", sp, CTX, prop(9, "alice", 0, "carol"), "ok", "AUTHORITY_PROPOSE: replaces the pending proposal")
    case("apply", sp, CTX, prop(9, "alice", 0, "bob"), "ok", "AUTHORITY_PROPOSE: the same proposal again")
    sp2 = base_setup(extra=[blk(9, prop(8, "alice", 0, "bob")), blk(10, prop(9, "alice", 0, "carol"))])
    case("apply", sp2, CTX, acc(6, "bob", 0), "not_pending_holder", "AUTHORITY_ACCEPT: the replaced proposal is void")
    case("apply", sp2, CTX, acc(6, "carol", 0), "ok", "AUTHORITY_ACCEPT: the replacing proposal")
    # a renounce drops the pending proposal
    sp3 = base_setup(extra=[blk(9, prop(8, "alice", 0, "bob")), blk(10, ren(9, "alice", 0))])
    case("apply", sp3, CTX, acc(6, "bob", 0), "authority_renounced", "AUTHORITY_ACCEPT: nothing after a renounce")

    # --- transfer and burn of any registered asset ------------------------------------------------------
    s = base_setup()
    tr = lambda nonce, sender, asset, items, **kw: T("transfer", sender, nonce, {"asset": asset, "items": items}, **kw)
    it = lambda to, amt: {"amount": str(amt), "recipient": to}
    case("apply", s, CTX, tr(6, "bob", GOLD, [it("carol", 500)]), "ok", "TRANSFER: an asset to one account")
    case("apply", s, CTX, tr(6, "bob", GOLD, [it("carol", 500), it("dave", 500), it("erin", 1)]), "ok", "TRANSFER: an asset to three accounts")
    case("apply", s, CTX, tr(6, "bob", GOLD, [it("bob", 500)]), "ok", "TRANSFER: an asset to oneself")
    case("apply", s, CTX, tr(6, "bob", GOLD, [it("carol", 1000000)]), "ok", "TRANSFER: the whole balance leaves the map")
    case("apply", s, CTX, tr(6, "bob", GOLD, [it("carol", 1000001)]), "insufficient_balance", "TRANSFER: one above the balance")
    case("apply", s, CTX, tr(6, "bob", GOLD, [it("carol", 600000), it("dave", 400001)]), "insufficient_balance", "TRANSFER: the sum is one above")
    case("apply", s, CTX, tr(6, "bob", GOLD, [it("carol", 2 ** 127), it("dave", 2 ** 127)]), "amount_overflow", "TRANSFER: the sum overflows")
    case("apply", s, CTX, tr(6, "bob", "native:alice:99", [it("carol", 1)]), "asset_not_found", "TRANSFER: unregistered asset")
    case("apply", s, CTX, tr(6, "bob", GOLD, [it("nobody2", 5)]), "ok", "TRANSFER: to an account that does not exist yet")
    case("apply", s, CTX, tr(6, "bob", "ROOT", [it("carol", 10 * ROOT)]), "ok", "TRANSFER: ROOT")
    case("apply", s, CTX, tr(6, "bob", "ROOT", [it("carol", 1000 * ROOT)]), "insufficient_balance", "TRANSFER: ROOT, the fee does not fit")
    case("apply", s, CTX, tr(6, "bob", "ROOT", [it("carol", 1000 * ROOT - 10 ** 16)]), "ok", "TRANSFER: ROOT, nearly everything")
    case("apply", s, CTX, tr(6, "bob", GOLD, [{"amount": "0", "recipient": "carol"}]), "amount_zero", "TRANSFER: zero amount (decode)")
    case("apply", s, CTX, tr(6, "bob", GOLD, [it("carol", 1)], fee="1"), "fee_too_low", "TRANSFER: fee too low")
    case("apply", s, CTX, tr(6, "bob", GOLD, [it("carol", 1)]), "asset_not_accepted", "TRANSFER: before the activation another asset is not accepted (decode)",
         params={"features": {"assets": False, "timeLocks": False, "htlc": False, "swaps": False}})
    case("apply", s, {**CTX, "paused": True}, tr(6, "bob", "ROOT", [it("carol", 1)]), "paused", "TRANSFER: during a pause")
    big = lambda x: str(x)
    s_big = base_setup(extra=[blk(8, T("asset_create", "dave", 6, {"name": "Big", "symbol": "BIG", "decimals": 0, "supply": big(2 ** 128 - 1), "metadata": None}))])
    case("apply", s_big, CTX, tr(7, "dave", "native:dave:6", [it("alice", 2 ** 127), it("carol", 2 ** 127 - 1)]), "ok", "TRANSFER: a supply of 2^128 - 1 moved in two parts")
    case("apply", s_big, CTX, tr(7, "dave", "native:dave:6", [it("alice", 2 ** 127), it("carol", 2 ** 127)]), "amount_overflow", "TRANSFER: two halves of 2^128 overflow")
    bu = lambda nonce, sender, asset, amount, **kw: T("burn", sender, nonce, {"asset": asset, "amount": str(amount)}, **kw)
    ex = lambda nonce, sender, asset, amount, **kw: T("asset_exit", sender, nonce, {"asset": asset, "amount": str(amount)}, **kw)
    case("apply", s, CTX, bu(6, "bob", GOLD, 400000), "ok", "BURN: part of an asset (burned and hosted move)")
    case("apply", s, CTX, bu(6, "bob", GOLD, 1000000), "ok", "BURN: the whole balance of an asset")
    case("apply", s, CTX, bu(6, "bob", GOLD, 1), "ok", "BURN: one base unit of an asset (no minimum)")
    case("apply", s, CTX, bu(6, "bob", GOLD, 1000001), "insufficient_balance", "BURN: more than held")
    case("apply", s, CTX, bu(6, "bob", "native:alice:99", 1), "asset_not_found", "BURN: unregistered asset")
    case("apply", s, CTX, bu(6, "bob", "ROOT", 10 ** 18), "ok", "BURN: ROOT, zero fee floor")
    case("apply", s, CTX, bu(6, "bob", "ROOT", 20_000_000_000_000_000), "ok", "BURN: ROOT at the minimum")
    case("apply", s, CTX, bu(6, "bob", "ROOT", 20_000_000_000_000_000 - 1), "burn_below_minimum", "BURN: ROOT one below the minimum")
    case("apply", s, CTX, bu(6, "bob", GOLD, 0), "amount_zero", "BURN: zero (decode)")
    case("apply", s, CTX, bu(6, "bob", GOLD, 5), "asset_not_accepted", "BURN: before the activation another asset is not accepted (decode)",
         params={"features": {"assets": False, "timeLocks": False, "htlc": False, "swaps": False}})
    case("apply", s, CTX, bu(6, "bob", "ROOT", 10 ** 18), "ok", "BURN: ROOT before the activation",
         params={"features": {"assets": False, "timeLocks": False, "htlc": False, "swaps": False}})
    case("apply", s, CTX, bu(6, "bob", GOLD, 5, fee="1"), "fee_too_low", "BURN: an asset pays the ordinary fee")

    # --- TIME_LOCK_TRANSFER ----------------------------------------------------------------------------------
    s = base_setup()
    tl = lambda nonce, sender, entries, asset=GOLD, **kw: T("time_lock_transfer", sender, nonce, {"asset": asset, "entries": entries}, **kw)
    en = lambda to, amt, slot: {"amount": str(amt), "recipient": to, "unlock_slot": slot}
    case("apply", s, CTX, tl(6, "bob", [en("carol", 100, 21)]), "ok", "TIME_LOCK_TRANSFER: one entry, unlock one slot after the block's")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 100, 20)]), "unlock_not_in_future", "TIME_LOCK_TRANSFER: unlock slot equal to the block's")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 100, 19)]), "unlock_not_in_future", "TIME_LOCK_TRANSFER: unlock slot in the past")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 100, 0)]), "unlock_not_in_future", "TIME_LOCK_TRANSFER: unlock slot zero")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 100, 21), en("dave", 100, 20)]), "unlock_not_in_future", "TIME_LOCK_TRANSFER: the second entry is not in the future")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 100, fields.LAST_SLOT)]), "ok", "TIME_LOCK_TRANSFER: the last slot a header can express")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 100, fields.LAST_SLOT + 1)]), "invalid_unlock_slot", "TIME_LOCK_TRANSFER: one past the last slot (decode)")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 100, 2 ** 32 - 1)]), "invalid_unlock_slot", "TIME_LOCK_TRANSFER: u32 maximum slot (decode)")
    case("apply", s, {**CTX, "slot": fields.LAST_SLOT}, tl(6, "bob", [en("carol", 100, fields.LAST_SLOT)]), "unlock_not_in_future",
         "TIME_LOCK_TRANSFER: a block at the last slot")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 100, 21)] * 3), "ok", "TIME_LOCK_TRANSFER: three equal entries get three ids")
    case("apply", s, CTX, tl(6, "bob", [en("bob", 100, 21)]), "ok", "TIME_LOCK_TRANSFER: to oneself")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 99, 21)]), "entry_below_minimum", f"TIME_LOCK_TRANSFER: one base unit below one whole unit of a {GOLD_DECIMALS}-decimal asset")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 100, 21), en("dave", 99, 21)]), "entry_below_minimum", "TIME_LOCK_TRANSFER: the second entry is below the minimum")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 99, 5)]), "entry_below_minimum", "TIME_LOCK_TRANSFER: the minimum is checked before the slot")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 100, 21)], asset="native:alice:99"), "asset_not_found", "TIME_LOCK_TRANSFER: unregistered asset")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 1000000, 21)]), "ok", "TIME_LOCK_TRANSFER: the whole balance")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 1000001, 21)]), "insufficient_balance", "TIME_LOCK_TRANSFER: one above the balance")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 500001, 21), en("dave", 500000, 22)]), "insufficient_balance", "TIME_LOCK_TRANSFER: the sum is above the balance")
    case("apply", s_big, CTX, tl(7, "dave", [en("carol", 2 ** 127, 21), en("alice", 2 ** 127, 21)], asset="native:dave:6"), "amount_overflow",
         "TIME_LOCK_TRANSFER: the sum overflows")
    case("apply", s_big, CTX, tl(7, "dave", [en("carol", 2 ** 127, 21), en("alice", 2 ** 127 - 1, 21)], asset="native:dave:6"), "ok",
         "TIME_LOCK_TRANSFER: a sum of 2^128 - 1")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 5 * ROOT, 21)], asset="ROOT"), "ok", "TIME_LOCK_TRANSFER: ROOT")
    case("apply", s, CTX, tl(6, "bob", [en("carol", ROOT - 1, 21)], asset="ROOT"), "entry_below_minimum", "TIME_LOCK_TRANSFER: ROOT below one whole unit")
    case("apply", s, CTX, tl(6, "bob", [en("carol", ROOT, 21)], asset="ROOT"), "ok", "TIME_LOCK_TRANSFER: ROOT at one whole unit")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 1000 * ROOT, 21)], asset="ROOT"), "insufficient_balance", "TIME_LOCK_TRANSFER: ROOT, the fee does not fit")
    w0 = World().setup(s)
    d_probe = tl(6, "bob", [en("carol", 100 * ROOT, 21)], asset="ROOT")
    from .desc import build_tx
    probe = build_tx(d_probe, w0.params)
    exact = 1000 * ROOT - probe.fee
    case("apply", s, CTX, tl(6, "bob", [en("carol", exact, 21)], asset="ROOT"), "ok", "TIME_LOCK_TRANSFER: ROOT, balance equal to amount plus fee")
    case("apply", s, CTX, tl(6, "bob", [en("carol", exact + 1, 21)], asset="ROOT"), "insufficient_balance", "TIME_LOCK_TRANSFER: ROOT, one above amount plus fee")
    for n in (2, 16, 100, 255, 256):
        entries = [en(f"r{i}", 100, 21 + i) for i in range(n)]
        case("apply", s, CTX, tl(6, "bob", entries), "ok" if n * 100 <= 1000000 else "insufficient_balance", f"TIME_LOCK_TRANSFER: {n} entries to {n} recipients")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 100, 21)] * 3, fee_extra=-1), "fee_too_low", "TIME_LOCK_TRANSFER: the fee of one entry is one unit short")
    one_entry_fee = build_tx(tl(6, "bob", [en("carol", 100, 21)]), w0.params).fee
    case("apply", s, CTX, tl(6, "bob", [en("carol", 100, 21)] * 3, fee=str(one_entry_fee)), "fee_too_low", "TIME_LOCK_TRANSFER: three entries paying for one")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 100, 21)] * 3), "ok", "TIME_LOCK_TRANSFER: three entries paying for three")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 100, 21)]), "reserved_type", "TIME_LOCK_TRANSFER: feature not active",
         params={"features": {"assets": True, "timeLocks": False, "htlc": True, "swaps": True}})
    case("apply", s, {**CTX, "paused": True}, tl(6, "bob", [en("carol", 100, 21)]), "paused", "TIME_LOCK_TRANSFER: during a pause")
    case("apply", s, CTX, tl(6, "bob", [en("carol", 100, 21)] * 5), "count_out_of_range", "TIME_LOCK_TRANSFER: five entries where the milestone allows four (decode)",
         params={"max_entries": 4})
    case("apply", s, CTX, tl(6, "bob", [en("carol", 100, 21)]), "entry_below_minimum", "TIME_LOCK_TRANSFER: a milestone minimum of 1000 whole units",
         params={"min_entry_whole_units": 1000})
    case("apply", s, CTX, tl(6, "bob", [en("carol", 100000, 21)]), "ok", "TIME_LOCK_TRANSFER: a milestone minimum of 1000 whole units, met",
         params={"min_entry_whole_units": 1000})
    s_d0 = base_setup(extra=[blk(8, T("asset_create", "dave", 6, {"name": "Zero", "symbol": "ZRO", "decimals": 0, "supply": "100", "metadata": None})),
                              blk(9, T("asset_create", "erin", 6, {"name": "Eighteen", "symbol": "E18", "decimals": 18, "supply": str(10 ** 30), "metadata": None}))])
    case("apply", s_d0, CTX, tl(7, "dave", [en("carol", 1, 21)], asset="native:dave:6"), "ok", "TIME_LOCK_TRANSFER: one unit of a 0-decimal asset")
    case("apply", s_d0, CTX, tl(7, "erin", [en("carol", 10 ** 18 - 1, 21)], asset="native:erin:6"), "entry_below_minimum", "TIME_LOCK_TRANSFER: below one whole unit of an 18-decimal asset")
    case("apply", s_d0, CTX, tl(7, "erin", [en("carol", 10 ** 18, 21)], asset="native:erin:6"), "ok", "TIME_LOCK_TRANSFER: one whole unit of an 18-decimal asset")

    # --- TIME_LOCK_CLAIM ---------------------------------------------------------------------------------------
    sl = base_setup(extra=lock_setup("time", 3))
    w, eids = lock_ids(sl)
    # entries sorted by id, not by index; find index order via the unlock slots
    by_slot = sorted(w.state.escrow.values(), key=lambda e: e.unlock_slot)
    u0, u1, u2 = [e.id.hex() for e in by_slot]       # unlock slots 100, 110, 120
    cl = lambda nonce, sender, ids_, asset=GOLD, **kw: T("time_lock_claim", sender, nonce, {"asset": asset, "ids": ids_}, **kw)
    at = lambda slot, **kw: {"height": slot, "slot": slot, "finalized_height": 0, **kw}
    case("apply", sl, at(100), cl(6, "bob", [u0]), "ok", "TIME_LOCK_CLAIM: at the unlock slot")
    case("apply", sl, at(99), cl(6, "bob", [u0]), "time_lock_not_unlocked", "TIME_LOCK_CLAIM: one slot before")
    case("apply", sl, at(101), cl(6, "bob", [u0]), "ok", "TIME_LOCK_CLAIM: after the unlock slot")
    case("apply", sl, at(500), cl(6, "bob", [u0, u1, u2]), "ok", "TIME_LOCK_CLAIM: three entries, the last one closes the asset's total")
    case("apply", sl, at(110), cl(6, "bob", [u0, u1, u2]), "time_lock_not_unlocked", "TIME_LOCK_CLAIM: the third entry is not unlocked")
    case("apply", sl, at(110), cl(6, "bob", [u0, u1]), "ok", "TIME_LOCK_CLAIM: two of three")
    case("apply", sl, at(110), cl(6, "bob", [u1, u0]), "ok", "TIME_LOCK_CLAIM: the order of the ids does not matter")
    case("apply", sl, at(100), cl(6, "carol", [u0]), "ok", "TIME_LOCK_CLAIM: a third party claims and pays the fee")
    case("apply", sl, at(100), cl(9, "alice", [u0]), "ok", "TIME_LOCK_CLAIM: the sender of the lock claims for the recipient")
    case("apply", sl, at(100), cl(6, "bob", ["77" * 32]), "escrow_entry_not_found", "TIME_LOCK_CLAIM: unknown id")
    case("apply", sl, at(100), cl(6, "bob", [u0, "77" * 32]), "escrow_entry_not_found", "TIME_LOCK_CLAIM: one unknown id among known ones")
    case("apply", sl, at(100), cl(6, "bob", ["77" * 32, u2]), "escrow_entry_not_found", "TIME_LOCK_CLAIM: not-found before not-unlocked")
    case("apply", sl, at(100), cl(6, "bob", [u2, "77" * 32]), "escrow_entry_not_found", "TIME_LOCK_CLAIM: every id is found before any unlock is judged (a locked entry first)")
    case("apply", sl, at(100), cl(6, "bob", [u0, u0]), "duplicate_entry", "TIME_LOCK_CLAIM: a duplicate id (decode)")
    case("apply", sl, at(100), cl(6, "bob", [u0], asset="ROOT"), "escrow_asset_mismatch", "TIME_LOCK_CLAIM: the entry holds another asset")
    case("apply", sl, at(100), cl(6, "bob", [u0], fee="1"), "fee_too_low", "TIME_LOCK_CLAIM: fee below the floor")
    case("apply", sl, {**at(100), "paused": True}, cl(6, "bob", [u0]), "paused", "TIME_LOCK_CLAIM: refused during a pause")
    sh = base_setup(extra=lock_setup("htlc"))
    wh, hids = lock_ids(sh)
    hid = hids[0].hex()
    case("apply", sh, at(300), cl(6, "bob", [hid]), "escrow_kind_mismatch", "TIME_LOCK_CLAIM: the entry is a hash lock")
    sl1 = base_setup(extra=lock_setup("time", 1))
    w1, ids1 = lock_ids(sl1)
    only = ids1[0].hex()
    claim_all = blk(100, cl(6, "bob", [only]))
    sl1b = base_setup(extra=lock_setup("time", 1) + [claim_all])
    case("apply", sl1b, at(101), cl(7, "bob", [only]), "escrow_entry_not_found", "TIME_LOCK_CLAIM: a closed entry is gone")
    case("apply", sl, at(100), cl(6, "bob", [u0]), "reserved_type", "TIME_LOCK_CLAIM: feature not active",
         params={"features": {"assets": True, "timeLocks": False, "htlc": True, "swaps": True}})
    case("apply", sl, at(fields.LAST_SLOT), cl(6, "bob", [u2]), "ok", "TIME_LOCK_CLAIM: a block at the last slot")

    # --- HTLC_LOCK --------------------------------------------------------------------------------------------
    s = base_setup()
    hl = lambda nonce, sender, amount, expiry, asset=GOLD, secret="11" * 32, recipient="bob", **kw: T(
        "htlc_lock", sender, nonce, {"asset": asset, "recipient": recipient, "amount": str(amount), "secret": secret, "expiry_height": expiry}, **kw)
    case("apply", s, CTX, hl(8, "alice", 5000, 100), "ok", "HTLC_LOCK: an asset")
    case("apply", s, CTX, hl(8, "alice", 5000, 30), "ok", "HTLC_LOCK: expiry exactly the block height plus the minimum")
    case("apply", s, CTX, hl(8, "alice", 5000, 29), "htlc_expiry_too_soon", "HTLC_LOCK: one below the minimum lock")
    case("apply", s, CTX, hl(8, "alice", 5000, 0), "htlc_expiry_too_soon", "HTLC_LOCK: expiry zero")
    case("apply", s, CTX, hl(8, "alice", 5000, 2 ** 32 - 1), "ok", "HTLC_LOCK: expiry at the u32 maximum")
    case("apply", s, CTX, hl(8, "alice", 5000, 919), "htlc_expiry_too_soon", "HTLC_LOCK: 900-block minimum, one short", params={"min_lock_blocks": 900})
    case("apply", s, CTX, hl(8, "alice", 5000, 920), "ok", "HTLC_LOCK: 900-block minimum, met", params={"min_lock_blocks": 900})
    case("apply", s, CTX, hl(8, "alice", 1, 100), "ok", "HTLC_LOCK: one base unit")
    case("apply", s, CTX, hl(8, "alice", 0, 100), "amount_zero", "HTLC_LOCK: zero amount (decode)")
    case("apply", s, CTX, hl(8, "alice", 10 ** 12 - 4_000_001, 100), "ok", "HTLC_LOCK: one below the whole balance")
    case("apply", s, CTX, hl(8, "alice", 10 ** 12 - 4_000_000, 100), "ok", "HTLC_LOCK: the whole balance of the creator")
    case("apply", s, CTX, hl(8, "alice", 10 ** 12 - 3_999_999, 100), "insufficient_balance", "HTLC_LOCK: one above the whole balance of the creator")
    case("apply", s, CTX, hl(6, "bob", 1000001, 100), "insufficient_balance", "HTLC_LOCK: one above the balance")
    case("apply", s, CTX, hl(6, "bob", 1000000, 100), "ok", "HTLC_LOCK: the whole balance")
    case("apply", s, CTX, hl(8, "alice", 5000, 100, asset="native:alice:99"), "asset_not_found", "HTLC_LOCK: unregistered asset")
    case("apply", s, CTX, hl(8, "alice", ROOT, 100, asset="ROOT"), "ok", "HTLC_LOCK: ROOT")
    case("apply", s, CTX, hl(8, "alice", 1000 * ROOT, 100, asset="ROOT"), "insufficient_balance", "HTLC_LOCK: ROOT, the fee does not fit")
    case("apply", s, CTX, hl(8, "alice", 5000, 100, recipient="alice"), "ok", "HTLC_LOCK: recipient is the sender")
    case("apply", s, CTX, hl(8, "alice", 5000, 100, fee="1"), "fee_too_low", "HTLC_LOCK: fee below the floor")
    case("apply", s, {**CTX, "paused": True}, hl(8, "alice", 5000, 100), "paused", "HTLC_LOCK: refused during a pause")
    case("apply", s, CTX, hl(8, "alice", 5000, 100), "reserved_type", "HTLC_LOCK: feature not active",
         params={"features": {"assets": True, "timeLocks": True, "htlc": False, "swaps": True}})
    # a lock made at a late height
    case("apply", s, {"height": 4_294_967_290, "slot": 4_294_967_290, "finalized_height": 0}, hl(8, "alice", 5000, 2 ** 32 - 1), "htlc_expiry_too_soon",
         "HTLC_LOCK: height plus minimum above the u32 range is computed without wrapping")

    # --- HTLC_CLAIM and HTLC_REFUND -----------------------------------------------------------------------------
    sh = base_setup(extra=lock_setup("htlc", htlc_expiry=200))
    wh, hids = lock_ids(sh)
    lid = hids[0].hex()
    hc = lambda nonce, sender, escrow=lid, secret="11" * 32, asset=GOLD, **kw: T("htlc_claim", sender, nonce, {"asset": asset, "escrow_id": escrow, "secret": secret}, **kw)
    hr = lambda nonce, sender, escrow=lid, asset=GOLD, **kw: T("htlc_refund", sender, nonce, {"asset": asset, "escrow_id": escrow}, **kw)
    fin = lambda f, h=20, **kw: {"height": h, "slot": h, "finalized_height": f, **kw}
    case("apply", sh, fin(0), hc(6, "bob"), "ok", "HTLC_CLAIM: before the expiry")
    case("apply", sh, fin(199), hc(6, "bob"), "ok", "HTLC_CLAIM: the finalized height one below the expiry")
    case("apply", sh, fin(200), hc(6, "bob"), "htlc_expired", "HTLC_CLAIM: the finalized height equal to the expiry")
    case("apply", sh, fin(5000), hc(6, "bob"), "htlc_expired", "HTLC_CLAIM: the expiry is long final")
    case("apply", sh, fin(0, h=500), hc(6, "bob"), "ok", "HTLC_CLAIM: a block above the expiry height while the expiry is not final")
    case("apply", sh, fin(0, h=200), hc(6, "bob"), "ok", "HTLC_CLAIM: a block at the expiry height")
    case("apply", sh, fin(0), hc(6, "carol"), "ok", "HTLC_CLAIM: a third party claims for the recipient")
    case("apply", sh, fin(0), hc(9, "alice"), "ok", "HTLC_CLAIM: the sender claims for the recipient")
    case("apply", sh, fin(0), hc(6, "bob", secret="12" * 32), "htlc_secret_mismatch", "HTLC_CLAIM: wrong secret")
    case("apply", sh, fin(300), hc(6, "bob", secret="12" * 32), "htlc_secret_mismatch", "HTLC_CLAIM: wrong secret is checked before the expiry")
    case("apply", sh, fin(0), hc(6, "bob", escrow="77" * 32), "escrow_entry_not_found", "HTLC_CLAIM: unknown lock")
    case("apply", sh, fin(0), hc(6, "bob", asset="ROOT"), "escrow_asset_mismatch", "HTLC_CLAIM: the lock holds another asset")
    case("apply", sh, fin(0), hc(6, "bob", fee="1"), "fee_too_low", "HTLC_CLAIM: fee below the floor")
    case("apply", sh, fin(0, paused=True), hc(6, "bob"), "ok", "HTLC_CLAIM: admitted during a pause")
    case("apply", sh, fin(0), hc(6, "bob"), "reserved_type", "HTLC_CLAIM: feature not active",
         params={"features": {"assets": True, "timeLocks": True, "htlc": False, "swaps": True}})
    st_ = base_setup(extra=lock_setup("time", 1))
    wt, tids = lock_ids(st_)
    case("apply", st_, fin(0), hc(6, "bob", escrow=tids[0].hex()), "escrow_kind_mismatch", "HTLC_CLAIM: the entry is a time lock")
    case("apply", st_, fin(0), hr(9, "alice", escrow=tids[0].hex()), "escrow_kind_mismatch", "HTLC_REFUND: the entry is a time lock")
    case("apply", sh, fin(200), hr(9, "alice"), "ok", "HTLC_REFUND: the finalized height equal to the expiry")
    case("apply", sh, fin(9999), hr(9, "alice"), "ok", "HTLC_REFUND: long after the expiry")
    case("apply", sh, fin(199), hr(9, "alice"), "htlc_not_expired", "HTLC_REFUND: the finalized height one below the expiry")
    case("apply", sh, fin(0, h=5000), hr(9, "alice"), "htlc_not_expired", "HTLC_REFUND: the block is far above the expiry but the expiry is not final")
    case("apply", sh, fin(200), hr(6, "bob"), "not_lock_sender", "HTLC_REFUND: the recipient cannot refund")
    case("apply", sh, fin(200), hr(6, "carol"), "not_lock_sender", "HTLC_REFUND: a third party cannot refund")
    case("apply", sh, fin(199), hr(6, "carol"), "not_lock_sender", "HTLC_REFUND: the sender check comes before the expiry check")
    case("apply", sh, fin(200), hr(9, "alice", escrow="77" * 32), "escrow_entry_not_found", "HTLC_REFUND: unknown lock")
    case("apply", sh, fin(200), hr(9, "alice", asset="ROOT"), "escrow_asset_mismatch", "HTLC_REFUND: the lock holds another asset")
    case("apply", sh, fin(200, paused=True), hr(9, "alice"), "ok", "HTLC_REFUND: admitted during a pause")
    case("apply", sh, fin(200), hr(9, "alice", fee="1"), "fee_too_low", "HTLC_REFUND: fee below the floor")
    case("apply", sh, fin(200), hr(9, "alice"), "reserved_type", "HTLC_REFUND: feature not active",
         params={"features": {"assets": True, "timeLocks": True, "htlc": False, "swaps": True}})
    s_claimed = base_setup(extra=lock_setup("htlc", htlc_expiry=200) + [{"block": {"height": 21, "slot": 21, "txs": [hc(6, "bob")]}}])
    case("apply", s_claimed, fin(200, h=30), hr(9, "alice"), "escrow_entry_not_found", "HTLC_REFUND: after a claim")
    case("apply", s_claimed, fin(0, h=30), hc(7, "bob"), "escrow_entry_not_found", "HTLC_CLAIM: a second claim")
    s_refunded = base_setup(extra=lock_setup("htlc", htlc_expiry=200) + [{"block": {"height": 22, "slot": 22, "finalized_height": 200, "txs": [hr(9, "alice")]}}])
    case("apply", s_refunded, fin(0, h=30), hc(6, "bob"), "escrow_entry_not_found", "HTLC_CLAIM: after a refund")
    case("apply", s_refunded, fin(200, h=30), hr(10, "alice"), "escrow_entry_not_found", "HTLC_REFUND: a second refund")

    # --- authentication variants ------------------------------------------------------------------------------
    keys2 = lambda: [{"auth": {"account": "bob", "kind": "key2", "keys": ["bob", "bob2"], "nonce": 5}}]
    ms23 = lambda: [{"auth": {"account": "bob", "kind": "multisig", "threshold": 2, "keys": ["m1", "m2", "m3"], "nonce": 5}}]
    ms35 = lambda: [{"auth": {"account": "bob", "kind": "multisig", "threshold": 3, "keys": ["m1", "m2", "m3", "m4", "m5"], "nonce": 5}}]
    ops_ = {
        "ASSET_CREATE": lambda signers: create(mini, 6, "bob", signers=signers),
        "TIME_LOCK_TRANSFER": lambda signers: tl(6, "bob", [en("carol", 100, 21)], signers=signers),
        "HTLC_LOCK": lambda signers: hl(6, "bob", 500, 100, signers=signers),
    }
    variants = [
        ("key", [], [{"member": 0}], "ok"), ("key", [], [{"member": 0}, {"member": 1, "key": "bob2"}], "witness_members"),
        ("key2", keys2(), [{"member": 0}, {"member": 1, "key": "bob2"}], "ok"),
        ("key2", keys2(), [{"member": 0}], "witness_members"), ("key2", keys2(), [{"member": 1, "key": "bob2"}], "witness_members"),
        ("key2", keys2(), [{"member": 0}, {"member": 1, "key": "bob2", "valid": False}], "bad_signature"),
        ("key2", keys2(), [{"member": 0, "valid": False}, {"member": 1, "key": "bob2"}], "bad_signature"),
        ("key2", keys2(), [{"member": 0}, {"member": 1, "key": "carol"}], "bad_signature"),
        ("2-of-3", ms23(), [{"member": 0, "key": "m1"}, {"member": 2, "key": "m3"}], "ok"),
        ("2-of-3", ms23(), [{"member": 1, "key": "m2"}, {"member": 2, "key": "m3"}], "ok"),
        ("2-of-3", ms23(), [{"member": 0, "key": "m1"}, {"member": 1, "key": "m2"}, {"member": 2, "key": "m3"}], "ok"),
        ("2-of-3", ms23(), [{"member": 0, "key": "m1"}], "witness_members"),
        ("2-of-3", ms23(), [{"member": 0, "key": "m1"}, {"member": 3, "key": "m3"}], "witness_members"),
        ("2-of-3", ms23(), [{"member": 0, "key": "m1"}, {"member": 2, "key": "m1"}], "bad_signature"),
        ("2-of-3", ms23(), [{"member": 0, "key": "m1"}, {"member": 2, "key": "m3", "valid": False}], "bad_signature"),
        ("3-of-5", ms35(), [{"member": 0, "key": "m1"}, {"member": 2, "key": "m3"}, {"member": 4, "key": "m5"}], "ok"),
        ("3-of-5", ms35(), [{"member": 0, "key": "m1"}, {"member": 2, "key": "m3"}], "witness_members"),
        ("3-of-5", ms35(), [{"member": 0, "key": "m1"}, {"member": 1, "key": "m2"}, {"member": 2, "key": "m3"}, {"member": 3, "key": "m4"},
                            {"member": 4, "key": "m5"}], "ok"),
    ]
    for opname, mk in ops_.items():
        for label, extra, signers, expect in variants:
            case("apply", base_setup(extra=extra), CTX, mk(signers), expect, f"{opname}: {label} account, members {[x['member'] for x in signers]}"
                 + ("" if expect == "ok" else " is refused"))
    # pause and activation across every operation
    s = base_setup(extra=lock_setup("time", 1) + [blk(9, T("htlc_lock", "alice", 9, {"asset": GOLD, "recipient": "bob", "amount": "5", "secret": "11" * 32, "expiry_height": 100}))])
    w, eids = lock_ids(s)
    tlock = [e for e in w.state.escrow.values() if e.kind == "time_lock"][0].id.hex()
    hlock = [e for e in w.state.escrow.values() if e.kind == "htlc"][0].id.hex()
    pause_ops = {
        "asset_create": create(mini, 6, "bob"), "asset_metadata_update": upd(10, md=None),
        "authority_propose": prop(10, "alice", 0, "bob"), "authority_accept": acc(6, "bob", 0), "authority_cancel": can(10, "alice", 0),
        "authority_renounce": ren(10, "alice", 0), "time_lock_transfer": tl(6, "bob", [en("carol", 100, 21)]),
        "time_lock_claim": cl(6, "bob", [tlock]), "htlc_lock": hl(6, "bob", 5, 100),
        "htlc_claim": hc(6, "bob", escrow=hlock), "htlc_refund": hr(10, "alice", escrow=hlock),
        "transfer": tr(6, "bob", "ROOT", [it("carol", 1)]), "burn": bu(6, "bob", GOLD, 1),
        "asset_exit": ex(6, "bob", GOLD, 1),
    }
    for name, tdesc in pause_ops.items():
        paused_ctx = {"height": 300, "slot": 300, "finalized_height": 150, "paused": True}
        expect = "ok" if name in ("htlc_claim", "htlc_refund") else "paused"
        if name == "htlc_claim":
            paused_ctx["finalized_height"] = 50
        if name == "htlc_refund":
            paused_ctx["finalized_height"] = 150
        case("apply", s, paused_ctx, tdesc, expect, f"pause filter: {name} is {'admitted' if expect == 'ok' else 'refused'}")
    # (a refund at finalized 150 of a lock that expires at 100: the lock expired and is final)
    # --- the common checks on every operation ----------------------------------------------------------------
    s_all = base_setup(extra=lock_setup("time", 1) + [blk(9, T("htlc_lock", "alice", 9, {"asset": GOLD, "recipient": "bob", "amount": "5", "secret": "11" * 32, "expiry_height": 100})),
                                                       blk(10, prop(10, "alice", 0, "bob"))])
    w_all, _ = lock_ids(s_all)
    tl_id = [e for e in w_all.state.escrow.values() if e.kind == "time_lock"][0].id.hex()
    hl_id = [e for e in w_all.state.escrow.values() if e.kind == "htlc"][0].id.hex()
    valid = {
        "asset_create": (create(mini, 6, "bob"), {}),
        "asset_metadata_update": (upd(11, md=None), {}),
        "authority_propose": (prop(11, "alice", 0, "carol"), {}),
        "authority_accept": (acc(6, "bob", 0), {}),
        "authority_cancel": (can(11, "alice", 0), {}),
        "authority_renounce": (ren(11, "alice", 0), {}),
        "time_lock_transfer": (tl(6, "bob", [en("carol", 100, 21)]), {}),
        "time_lock_claim": (cl(6, "bob", [tl_id]), {"height": 200, "slot": 200}),
        "htlc_lock": (hl(6, "bob", 5, 100), {}),
        "htlc_claim": (hc(6, "bob", escrow=hl_id), {}),
        "htlc_refund": (hr(11, "alice", escrow=hl_id), {"height": 200, "slot": 200, "finalized_height": 150}),
        "transfer": (tr(6, "bob", GOLD, [it("carol", 5)]), {}),
        "burn": (bu(6, "bob", GOLD, 5), {}),
        "asset_exit": (ex(6, "bob", GOLD, 5, memo="to:chain-a:addr1"), {}),
        "swap": (T("swap", "carol", 6, {"offer": {"maker": "bob", "give_asset": GOLD, "give_amount": "5", "want_asset": "ROOT",
                                                    "want_amount": "5", "expiry_height": 100, "maker_nonce": 5}}), {}),
    }
    GHOST = {"asset_metadata_update": "not_authority_holder", "authority_propose": "not_authority_holder", "authority_cancel": "not_authority_holder",
             "authority_renounce": "not_authority_holder", "authority_accept": "not_pending_holder", "htlc_refund": "not_lock_sender"}
    feature_of = {"asset_create": "assets", "asset_metadata_update": "assets", "authority_propose": "assets", "authority_accept": "assets",
                  "authority_cancel": "assets", "authority_renounce": "assets", "time_lock_transfer": "timeLocks", "time_lock_claim": "timeLocks",
                  "htlc_lock": "htlc", "htlc_claim": "htlc", "htlc_refund": "htlc", "swap": "swaps", "asset_exit": "assets"}
    for kind, (tdesc, over) in valid.items():
        c = {**CTX, **over}
        case("apply", s_all, c, tdesc, "ok", f"{kind}: the valid transaction every variant below departs from")
        case("apply", s_all, c, {**tdesc, "nonce": tdesc["nonce"] - 1}, "bad_nonce", f"{kind}: nonce one too low")
        case("apply", s_all, c, {**tdesc, "nonce": tdesc["nonce"] + 1}, "bad_nonce", f"{kind}: nonce one too high")
        case("apply", s_all, c, {**tdesc, "nonce": 0}, "nonce_zero", f"{kind}: nonce zero (decode)")
        case("apply", s_all, {**c, "height": 1, "slot": 1}, tdesc, "genesis_type_not_allowed", f"{kind}: in the genesis block")
        case("apply", s_all, {**c, "height": 1, "slot": 1}, {**tdesc, "nonce": 0}, "genesis_type_not_allowed", f"{kind}: in the genesis block with nonce zero (the type decides before any later field is read)")
        case("apply", s_all, c, {**tdesc, "sender": "ghost", "nonce": 2}, "bad_nonce", f"{kind}: the sender has never received, nonce 2 (an account without a key can only send nonce 1)")
        case("apply", s_all, c, {**tdesc, "sender": "ghost", "nonce": 1}, GHOST.get(kind, "insufficient_balance"),
             f"{kind}: the sender has never received, nonce 1 with its key carried (no separate refusal for a missing account)")
        case("apply", s_all, c, {**tdesc, "signers": [{"member": 0, "valid": False}]}, "bad_signature", f"{kind}: bad signature")
        case("apply", s_all, c, {**tdesc, "signers": [{"member": 0, "key": "zed"}]}, "bad_signature", f"{kind}: signed by a stranger")
        case("apply", s_all, c, {**tdesc, "signers": [{"member": 1}]}, "witness_members", f"{kind}: member 1 only")
        case("apply", s_all, c, {**tdesc, "signers": [{"member": 0, "carry": True}]}, "key_not_allowed", f"{kind}: a key carried after the first transaction (decode)")
        if kind != "burn":
            case("apply", s_all, c, {**tdesc, "fee_extra": -1}, "fee_too_low", f"{kind}: fee one base unit below the floor")
            case("apply", s_all, c, {**tdesc, "fee": "0"}, "fee_too_low", f"{kind}: fee zero")
        # the fee plus the ROOT amount moved is a checked sum (stage 4): the swap's want side moves 5 ROOT, so the sum overflows
        case("apply", s_all, c, {**tdesc, "fee": str(2 ** 128 - 1)}, "amount_overflow" if kind == "swap" else "insufficient_balance",
             f"{kind}: fee above the balance")
        case("apply", s_all, {**c, "paused": True}, tdesc, "ok" if kind in ("htlc_claim", "htlc_refund") else "paused", f"{kind}: during a pause")
        if kind in feature_of:
            feats = {"assets": True, "timeLocks": True, "htlc": True, "swaps": True}
            feats[feature_of[kind]] = False
            case("apply", s_all, c, tdesc, "reserved_type", f"{kind}: feature {feature_of[kind]} not active", params={"features": feats})
    # --- boundary sweeps ---------------------------------------------------------------------------------------
    for delta in (-2, -1, 0, 1, 2):
        slot = 20 + delta
        case("apply", s_all, CTX, tl(6, "bob", [en("carol", 100, slot)]), "ok" if slot > 20 else "unlock_not_in_future",
             f"TIME_LOCK_TRANSFER sweep: unlock slot {delta:+d} from the block's slot")
        case("apply", sl, at(100 + delta), cl(6, "bob", [u0]), "ok" if delta >= 0 else "time_lock_not_unlocked",
             f"TIME_LOCK_CLAIM sweep: block slot {delta:+d} from the unlock slot")
        case("apply", sh, fin(200 + delta), hc(6, "bob"), "ok" if delta < 0 else "htlc_expired",
             f"HTLC_CLAIM sweep: finalized height {delta:+d} from the expiry")
        case("apply", sh, fin(200 + delta), hr(9, "alice"), "ok" if delta >= 0 else "htlc_not_expired",
             f"HTLC_REFUND sweep: finalized height {delta:+d} from the expiry")
        case("apply", sh, fin(0, h=200 + delta), hc(6, "bob"), "ok", f"HTLC_CLAIM sweep: block height {delta:+d} from the expiry, nothing final")
    for minimum in (1, 10, 900):
        for delta in (-1, 0, 1):
            case("apply", base_setup(), CTX, hl(8, "alice", 5, 20 + minimum + delta), "ok" if delta >= 0 else "htlc_expiry_too_soon",
                 f"HTLC_LOCK sweep: expiry {delta:+d} from height plus a minimum of {minimum}", params={"min_lock_blocks": minimum})
    for dec, aid, holder_label, nonce in ((0, "native:dave:6", "dave", 7), (2, GOLD, "bob", 6), (18, "native:erin:6", "erin", 7)):
        minimum = 10 ** dec
        for delta in (-1, 0, 1):
            amt = minimum + delta
            case("apply", s_d0, CTX, tl(nonce, holder_label, [en("carol", amt, 21)], asset=aid), "ok" if delta >= 0 else ("amount_zero" if amt == 0 else "entry_below_minimum"),
                 f"TIME_LOCK_TRANSFER sweep: {dec} decimals, entry {delta:+d} from one whole unit")
    for k, amt in enumerate((1, 2, 2 ** 64, 2 ** 127, 2 ** 128 - 1)):
        case("apply", s_big, CTX, tl(7, "dave", [en("carol", amt, 21)], asset="native:dave:6"), "ok", f"TIME_LOCK_TRANSFER sweep: an amount of {amt}")
        case("apply", s_big, CTX, hl(7, "dave", amt, 100, asset="native:dave:6"), "ok", f"HTLC_LOCK sweep: an amount of {amt}")
        case("apply", s_big, CTX, bu(7, "dave", "native:dave:6", amt), "ok", f"BURN sweep: an amount of {amt}")
        case("apply", s_big, CTX, ex(7, "dave", "native:dave:6", amt), "ok", f"ASSET_EXIT sweep: an amount of {amt}")
    # --- overflow of the escrow total by a well-formed amount ---------------------------------------------------
    s_ov = base_setup(extra=[blk(8, T("asset_create", "dave", 6, {"name": "Ten", "symbol": "TEN", "decimals": 0, "supply": "10", "metadata": None})),
                              blk(9, T("htlc_lock", "dave", 7, {"asset": "native:dave:6", "recipient": "bob", "amount": "1", "secret": "11" * 32, "expiry_height": 100}))])
    case("apply", s_ov, CTX, hl(8, "dave", 2 ** 128 - 1, 100, asset="native:dave:6"), "amount_overflow", "HTLC_LOCK: the escrow total plus a well-formed amount overflows")
    case("apply", s_ov, CTX, hl(8, "dave", 9, 100, asset="native:dave:6"), "ok", "HTLC_LOCK: the rest of the supply")
    case("apply", s_ov, CTX, hl(8, "dave", 10, 100, asset="native:dave:6"), "insufficient_balance", "HTLC_LOCK: one above the balance with escrow open")
    case("apply", s_ov, CTX, tl(8, "dave", [en("carol", 2 ** 128 - 1, 21)], asset="native:dave:6"), "amount_overflow", "TIME_LOCK_TRANSFER: the escrow total plus a single entry overflows")
    case("apply", s_ov, CTX, tl(8, "dave", [en("carol", 9, 21)], asset="native:dave:6"), "ok", "TIME_LOCK_TRANSFER: the rest of the supply")
    # --- creation sweeps ---------------------------------------------------------------------------------------
    s0 = base_setup()
    for dec in range(19):
        case("apply", s0, CTX, create({"name": "D", "symbol": "D", "decimals": dec, "supply": str(10 ** dec), "metadata": None}, 8), "ok",
             f"ASSET_CREATE sweep: {dec} decimals, a supply of one whole unit")
    for n in (1, 2, 31, 32):
        case("apply", s0, CTX, create({"name": "n" * n, "symbol": "S", "decimals": 0, "supply": "1", "metadata": None}, 8), "ok", f"ASSET_CREATE sweep: a name of {n} bytes")
    for n in (1, 11, 12):
        case("apply", s0, CTX, create({"name": "N", "symbol": "S" * n, "decimals": 0, "supply": "1", "metadata": None}, 8), "ok", f"ASSET_CREATE sweep: a symbol of {n} bytes")
    for n in (2, 255, 256):
        case("apply", s0, CTX, tr(6, "bob", "ROOT", [it(f"r{i}", 1) for i in range(n)]) if n <= 256 else None, "ok", f"TRANSFER sweep: {n} recipients")
    for n in (1, 2, 50):
        ent = [en(f"c{i}", 100, 21 + i) for i in range(n)]
        sc = base_setup(extra=[blk(8, T("time_lock_transfer", "alice", 8, {"asset": GOLD, "entries": [{"amount": "100", "recipient": "bob", "unlock_slot": 30 + i} for i in range(n)]}))])
        wc, ecs = lock_ids(sc)
        case("apply", sc, {"height": 100, "slot": 100, "finalized_height": 0}, cl(6, "bob", [e.hex() for e in ecs]), "ok", f"TIME_LOCK_CLAIM sweep: a batch of {n}")
    case("apply", s0, CTX, cl(6, "bob", [bytes([i]).hex() * 32 for i in range(256)]), "escrow_entry_not_found", "TIME_LOCK_CLAIM sweep: 256 unknown ids")
    case("apply", s0, CTX, cl(6, "bob", [bytes([i % 200]).hex() * 32 for i in range(257)]), "count_out_of_range", "TIME_LOCK_CLAIM sweep: 257 ids (decode)")
    # --- short chains with digests ---------------------------------------------------------------------------
    chain = lambda note, blocks, setup=None, **kw: C.chain(setup or base_setup(), blocks, note, **kw)
    bk = lambda h, *txs, **kw: {"height": h, "slot": h, "finalized_height": kw.get("f", 0), **({"paused": True} if kw.get("paused") else {}), "txs": list(txs)}
    chain("an asset is created, split, locked, claimed and burned: every non-ROOT balance leaves the map and the escrow section disappears", [
        bk(20, T("asset_create", "bob", 6, {"name": "Bob", "symbol": "BOB", "decimals": 0, "supply": "100", "metadata": None})),
        bk(21, T("transfer", "bob", 7, {"asset": "native:bob:6", "items": [it("carol", 40), it("dave", 60)]})),
        bk(22, T("time_lock_transfer", "carol", 6, {"asset": "native:bob:6", "entries": [en("erin", 10, 30), en("erin", 30, 31)]})),
        bk(31, T("time_lock_claim", "erin", 6, {"asset": "native:bob:6", "ids": ["@entry:carol:6:0", "@entry:carol:6:1"]})),
        bk(32, T("burn", "erin", 7, {"asset": "native:bob:6", "amount": "40"}), T("burn", "dave", 6, {"asset": "native:bob:6", "amount": "60"})),
        bk(33, T("burn", "carol", 7, {"asset": "native:bob:6", "amount": "0"})),
    ])
    chain("three locks: one claimed in time, one refunded after its expiry is final (a later claim finds nothing), one claimed just before its expiry is final (a later refund finds nothing)", [
        bk(20, T("htlc_lock", "alice", 8, {"asset": GOLD, "recipient": "bob", "amount": "700", "secret": "22" * 32, "expiry_height": 60}),
           T("htlc_lock", "alice", 9, {"asset": "ROOT", "recipient": "carol", "amount": str(5 * ROOT), "secret": "33" * 32, "expiry_height": 61}),
           T("htlc_lock", "alice", 10, {"asset": GOLD, "recipient": "dave", "amount": "9", "secret": "55" * 32, "expiry_height": 62})),
        bk(25, T("htlc_claim", "dave", 6, {"asset": GOLD, "escrow_id": "@htlc:alice:8", "secret": "22" * 32})),
        bk(70, T("htlc_refund", "alice", 11, {"asset": "ROOT", "escrow_id": "@htlc:alice:9"}), f=61),
        bk(71, T("htlc_claim", "carol", 6, {"asset": "ROOT", "escrow_id": "@htlc:alice:9", "secret": "33" * 32}), f=61),
        bk(72, T("htlc_claim", "carol", 6, {"asset": GOLD, "escrow_id": "@htlc:alice:10", "secret": "55" * 32}), f=61),
        bk(73, T("htlc_refund", "alice", 12, {"asset": GOLD, "escrow_id": "@htlc:alice:10"}), f=62),
    ])
    chain("the supply of an asset never grows: three creations, three burns", [
        bk(20 + i, T("asset_create", "alice", 8 + i, {"name": f"A{i}", "symbol": f"A{i}", "decimals": i, "supply": str(10 ** (i + 3)), "metadata": None}))
        for i in range(3)] + [bk(30 + i, T("burn", "alice", 11 + i, {"asset": f"native:alice:{8 + i}", "amount": str(10 ** (i + 3))})) for i in range(3)])
    chain("authority hand-over, replacement, cancellation and renounce, then a metadata update by whoever is left", [
        bk(20, T("authority_propose", "alice", 8, {"asset": GOLD, "role": 0, "holder": "bob"})),
        bk(21, T("authority_propose", "alice", 9, {"asset": GOLD, "role": 0, "holder": "carol"})),
        bk(22, T("authority_accept", "bob", 6, {"asset": GOLD, "role": 0})),
        bk(23, T("authority_accept", "carol", 6, {"asset": GOLD, "role": 0})),
        bk(24, T("asset_metadata_update", "alice", 10, {"asset": GOLD, "metadata": None})),
        bk(25, T("asset_metadata_update", "carol", 7, {"asset": GOLD, "metadata": None})),
        bk(26, T("authority_renounce", "carol", 8, {"asset": GOLD, "role": 0})),
        bk(27, T("asset_metadata_update", "carol", 9, {"asset": GOLD, "metadata": MD})),
    ])
    chain("a fee-only block, a pause that admits a claim and refuses a transfer, and a block of refused transactions", [
        bk(20, T("transfer", "bob", 6, {"asset": "ROOT", "items": [it("carol", 1)]})),
        bk(21, T("htlc_lock", "alice", 8, {"asset": GOLD, "recipient": "bob", "amount": "5", "secret": "44" * 32, "expiry_height": 400})),
        bk(22, T("transfer", "bob", 7, {"asset": "ROOT", "items": [it("carol", 1)]}), paused=True),
        bk(22, T("htlc_claim", "bob", 7, {"asset": GOLD, "escrow_id": "@htlc:alice:8", "secret": "44" * 32}), paused=True),
        bk(23, T("transfer", "bob", 8, {"asset": "ROOT", "items": [it("carol", 1)]})),
    ])
    for n in (2, 3):
        chain(f"{n} time-locked transfers with the same recipients: entry ids stay distinct and the escrow total adds up", [
            bk(20 + i, T("time_lock_transfer", "bob", 6 + i, {"asset": GOLD, "entries": [en("carol", 100, 40), en("dave", 100, 40)]})) for i in range(n)]
            + [bk(50, T("time_lock_claim", "erin", 6, {"asset": GOLD, "ids": [f"@entry:bob:{6 + i}:{j}" for i in range(n) for j in range(2)]}))])
    chain("a creation at the very first transaction of an account, then a sale of the new asset", [
        bk(20, T("asset_create", "zed", 1, {"name": "Zed", "symbol": "ZED", "decimals": 0, "supply": "10", "metadata": None})),
        bk(21, T("transfer", "zed", 2, {"asset": "native:zed:1", "items": [it("bob", 3)]})),
        bk(22, T("burn", "bob", 6, {"asset": "native:zed:1", "amount": "3"})),
    ], setup=base_setup(extra=[{"fund": {"account": "zed", "amount": str(200 * ROOT)}}]))
    rules_creation_and_exit(C)
    from . import vectors_checks
    vectors_checks.keys_of_transactions(C)
    vectors_checks.order_of_checks(C)
    return C


# ---------------------------------------------------------------------------------------------------------
# the distribution list of a creation, and the exit

def rules_creation_and_exit(C):
    from .desc import addr
    case = C.case
    T_ = T
    blk = lambda h, *txs: {"block": {"height": h, "slot": h, "txs": list(txs)}}
    srt = lambda pairs: [{"recipient": r, "amount": str(a)} for r, a in sorted(pairs, key=lambda p: addr(p[0]))]
    base_body = {"name": "Listed", "symbol": "LST", "decimals": 0, "supply": "1000", "metadata": None}
    mk = lambda dist, nonce=8, sender="alice", supply="1000", **kw: T_(
        "asset_create", sender, nonce, {**base_body, "supply": supply, "distribution": dist}, **kw)
    s = base_setup()
    new_id = "native:alice:8"
    # --- accepted lists ----------------------------------------------------------------------------------
    case("apply", s, CTX, mk([]), "ok", "ASSET_CREATE list: an empty list credits the whole supply to the creator")
    case("apply", s, CTX, mk(srt([("bob", 100)])), "ok", "ASSET_CREATE list: one entry, the creator keeps the remainder")
    case("apply", s, CTX, mk(srt([("bob", 100), ("carol", 200), ("dave", 300)])), "ok", "ASSET_CREATE list: three entries to accounts that exist")
    case("apply", s, CTX, mk(srt([("newcomer1", 100), ("newcomer2", 200)])), "ok", "ASSET_CREATE list: entries to addresses with no account create the accounts")
    case("apply", s, CTX, mk(srt([("alice", 100), ("bob", 100)])), "ok", "ASSET_CREATE list: the creator is listed, its entry adds to the remainder")
    case("apply", s, CTX, mk(srt([("alice", 1000)])), "ok", "ASSET_CREATE list: the creator is listed for the whole supply")
    case("apply", s, CTX, mk(srt([("bob", 1000)])), "ok", "ASSET_CREATE list: the whole supply listed to another account, the creator holds none")
    case("apply", s, CTX, mk(srt([("bob", 999)])), "ok", "ASSET_CREATE list: one base unit remains with the creator")
    case("apply", s, CTX, mk(srt([("bob", 500), ("carol", 500)])), "ok", "ASSET_CREATE list: the sum equals the supply")
    case("apply", s, CTX, mk(srt([("bob", 1)]), supply="1"), "ok", "ASSET_CREATE list: a supply of one base unit listed whole")
    case("apply", s, CTX, mk(srt([("bob", 2 ** 127), ("carol", 2 ** 127 - 1)]), supply=str(2 ** 128 - 1)), "ok",
         "ASSET_CREATE list: a supply of 2^128 - 1 in two parts")
    case("apply", s, CTX, mk(srt([("bob", 2 ** 128 - 1)]), supply=str(2 ** 128 - 1)), "ok", "ASSET_CREATE list: the largest amount, listed whole")
    for n in (1, 2, 16, 255, 256):
        case("apply", s, CTX, mk(srt([(f"holder{i}", i + 1) for i in range(n)]), supply=str(n * (n + 1) // 2 + 7)), "ok",
             f"ASSET_CREATE list: {n} entries to new accounts")
    case("apply", s, CTX, mk(srt([(f"holder{i}", 1) for i in range(256)]), supply="256"), "ok", "ASSET_CREATE list: 256 entries use the whole supply, the creator holds none")
    # --- refused lists (decode) -----------------------------------------------------------------------
    case("apply", s, CTX, mk(srt([(f"holder{i}", 1) for i in range(257)]), supply="1000"), "count_out_of_range", "ASSET_CREATE list: 257 entries (decode)")
    two = srt([("bob", 10), ("carol", 10)])
    case("apply", s, CTX, mk(two[::-1]), "invalid_distribution", "ASSET_CREATE list: recipients out of order (decode)")
    case("apply", s, CTX, mk([two[0], two[0]]), "invalid_distribution", "ASSET_CREATE list: the same recipient twice (decode)")
    case("apply", s, CTX, mk(srt([("bob", 0)])), "invalid_distribution", "ASSET_CREATE list: an amount of zero (decode)")
    case("apply", s, CTX, mk([{"recipient": two[0]["recipient"], "amount": "5"}, {"recipient": two[1]["recipient"], "amount": "0"}]),
         "invalid_distribution", "ASSET_CREATE list: a zero amount in the second entry (decode)")
    case("apply", s, CTX, mk(srt([("bob", 1001)])), "distribution_exceeds_supply", "ASSET_CREATE list: one entry above the supply (decode)")
    case("apply", s, CTX, mk(srt([("bob", 500), ("carol", 501)])), "distribution_exceeds_supply", "ASSET_CREATE list: the sum is one above the supply (decode)")
    case("apply", s, CTX, mk(srt([("bob", 2 ** 128 - 1), ("carol", 2 ** 128 - 1)]), supply=str(2 ** 128 - 1)), "distribution_exceeds_supply",
         "ASSET_CREATE list: the sum is above 2^128 (checked, not wrapped) (decode)")
    case("apply", s, CTX, mk([{"recipient": two[0]["recipient"], "amount": "2000"}, {"recipient": two[1]["recipient"], "amount": "0"}]),
         "distribution_exceeds_supply", "ASSET_CREATE list: the sum is judged as each entry is read, before the next entry's amount")
    case("apply", s, CTX, mk([{"recipient": two[1]["recipient"], "amount": "5"}, {"recipient": two[0]["recipient"], "amount": "2000"}]),
         "invalid_distribution", "ASSET_CREATE list: the order of an entry is judged before its amount is summed")
    # --- the rest of the rules still apply ----------------------------------------------------------------
    case("apply", s, CTX, mk(srt([("bob", 1)]), fee="1"), "fee_too_low", "ASSET_CREATE list: the fee floor still applies")
    w0 = World().setup(s)
    from .desc import build_tx
    floor_small = build_tx(mk([]), w0.params).fee
    floor_256 = build_tx(mk(srt([(f"holder{i}", 1) for i in range(256)]), supply="256"), w0.params).fee
    case("apply", s, CTX, mk(srt([(f"holder{i}", 1) for i in range(256)]), supply="256", fee=str(floor_256)), "ok",
         "ASSET_CREATE list: a 256-entry creation pays exactly its floor (the list is priced by its bytes)")
    case("apply", s, CTX, mk(srt([(f"holder{i}", 1) for i in range(256)]), supply="256", fee=str(floor_256 - 1)), "fee_too_low",
         "ASSET_CREATE list: a 256-entry creation one base unit below its floor")
    case("apply", s, CTX, mk(srt([(f"holder{i}", 1) for i in range(256)]), supply="256", fee=str(floor_small)), "fee_too_low",
         "ASSET_CREATE list: the floor of an empty list is too little for 256 entries")
    case("apply", s, {**CTX, "paused": True}, mk(srt([("bob", 1)])), "paused", "ASSET_CREATE list: during a pause")
    # --- ASSET_EXIT ---------------------------------------------------------------------------------------
    ex = lambda nonce, sender, asset, amount, **kw: T_("asset_exit", sender, nonce, {"asset": asset, "amount": str(amount)}, **kw)
    # bob holds 1,000,000 of GOLD (nonce 5 -> next 6)
    case("apply", s, CTX, ex(6, "bob", GOLD, 400000, memo="chain-a:addr-1"), "ok", "ASSET_EXIT: part of a balance, with a memo")
    case("apply", s, CTX, ex(6, "bob", GOLD, 1000000, memo="chain-a:addr-1"), "ok", "ASSET_EXIT: the whole balance (the balance entry leaves the map)")
    case("apply", s, CTX, ex(6, "bob", GOLD, 1), "ok", "ASSET_EXIT: one base unit, no memo")
    case("apply", s, CTX, ex(6, "bob", GOLD, 5, memo="m" * 255), "ok", "ASSET_EXIT: a memo of 255 bytes")
    case("apply", s, CTX, ex(6, "bob", GOLD, 5, memo="\u00e9\u4e2d\U0001F600"), "ok", "ASSET_EXIT: a memo of multi-byte text")
    case("apply", s, CTX, ex(6, "bob", GOLD, 5, memo="0x" + "ab" * 20), "ok", "ASSET_EXIT: a destination written as hex text")
    case("apply", s, CTX, ex(6, "bob", GOLD, 5, memo_hex="ff"), "bad_utf8", "ASSET_EXIT: a memo that is not UTF-8 is refused by the envelope")
    case("apply", s, CTX, ex(6, "bob", GOLD, 1000001), "insufficient_balance", "ASSET_EXIT: one above the balance")
    case("apply", s, CTX, ex(6, "bob", GOLD, 0), "invalid_exit_amount", "ASSET_EXIT: an amount of zero (decode)")
    case("apply", s, CTX, ex(6, "bob", "native:alice:99", 1), "asset_not_found", "ASSET_EXIT: an unregistered asset")
    case("apply", s, CTX, ex(6, "bob", "ROOT", 1), "root_cannot_exit", "ASSET_EXIT: ROOT never exits")
    case("apply", s, CTX, ex(6, "bob", "ROOT", 10 ** 18), "root_cannot_exit", "ASSET_EXIT: ROOT, an amount the sender holds")
    case("apply", s, CTX, ex(6, "bob", "ROOT", 2 ** 128 - 1), "root_cannot_exit", "ASSET_EXIT: ROOT, more than the sender holds (ROOT is judged first)")
    case("apply", s, CTX, ex(6, "bob", "ROOT", 0), "invalid_exit_amount", "ASSET_EXIT: ROOT with an amount of zero (the decoder answers first)")
    case("apply", s, CTX, ex(6, "bob", "ROOT", 1, memo="chain-a:addr-1"), "root_cannot_exit", "ASSET_EXIT: ROOT with a memo")
    case("apply", s, CTX, ex(6, "bob", GOLD, 5, fee="1"), "fee_too_low", "ASSET_EXIT: an exit pays the ordinary fee")
    case("apply", s, CTX, ex(6, "bob", GOLD, 5, fee=str(2 ** 128 - 1)), "insufficient_balance", "ASSET_EXIT: a fee above the ROOT balance")
    case("apply", s, CTX, ex(6, "bob", "ROOT", 5, fee=str(2 ** 128 - 1)), "root_cannot_exit", "ASSET_EXIT: ROOT is refused before the fee is judged")
    case("apply", s, CTX, ex(7, "bob", "ROOT", 5), "root_cannot_exit", "ASSET_EXIT: ROOT is refused before the nonce is judged")
    case("apply", s, CTX, ex(6, "bob", "ROOT", 5, fee="1"), "root_cannot_exit", "ASSET_EXIT: ROOT is refused before the fee floor is judged")
    case("apply", s, CTX, ex(6, "nobody", GOLD, 5), "bad_nonce", "ASSET_EXIT: the sender has never received, nonce 6 (an account without a key can only send nonce 1)")
    case("apply", s, CTX, ex(1, "nobody", GOLD, 5), "insufficient_balance", "ASSET_EXIT: the sender has never received, nonce 1: it holds none of the asset")
    case("apply", s, CTX, ex(8, "alice", GOLD, 5), "ok", "ASSET_EXIT: the creator exits a part of its balance")
    case("apply", s, CTX, ex(8, "alice", GOLD, 10 ** 12 - 4000000), "ok", "ASSET_EXIT: the creator exits the whole remaining balance")
    s_ren = base_setup(extra=[blk(9, T_("authority_renounce", "alice", 8, {"asset": GOLD, "role": 0}))])
    case("apply", s_ren, CTX, ex(6, "bob", GOLD, 5), "ok", "ASSET_EXIT: reads no authority: the authority is renounced")
    s_pend = base_setup(extra=[blk(9, T_("authority_propose", "alice", 8, {"asset": GOLD, "role": 0, "holder": "bob"}))])
    case("apply", s_pend, CTX, ex(6, "carol", GOLD, 5), "ok", "ASSET_EXIT: reads no authority: a proposal is pending and the sender holds none")
    # locked units are not liquid
    s_lock = base_setup(extra=lock_setup("htlc"))
    case("apply", s_lock, CTX, ex(9, "alice", GOLD, 10 ** 12 - 1000000 * 4 - 5000), "ok", "ASSET_EXIT: the liquid balance beside a hash lock")
    case("apply", s_lock, CTX, ex(9, "alice", GOLD, 10 ** 12 - 1000000 * 4 - 5000 + 1), "insufficient_balance", "ASSET_EXIT: units in a hash lock are not liquid")
    # a created token from a list works in every other operation
    sl = base_setup(extra=[blk(8, mk(srt([("bob", 400), ("carol", 300)]), nonce=8))])
    case("apply", sl, CTX, ex(6, "bob", new_id, 400, memo="chain-a:addr-2"), "ok", "ASSET_EXIT: a token received from a creation list")
    case("apply", sl, CTX, ex(6, "bob", new_id, 401), "insufficient_balance", "ASSET_EXIT: one above the amount received from a list")
    case("apply", sl, CTX, T_("htlc_lock", "bob", 6, {"asset": new_id, "recipient": "carol", "amount": "100", "secret": "11" * 32, "expiry_height": 200}),
         "ok", "HTLC_LOCK: a token received from a creation list")
    case("apply", sl, CTX, T_("time_lock_transfer", "bob", 6, {"asset": new_id, "entries": [{"amount": "100", "recipient": "dave", "unlock_slot": 99}]}),
         "ok", "TIME_LOCK_TRANSFER: a token received from a creation list")
    # chains: counters stay apart and digests are recorded
    bk = lambda h, *txs, **kw: {"height": h, "slot": h, "finalized_height": kw.get("f", 0), **({"paused": True} if kw.get("paused") else {}), "txs": list(txs)}
    C.chain(s, [
        bk(20, mk(srt([("bob", 400), ("carol", 300), ("alice", 50)]), nonce=8)),
        bk(21, ex(6, "bob", new_id, 150, memo="chain-a:addr-3"), T_("burn", "carol", 6, {"asset": new_id, "amount": "100"})),
        bk(22, ex(7, "bob", new_id, 250, memo="chain-b:addr-4"), ex(7, "carol", new_id, 200, memo="chain-b:addr-5")),
        bk(23, ex(8, "bob", new_id, 1)),
        bk(24, ex(9, "alice", "ROOT", 1)),
    ], "a creation with a list, then exits and a burn: migrated_out and burned are counted apart, a spent balance leaves the map, ROOT cannot exit")
    C.chain(s, [
        bk(20, mk(srt([("bob", 100)]), nonce=8)),
        bk(21, T_("htlc_lock", "bob", 6, {"asset": new_id, "recipient": "carol", "amount": "60", "secret": "22" * 32, "expiry_height": 60})),
        bk(22, ex(7, "bob", new_id, 40, memo="chain-a:addr-6")),
        bk(23, ex(8, "bob", new_id, 1)),
        bk(25, T_("htlc_claim", "carol", 6, {"asset": new_id, "escrow_id": "@htlc:bob:6", "secret": "22" * 32})),
        bk(26, ex(7, "carol", new_id, 60, memo="chain-a:addr-7")),
    ], "a token from a creation list is locked, partly exited, claimed and exited by the claimant")
    C.chain(s, [
        bk(20, ex(6, "bob", GOLD, 10), paused=True),
        bk(21, ex(6, "bob", GOLD, 10)),
    ], "an exit during a pause is refused and the same exit after it is accepted")


def class_swap():
    C = Collector("ac-swap")
    case = C.case
    s = base_setup()
    off = lambda maker="bob", give=GOLD, want="ROOT", ga=500, wa=7 * ROOT, expiry=100, mn=5, signers=None, **kw: {
        "maker": maker, "give_asset": give, "give_amount": str(ga), "want_asset": want, "want_amount": str(wa),
        "expiry_height": expiry, "maker_nonce": mn, **({"signers": signers} if signers is not None else {}), **kw}
    sw = lambda nonce, taker, offer, **kw: T("swap", taker, nonce, {"offer": offer}, **kw)
    case("apply", s, CTX, sw(6, "carol", off()), "ok", "SWAP: an asset for ROOT between two accounts with keys")
    case("apply", s, CTX, sw(6, "carol", off(give="ROOT", ga=3 * ROOT, want=GOLD, wa=400)), "ok", "SWAP: ROOT for an asset")
    s2 = base_setup(extra=[blk_(8, T("asset_create", "dave", 6, {"name": "Silver", "symbol": "SLV", "decimals": 0, "supply": "1000", "metadata": None})),
                           blk_(9, T("transfer", "dave", 7, {"asset": "native:dave:6", "items": [{"amount": "100", "recipient": "carol"}]}))])
    case("apply", s2, CTX, sw(6, "carol", off(want="native:dave:6", wa=40)), "ok", "SWAP: an asset for another asset, ROOT is only the fee")
    s3 = base_setup(extra=[blk_(8, T("asset_create", "dave", 6, {"name": "Listed", "symbol": "LST", "decimals": 0, "supply": "1000", "metadata": None,
                                      "distribution": [{"recipient": "carol", "amount": "100"}]}))])
    case("apply", s3, CTX, sw(6, "carol", off(give="native:dave:6", ga=100, want="ROOT", wa=ROOT, maker="carol", mn=5)), "swap_self_trade",
         "SWAP: a token received from a creation list, offered by its holder, cannot be taken by the same account")
    case("apply", s3, CTX, sw(6, "bob", off(give="native:dave:6", ga=100, want="ROOT", wa=ROOT, maker="carol", mn=5)), "ok",
         "SWAP: a token received from a creation list is sold for ROOT")
    case("apply", s, CTX, sw(6, "carol", off(ga=1000000, wa=1)), "ok", "SWAP: the maker gives everything (the balance entry leaves the map)")
    case("apply", s, CTX, sw(6, "carol", off(ga=1, wa=1)), "ok", "SWAP: one base unit each way")
    case("apply", s, CTX, sw(6, "carol", off(maker="alice", mn=7, give="ROOT", ga=ROOT, want=GOLD, wa=1)), "ok", "SWAP: ROOT for an asset the taker holds")
    case("apply", s, CTX, sw(6, "bob", off(maker="bob")), "swap_self_trade", "SWAP: the maker takes its own offer")
    case("apply", s, CTX, sw(6, "carol", off(maker="nobody3")), "offer_nonce_mismatch", "SWAP: the maker has no account and signed nonce 5")
    case("apply", s, CTX, sw(6, "carol", off(mn=4)), "offer_nonce_mismatch", "SWAP: the maker's nonce moved on (stale offer)")
    case("apply", s, CTX, sw(6, "carol", off(mn=6)), "offer_nonce_mismatch", "SWAP: the offer names a future nonce")
    case("apply", s, CTX, sw(6, "carol", off(expiry=21)), "ok", "SWAP: the block is one below the expiry height")
    case("apply", s, CTX, sw(6, "carol", off(expiry=20)), "offer_expired", "SWAP: the block is at the expiry height")
    case("apply", s, CTX, sw(6, "carol", off(expiry=1)), "offer_expired", "SWAP: expired long ago")
    case("apply", s, CTX, sw(6, "carol", off(expiry=0)), "offer_expired", "SWAP: expiry zero")
    case("apply", s, CTX, sw(6, "carol", off(expiry=2 ** 32 - 1)), "ok", "SWAP: expiry at the u32 maximum")
    case("apply", s, CTX, sw(6, "carol", off(give="native:alice:99")), "asset_not_found", "SWAP: unregistered give asset")
    case("apply", s, CTX, sw(6, "carol", off(want="native:alice:99")), "asset_not_found", "SWAP: unregistered want asset")
    case("apply", s, CTX, sw(6, "carol", off(want=GOLD)), "swap_same_asset", "SWAP: the same asset on both sides (decode)")
    case("apply", s, CTX, sw(6, "carol", off(ga=0)), "amount_zero", "SWAP: zero give amount (decode)")
    case("apply", s, CTX, sw(6, "carol", off(wa=0)), "amount_zero", "SWAP: zero want amount (decode)")
    case("apply", s, CTX, sw(6, "carol", off(version=2)), "invalid_offer_version", "SWAP: offer version 2 (decode)")
    case("apply", s, CTX, sw(6, "carol", off(ga=1000001)), "maker_insufficient_balance", "SWAP: the maker holds one less than it gives")
    case("apply", s, CTX, sw(6, "carol", off(ga=1000000)), "ok", "SWAP: the maker gives exactly its balance")
    case("apply", s, CTX, sw(6, "carol", off(wa=5000 * ROOT)), "insufficient_balance", "SWAP: the taker cannot pay the want amount")
    w0 = World().setup(s)
    from .desc import build_tx
    probe = build_tx(sw(6, "carol", off(wa=ROOT)), w0.params)
    exact = 1000 * ROOT - probe.fee
    case("apply", s, CTX, sw(6, "carol", off(wa=exact)), "ok", "SWAP: the taker pays want plus fee to the last unit")
    case("apply", s, CTX, sw(6, "carol", off(wa=exact + 1)), "insufficient_balance", "SWAP: the taker is one unit short of want plus fee")
    case("apply", s, CTX, sw(6, "carol", off(), fee="1"), "fee_too_low", "SWAP: fee below the floor")
    one_sig_fee = build_tx(sw(6, "carol", off(signers=[{"member": 0}])), w0.params).fee
    case("apply", s, CTX, sw(6, "carol", off(), fee=str(one_sig_fee - 1)), "fee_too_low", "SWAP: fee one below the floor")
    case("apply", s, CTX, sw(6, "carol", off(), fee=str(one_sig_fee)), "ok", "SWAP: fee exactly the floor, both signatures counted")
    case("apply", s, CTX, sw(6, "carol", off(), fee=str(one_sig_fee - 100 * 2 * 3000 // 2)), "fee_too_low", "SWAP: a fee that counts only the taker's signature")
    case("apply", s, {**CTX, "paused": True}, sw(6, "carol", off()), "paused", "SWAP: refused during a pause")
    case("apply", s, CTX, sw(6, "carol", off()), "reserved_type", "SWAP: feature not active",
         params={"features": {"assets": True, "timeLocks": True, "htlc": True, "swaps": False}})
    case("apply", s, CTX, sw(6, "carol", off(), signers=[{"member": 0, "valid": False}]), "bad_signature", "SWAP: the taker's signature is bad")
    case("apply", s, CTX, sw(5, "carol", off()), "bad_nonce", "SWAP: the taker's nonce repeated")
    # signatures of the offer
    case("apply", s, CTX, sw(6, "carol", off(signers=[{"member": 0, "valid": False}])), "offer_invalid_signature", "SWAP: the maker's signature is bad")
    case("apply", s, CTX, sw(6, "carol", off(signers=[{"member": 0, "key": "dave"}])), "offer_invalid_signature", "SWAP: signed by another key")
    case("apply", s, CTX, sw(6, "carol", off(signers=[{"member": 1}])), "offer_invalid_signature", "SWAP: the wrong member")
    case("apply", s, CTX, sw(6, "carol", off(signers=[{"member": 0}, {"member": 1}])), "offer_invalid_signature", "SWAP: a member that is not required")
    # check order: several faults at once, the first in order wins
    case("apply", s, CTX, sw(6, "bob", off(maker="bob", expiry=1, mn=1, ga=10 ** 9)), "swap_self_trade", "SWAP order: self-trade before expiry, nonce and balance")
    case("apply", s, CTX, sw(6, "carol", off(give="native:alice:99", expiry=1, mn=1)), "asset_not_found", "SWAP order: unknown asset before expiry")
    case("apply", s, CTX, sw(6, "carol", off(expiry=1, mn=1, ga=10 ** 9)), "offer_expired", "SWAP order: expiry before nonce")
    case("apply", s, CTX, sw(6, "carol", off(mn=1, ga=10 ** 9, signers=[{"member": 0, "valid": False}])), "offer_nonce_mismatch", "SWAP order: nonce before balance and signature")
    case("apply", s, CTX, sw(6, "carol", off(ga=10 ** 9, wa=5000 * ROOT, signers=[{"member": 0, "valid": False}])), "maker_insufficient_balance",
         "SWAP order: the maker's balance before the taker's and the signature")
    case("apply", s, CTX, sw(6, "carol", off(wa=5000 * ROOT, signers=[{"member": 0, "valid": False}])), "insufficient_balance",
         "SWAP order: the taker's balance before the maker's signature")
    case("apply", s, CTX, sw(6, "carol", off(signers=[{"member": 0, "valid": False}]), fee="1"), "fee_too_low", "SWAP order: the taker's fee before the offer's checks")
    case("apply", s, CTX, sw(6, "carol", off(expiry=1), signers=[{"member": 0, "valid": False}]), "bad_signature", "SWAP order: the taker's signature before the offer's checks")
    # --- other maker shapes ----------------------------------------------------------------------------------
    key2 = [{"auth": {"account": "bob", "kind": "key2", "keys": ["bob", "bob2"], "nonce": 5}}]
    sk2 = base_setup(extra=key2)
    case("apply", sk2, CTX, sw(6, "carol", off(signers=[{"member": 0}, {"member": 1, "key": "bob2"}])), "ok", "SWAP: a maker with a second key signs with both")
    case("apply", sk2, CTX, sw(6, "carol", off(signers=[{"member": 0}])), "offer_invalid_signature", "SWAP: a maker with a second key signs with one")
    case("apply", sk2, CTX, sw(6, "carol", off(signers=[{"member": 1, "key": "bob2"}])), "offer_invalid_signature", "SWAP: only the second key signs")
    case("apply", sk2, CTX, sw(6, "carol", off(signers=[{"member": 0}, {"member": 1, "key": "carol"}])), "offer_invalid_signature", "SWAP: the second signature is by another key")
    ms23 = [{"auth": {"account": "bob", "kind": "multisig", "threshold": 2, "keys": ["m1", "m2", "m3"], "nonce": 5}}]
    ms35 = [{"auth": {"account": "bob", "kind": "multisig", "threshold": 3, "keys": ["m1", "m2", "m3", "m4", "m5"], "nonce": 5}}]
    sm23, sm35 = base_setup(extra=ms23), base_setup(extra=ms35)
    sg = lambda *pairs: [{"member": m, "key": k} for m, k in pairs]
    case("apply", sm23, CTX, sw(6, "carol", off(signers=sg((0, "m1"), (2, "m3")))), "ok", "SWAP: a 2-of-3 maker, members 0 and 2")
    case("apply", sm23, CTX, sw(6, "carol", off(signers=sg((1, "m2"), (2, "m3")))), "ok", "SWAP: a 2-of-3 maker, members 1 and 2")
    case("apply", sm23, CTX, sw(6, "carol", off(signers=sg((0, "m1"), (1, "m2"), (2, "m3")))), "ok", "SWAP: a 2-of-3 maker, all three members")
    case("apply", sm23, CTX, sw(6, "carol", off(signers=sg((0, "m1")))), "offer_invalid_signature", "SWAP: a 2-of-3 maker, one member")
    case("apply", sm23, CTX, sw(6, "carol", off(signers=sg((0, "m1"), (3, "m3")))), "offer_invalid_signature", "SWAP: a 2-of-3 maker, a member beyond the three")
    case("apply", sm23, CTX, sw(6, "carol", off(signers=sg((0, "m1"), (2, "m1")))), "offer_invalid_signature", "SWAP: a 2-of-3 maker, member 2 signed with member 0's key")
    case("apply", sm23, CTX, sw(6, "carol", off(signers=[{"member": 0}, {"member": 1}])), "offer_invalid_signature", "SWAP: a 2-of-3 maker signed with the account key")
    case("apply", sm35, CTX, sw(6, "carol", off(signers=sg((0, "m1"), (2, "m3"), (4, "m5")))), "ok", "SWAP: a 3-of-5 maker, members 0, 2 and 4")
    case("apply", sm35, CTX, sw(6, "carol", off(signers=sg((0, "m1"), (2, "m3")))), "offer_invalid_signature", "SWAP: a 3-of-5 maker, two members")
    case("apply", sm35, CTX, sw(6, "carol", off(signers=sg((0, "m1"), (1, "m2"), (2, "m3"), (3, "m4"), (4, "m5")))), "ok", "SWAP: a 3-of-5 maker, all five")
    case("apply", sm35, CTX, sw(6, "carol", off(signers=sg((0, "m1"), (2, "m3"), (4, "m4")))), "offer_invalid_signature", "SWAP: a 3-of-5 maker, a wrong key in the third member")
    # a pool account that is multisig from height 1: its offer carries no key; its nonce is 1 after the conversion
    pool = [{"auth": {"account": "bob", "kind": "multisig", "threshold": 2, "keys": ["m1", "m2", "m3"], "nonce": 1}}]
    sp = base_setup(extra=pool)
    case("apply", sp, CTX, sw(6, "carol", off(mn=1, signers=sg((0, "m1"), (1, "m2")))), "ok", "SWAP: a genesis multisig pool account offers without a carried key")
    case("apply", sp, CTX, sw(6, "carol", off(mn=1, signers=[{"member": 0, "key": "m1", "carry": True}, {"member": 1, "key": "m2"}])), "offer_key_mismatch",
         "SWAP: a multisig maker carrying a key")
    # keyless makers: an account that has only received
    keyless = [{"fund": {"account": "kay", "amount": str(5 * ROOT)}}, blk_(8, T("transfer", "alice", 8, {"asset": GOLD, "items": [{"amount": "9000", "recipient": "kay"}]}))]
    sk = base_setup(extra=keyless)
    kay = lambda **kw: off(**{"maker": "kay", "ga": 500, "wa": ROOT, "mn": 0, **kw})
    carry = [{"member": 0, "carry": True}]
    w, out = case("apply", sk, CTX, sw(6, "carol", kay(signers=carry)), "ok", "SWAP: a keyless maker carries its key and the swap binds it")
    case("apply", sk, CTX, sw(6, "carol", kay(signers=[{"member": 0}])), "offer_key_mismatch", "SWAP: a keyless maker does not carry its key")
    case("apply", sk, CTX, sw(6, "carol", kay(signers=[{"member": 0, "key": "dave", "carry": True}])), "offer_key_mismatch",
         "SWAP: the carried key does not hash to the maker")
    case("apply", sk, CTX, sw(6, "carol", kay(signers=[{"member": 0, "carry": True}, {"member": 1, "key": "carol"}])), "offer_invalid_signature",
         "SWAP: a keyless maker with a second signature")
    case("apply", sk, CTX, sw(6, "carol", kay(signers=[{"member": 0, "carry": True, "valid": False}])), "offer_invalid_signature",
         "SWAP: the carried key signed badly")
    case("apply", sk, CTX, sw(6, "carol", kay(signers=carry, mn=1)), "offer_nonce_mismatch", "SWAP: a keyless maker names nonce 1")
    case("apply", sk, CTX, sw(6, "carol", off(signers=carry)), "offer_key_mismatch", "SWAP: a maker with a key on record carries one")
    for role in ("consensus", "node"):
        sv = base_setup(extra=keyless + [{"reserve_key": {"key": "kay", "role": role, "holder": "val1"}}])
        case("apply", sv, CTX, sw(6, "carol", kay(signers=carry)), "key_is_validator_key", f"SWAP: the carried key is a {role} key of a validator")
    # binding is exact: after the swap the maker has a key and the next offer carries none
    swapped = base_setup(extra=keyless + [blk_(9, sw(6, "carol", kay(signers=carry)))])
    case("apply", swapped, CTX, sw(7, "carol", off(maker="kay", ga=500, wa=ROOT, mn=1, signers=[{"member": 0}])), "ok",
         "SWAP: the maker bound by the first swap offers again without a carried key")
    case("apply", swapped, CTX, sw(7, "carol", off(maker="kay", ga=500, wa=ROOT, mn=1, signers=carry)), "offer_key_mismatch",
         "SWAP: the same maker may not carry its key again")
    case("apply", swapped, CTX, sw(7, "carol", kay(signers=carry)), "offer_nonce_mismatch", "SWAP: the first offer cannot be taken twice")
    # a maker's own transaction cancels every open offer
    cancel = base_setup(extra=[blk_(9, T("transfer", "bob", 6, {"asset": "ROOT", "items": [{"amount": "1", "recipient": "alice"}]}))])
    case("apply", cancel, CTX, sw(6, "carol", off()), "offer_nonce_mismatch", "SWAP: a transaction by the maker cancels the offer")
    case("apply", cancel, CTX, sw(6, "carol", off(mn=6)), "ok", "SWAP: an offer signed after that transaction")
    # two takers: the second finds the nonce moved
    first = base_setup(extra=[blk_(9, sw(6, "carol", off()))])
    case("apply", first, CTX, sw(6, "dave", off()), "offer_nonce_mismatch", "SWAP: a second taker of the same offer")
    case("apply", first, CTX, sw(6, "dave", off(mn=6)), "ok", "SWAP: a fresh offer after the first was taken")
    # a swap advances only the maker's nonce, not the taker's second account
    case("apply", s, CTX, sw(6, "carol", off(ga=500, wa=7 * ROOT)), "ok", "SWAP: ROOT moves from taker to maker, the asset from maker to taker")
    for delta in (-2, -1, 0, 1, 2):
        case("apply", s, CTX, sw(6, "carol", off(expiry=20 + delta)), "ok" if delta > 0 else "offer_expired", f"SWAP sweep: expiry {delta:+d} from the block height")
        case("apply", s, CTX, sw(6, "carol", off(mn=5 + delta)), "ok" if delta == 0 else "offer_nonce_mismatch", f"SWAP sweep: maker nonce {delta:+d} from the maker's")
        case("apply", s, CTX, sw(6, "carol", off(ga=1000000 + delta)), "ok" if delta <= 0 else "maker_insufficient_balance", f"SWAP sweep: give amount {delta:+d} from the maker's balance")
    for ga, wa in ((1, 1), (2, 3), (2 ** 64, 2 ** 64), (10 ** 6, 10 ** 18)):
        case("apply", s, CTX, sw(6, "carol", off(ga=ga, wa=wa)), "ok" if ga <= 10 ** 6 and wa <= 10 ** 21 else "maker_insufficient_balance",
             f"SWAP sweep: give {ga} for {wa}")
    # the maker's nonce has no successor at 2^64 - 1
    top = base_setup(extra=[{"auth": {"account": "bob", "kind": "key", "nonce": 2 ** 64 - 1}}])
    near = base_setup(extra=[{"auth": {"account": "bob", "kind": "key", "nonce": 2 ** 64 - 2}}])
    case("apply", top, CTX, sw(6, "carol", off(mn=2 ** 64 - 1)), "offer_nonce_mismatch", "SWAP: the maker's nonce is 2^64 - 1, which cannot advance")
    case("apply", top, CTX, sw(6, "carol", off(mn=2 ** 64 - 2)), "offer_nonce_mismatch", "SWAP: the maker's nonce is 2^64 - 1 and the offer names 2^64 - 2")
    case("apply", near, CTX, sw(6, "carol", off(mn=2 ** 64 - 2)), "ok", "SWAP: the maker's nonce is 2^64 - 2 and advances to 2^64 - 1")
    case("apply", near, CTX, sw(6, "carol", off(mn=2 ** 64 - 1)), "offer_nonce_mismatch", "SWAP: the maker's nonce is 2^64 - 2 and the offer names 2^64 - 1")
    for who in ("bob", "carol", "dave", "erin"):
        taker = "dave" if who != "dave" else "carol"
        case("apply", s, CTX, sw(6, taker, off(maker=who, mn=5)), "ok", f"SWAP sweep: maker {who}, taker {taker}")
    # chains: an offer taken, then the same offer again; the maker's own transaction first; two offers of one maker in a row
    C.chain(s, [
        {"height": 20, "slot": 20, "finalized_height": 0, "txs": [sw(6, "carol", off())]},
        {"height": 21, "slot": 21, "finalized_height": 0, "txs": [sw(6, "dave", off())]},
        {"height": 22, "slot": 22, "finalized_height": 0, "txs": [sw(6, "dave", off(mn=6))]},
        {"height": 23, "slot": 23, "finalized_height": 0, "txs": [T("transfer", "bob", 8, {"asset": "ROOT", "items": [{"amount": "1", "recipient": "alice"}]})]},
        {"height": 24, "slot": 24, "finalized_height": 0, "txs": [sw(7, "dave", off(mn=7))]},
        {"height": 25, "slot": 25, "finalized_height": 0, "txs": [sw(7, "dave", off(mn=8))]},
    ], "a maker's offers are used in nonce order; its own transaction cancels the open ones")
    C.chain(sk, [
        {"height": 20, "slot": 20, "finalized_height": 0, "txs": [sw(6, "carol", kay(signers=carry))]},
        {"height": 21, "slot": 21, "finalized_height": 0, "txs": [T("transfer", "kay", 2, {"asset": "ROOT", "items": [{"amount": "1", "recipient": "alice"}]})]},
        {"height": 22, "slot": 22, "finalized_height": 0, "txs": [sw(7, "carol", kay(mn=2, signers=[{"member": 0}]))]},
    ], "a keyless maker is bound by its first swap; its next transaction (nonce 2) needs no carried key")
    from . import vectors_checks
    vectors_checks.keys_of_swaps(C)
    # offer files
    off_obj = {"version": 1, "maker": base.account_address("bob"), "give_asset": bytes.fromhex("aa" * 32), "give_amount": 500,
               "want_asset": bytes(32), "want_amount": 7 * ROOT, "expiry_height": 100, "maker_nonce": 5,
               "witness": [codec.WitnessEntry(0, b"", base.filler_sig(base.account_key("bob"), b"x"))]}
    for chain in (27668, 17668, 7668):
        f = to_file(off_obj, chain)
        C.recs.append({"op": "offer.file", "input": {"offer": offer_to_json(off_obj), "chain_id": chain},
                       "output": {"file": f, "json": dumps(f), "offer_id": ids.offer_id(off_obj).hex()}, "note": f"the file form, chain {chain}"})
        back = from_file(f, chain)
        assert back == off_obj
        C.recs.append({"op": "offer.file_parse", "input": {"file": f, "chain_id": chain}, "output": {"offer": offer_to_json(back), "round_trip": True},
                       "note": f"the file parses back, chain {chain}"})
    f = to_file(off_obj, 27668)
    def bad(mut, why, chain=27668, drop=None):
        g = copy.deepcopy(f)
        mut(g)
        if drop:
            g.pop(drop, None)
        try:
            o = from_file(g, chain)
            r = {"offer": offer_to_json(o), "round_trip": True}
        except Refusal as e:
            r = {"error": e.code}
        C.recs.append({"op": "offer.file_parse", "input": {"file": g, "chain_id": chain}, "output": r, "note": why})
    from .offerfile import CHARSET, BECH32M_CONST, _polymod, _hrp_expand, address_text

    def bech(hrp, data5):
        chk = _polymod(_hrp_expand(hrp) + data5 + [0] * 6) ^ BECH32M_CONST
        return hrp + "1" + "".join(CHARSET[d] for d in data5 + [(chk >> 5 * (5 - i)) & 31 for i in range(6)])
    good5 = [CHARSET.index(c) for c in f["maker"].rpartition("1")[2]][:-6]
    assert len(good5) == 52
    bad(lambda g: g.update(maker=address_text(off_obj["maker"], "ice")), "a mainnet address (valid checksum) on a development file")
    bad(lambda g: g.update(maker=address_text(off_obj["maker"], "tice")), "a development address (valid checksum) on a mainnet file", chain=7668)
    bad(lambda g: g.update(maker=address_text(off_obj["maker"], "tice")), "a development address on a test file", chain=17668)
    bad(lambda g: g.update(maker=bech("btc", good5)), "another prefix with a valid checksum")
    bad(lambda g: g.update(maker=bech("tice", good5[:-1])), "an address body of 51 groups (valid checksum)")
    bad(lambda g: g.update(maker=bech("tice", good5 + [0])), "an address body of 53 groups (valid checksum)")
    bad(lambda g: g.update(maker=bech("tice", good5[:-1] + [good5[-1] | 1])), "non-zero padding bits (valid checksum)")
    bad(lambda g: g.update(maker=bech("tice", good5[:-1] + [good5[-1] ^ 16])), "a changed last group (valid checksum, different address)")
    bad(lambda g: g.update(maker=g["maker"].replace("tice1", "tice", 1)), "no separator")
    bad(lambda g: g.update(maker="1" + g["maker"].partition("1")[2]), "an empty prefix")
    bad(lambda g: g.update(maker="tice1abc"), "a data part shorter than the checksum")
    bad(lambda g: g.update(maker=g["maker"][:-1] + "b"), "a character outside the alphabet in the checksum")
    bad(lambda g: g.update(maker=g["maker"] + "q" * 40), "a text longer than 90 characters")
    bad(lambda g: g.update(maker="tice\u0131" + g["maker"][4:]), "a non-ASCII character")
    bad(lambda g: g.update(maker=""), "an empty address")
    bad(lambda g: g.update(offerId="00" * 32), "a wrong offer id")
    bad(lambda g: None, "without an offer id", drop="offerId")
    bad(lambda g: g.update(version=2), "version 2")
    bad(lambda g: g.update(maker=g["maker"].replace("tice", "ice", 1)), "a mainnet prefix on a development file, the checksum not recomputed")
    bad(lambda g: g.update(maker=g["maker"][:-1] + ("q" if g["maker"][-1] != "q" else "p")), "a changed checksum")
    bad(lambda g: g.update(maker=g["maker"].upper()), "an all-capital address is accepted")
    bad(lambda g: g.update(maker="Tice1" + g["maker"][5:]), "a mixed-case address")
    bad(lambda g: g["give"].update(amount="05"), "a leading zero")
    bad(lambda g: g["give"].update(amount="0"), "zero amount")
    bad(lambda g: g["give"].update(amount="340282366920938463463374607431768211456"), "an amount above 2^128 - 1")
    bad(lambda g: g["want"].update(amount="340282366920938463463374607431768211455"), "an amount of 2^128 - 1")
    bad(lambda g: g["want"].update(amount="1.5"), "an amount with a fraction")
    bad(lambda g: g["want"].update(amount=7), "an amount that is a number")
    bad(lambda g: g["want"].update(assetId=g["give"]["assetId"]), "the same asset on both sides")
    bad(lambda g: g.update(witness="zz"), "a witness that is not hex")
    bad(lambda g: g.update(witness=g["witness"] + "00"), "trailing bytes in the witness")
    bad(lambda g: g.pop("makerNonce"), "a missing field")
    bad(lambda g: g.update(expiryHeight=2 ** 32), "an expiry above u32")
    bad(lambda g: g.update(makerNonce=-1), "a negative nonce")
    return C


def blk_(h, *txs):
    return {"block": {"height": h, "slot": h, "txs": list(txs)}}
