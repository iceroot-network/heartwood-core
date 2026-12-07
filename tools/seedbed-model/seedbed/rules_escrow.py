"""Rules of the time-locked and the hash-locked transfers (the escrow)."""

from . import ids, state as S
from .base import U128, Refusal, sha256
from .rules_common import holding_check


def _registered(st, aid):
    if aid not in st.assets:
        raise Refusal("asset_not_found")
    return st.assets[aid]


def _close_record(st, e, tx, ctx, kind, secret=None):
    st.escrow_index[e.id]["closed"] = {"txid": tx.txid(), "height": ctx.height, "kind": kind, "secret": secret}


# ---- TIME_LOCK_TRANSFER ---------------------------------------------------------------------------------

def check_time_lock_transfer(st, tx, ctx, params):
    b = tx.body
    rec = _registered(st, b["asset"])
    minimum = params.min_entry_base_units(rec.decimals)
    for e in b["entries"]:
        if e["amount"] < minimum:
            raise Refusal("entry_below_minimum")
    for e in b["entries"]:
        if e["unlock_slot"] <= ctx.slot:
            raise Refusal("unlock_not_in_future")
    total = sum(e["amount"] for e in b["entries"])
    if total > U128 or st.escrow_totals.get(b["asset"], 0) + total > U128:
        raise Refusal("amount_overflow")
    holding_check(st, tx.sender, b["asset"], total)


def effects_time_lock_transfer(st, tx, ctx, params):
    b = tx.body
    txid = tx.txid()
    st.debit(tx.sender, b["asset"], sum(e["amount"] for e in b["entries"]))
    for i, e in enumerate(b["entries"]):
        eid = ids.time_lock_entry_id(txid, i)
        entry = S.Escrow(eid, "time_lock", b["asset"], e["amount"], tx.sender, e["recipient"],
                         unlock_slot=e["unlock_slot"])
        st.open_escrow(entry)
        st.escrow_index[eid] = {"created_tx": txid, "created_height": ctx.height, "entry": entry, "closed": None}


# ---- TIME_LOCK_CLAIM ------------------------------------------------------------------------------------

def _open_entry(st, eid, asset, kind):
    e = st.escrow.get(eid)
    if e is None:
        raise Refusal("escrow_entry_not_found")
    if e.kind != kind:
        raise Refusal("escrow_kind_mismatch")
    if e.asset != asset:
        raise Refusal("escrow_asset_mismatch")
    return e


def check_time_lock_claim(st, tx, ctx, params):
    b = tx.body
    entries = [_open_entry(st, i, b["asset"], "time_lock") for i in b["ids"]]
    for e in entries:
        if e.unlock_slot > ctx.slot:
            raise Refusal("time_lock_not_unlocked")


def effects_time_lock_claim(st, tx, ctx, params):
    for eid in tx.body["ids"]:
        e = st.close_escrow(eid)
        st.credit(e.recipient, e.asset, e.amount)
        _close_record(st, e, tx, ctx, "claimed")


# ---- HTLC_LOCK, HTLC_CLAIM, HTLC_REFUND ----------------------------------------------------------------

def check_htlc_lock(st, tx, ctx, params):
    b = tx.body
    _registered(st, b["asset"])
    if b["expiry_height"] < ctx.height + params.min_lock_blocks:          # compared in u64
        raise Refusal("htlc_expiry_too_soon")
    if st.escrow_totals.get(b["asset"], 0) + b["amount"] > U128:
        raise Refusal("amount_overflow")
    holding_check(st, tx.sender, b["asset"], b["amount"])


def effects_htlc_lock(st, tx, ctx, params):
    b = tx.body
    eid = ids.htlc_lock_id(tx.txid())
    st.debit(tx.sender, b["asset"], b["amount"])
    entry = S.Escrow(eid, "htlc", b["asset"], b["amount"], tx.sender, b["recipient"],
                     hash_lock=b["hash_lock"], expiry_height=b["expiry_height"])
    st.open_escrow(entry)
    st.escrow_index[eid] = {"created_tx": tx.txid(), "created_height": ctx.height, "entry": entry, "closed": None}


def check_htlc_claim(st, tx, ctx, params):
    b = tx.body
    e = _open_entry(st, b["escrow_id"], b["asset"], "htlc")
    if sha256(b["secret"]) != e.hash_lock:
        raise Refusal("htlc_secret_mismatch")
    if not ctx.finalized_height < e.expiry_height:
        raise Refusal("htlc_expired")


def effects_htlc_claim(st, tx, ctx, params):
    e = st.close_escrow(tx.body["escrow_id"])
    st.credit(e.recipient, e.asset, e.amount)
    _close_record(st, e, tx, ctx, "claimed", tx.body["secret"])


def check_htlc_refund(st, tx, ctx, params):
    b = tx.body
    e = _open_entry(st, b["escrow_id"], b["asset"], "htlc")
    if e.sender != tx.sender:
        raise Refusal("not_lock_sender")
    if not ctx.finalized_height >= e.expiry_height:
        raise Refusal("htlc_not_expired")


def effects_htlc_refund(st, tx, ctx, params):
    e = st.close_escrow(tx.body["escrow_id"])
    st.credit(e.sender, e.asset, e.amount)
    _close_record(st, e, tx, ctx, "refunded")


HANDLERS = {
    "time_lock_transfer": (check_time_lock_transfer, effects_time_lock_transfer),
    "time_lock_claim": (check_time_lock_claim, effects_time_lock_claim),
    "htlc_lock": (check_htlc_lock, effects_htlc_lock),
    "htlc_claim": (check_htlc_claim, effects_htlc_claim),
    "htlc_refund": (check_htlc_refund, effects_htlc_refund),
}
