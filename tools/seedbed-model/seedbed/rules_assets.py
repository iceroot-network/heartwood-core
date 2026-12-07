"""Rules of the six asset operations and of the transfer and burn of any registered asset.

Each handler is a pair (check, effects). `check` runs on the state before the fee is taken and raises the
first Refusal; `effects` runs after the common effects and cannot fail.
"""

from . import ids, state as S
from .base import ROOT_ASSET, U128, Refusal
from .rules_common import holding_check


# ---- ASSET_CREATE ---------------------------------------------------------------------------------------

def create_id(tx, params):
    return ids.native_asset_id(params.chain_id, params.genesis_hash, tx.sender, tx.nonce)


def check_create(st, tx, ctx, params):
    if create_id(tx, params) in st.assets:
        raise Refusal("asset_already_exists")


def create_credits(body, sender):
    """The credits a creation makes: each listed recipient its amount, the sender the remainder `supply - sum`
    (an entry for the sender adds to it). A credit of zero is not made: a zero balance has no row."""
    credits = {e["recipient"]: e["amount"] for e in body.get("distribution", [])}
    remainder = body["supply"] - sum(credits.values())
    if remainder:
        credits[sender] = credits.get(sender, 0) + remainder
    return credits


def effects_create(st, tx, ctx, params):
    b = tx.body
    aid = create_id(tx, params)
    rec = S.Asset(aid, b["name"], b["symbol"], b["decimals"], b["metadata"], S.held(tx.sender),
                  issued=b["supply"], burned=0, migrated_out=0, hosted=b["supply"])
    st.assets[aid] = rec
    for who, amount in sorted(create_credits(b, tx.sender).items()):
        st.credit(who, aid, amount)
    st.asset_index[aid] = {"creator": tx.sender, "height": ctx.height, "txid": tx.txid()}


# ---- metadata and authorities ---------------------------------------------------------------------------

def _record(st, aid):
    rec = st.assets.get(aid)
    if rec is None:
        raise Refusal("asset_not_found")
    return rec


def _slot_of(rec, role):
    """One role exists (0, the asset authority); decoding refuses any other value of the role byte."""
    assert role == 0
    return rec.authority_asset


def _set_slot(rec, role, slot):
    assert role == 0
    rec.authority_asset = slot


def _slot_kind(slot):
    """Refuse a slot that holds no authority: the protocol's, or a renounced one."""
    if slot[0] == "protocol":
        raise Refusal("asset_has_no_authority")
    if slot[0] == "renounced":
        raise Refusal("authority_renounced")


def _holder_check(slot, sender):
    _slot_kind(slot)
    if slot[1] != sender:
        raise Refusal("not_authority_holder")


def check_metadata(st, tx, ctx, params):
    rec = _record(st, tx.body["asset"])
    _holder_check(rec.authority_asset, tx.sender)
    if tx.body["metadata"] == rec.metadata:
        raise Refusal("metadata_unchanged")


def effects_metadata(st, tx, ctx, params):
    st.assets[tx.body["asset"]].metadata = tx.body["metadata"]


def check_propose(st, tx, ctx, params):
    rec = _record(st, tx.body["asset"])
    slot = _slot_of(rec, tx.body["role"])
    _holder_check(slot, tx.sender)
    if tx.body["holder"] == slot[1]:
        raise Refusal("proposal_to_holder")


def effects_propose(st, tx, ctx, params):
    rec = st.assets[tx.body["asset"]]
    slot = _slot_of(rec, tx.body["role"])
    _set_slot(rec, tx.body["role"], S.held(slot[1], tx.body["holder"]))


def check_accept(st, tx, ctx, params):
    rec = _record(st, tx.body["asset"])
    slot = _slot_of(rec, tx.body["role"])
    _slot_kind(slot)
    if slot[2] != tx.sender:
        raise Refusal("not_pending_holder")


def effects_accept(st, tx, ctx, params):
    rec = st.assets[tx.body["asset"]]
    _set_slot(rec, tx.body["role"], S.held(tx.sender, None))


def check_cancel(st, tx, ctx, params):
    rec = _record(st, tx.body["asset"])
    slot = _slot_of(rec, tx.body["role"])
    _holder_check(slot, tx.sender)
    if slot[2] is None:
        raise Refusal("no_pending_proposal")


def effects_cancel(st, tx, ctx, params):
    rec = st.assets[tx.body["asset"]]
    slot = _slot_of(rec, tx.body["role"])
    _set_slot(rec, tx.body["role"], S.held(slot[1], None))


def check_renounce(st, tx, ctx, params):
    rec = _record(st, tx.body["asset"])
    _holder_check(_slot_of(rec, tx.body["role"]), tx.sender)


def effects_renounce(st, tx, ctx, params):
    _set_slot(st.assets[tx.body["asset"]], tx.body["role"], S.RENOUNCED)


# ---- transfer and burn of any registered asset ---------------------------------------------------------

def check_transfer(st, tx, ctx, params):
    b = tx.body
    _record(st, b["asset"])
    total = 0
    for item in b["items"]:
        total += item["amount"]
        if total > U128:
            raise Refusal("amount_overflow")
    holding_check(st, tx.sender, b["asset"], total)


def effects_transfer(st, tx, ctx, params):
    b = tx.body
    st.debit(tx.sender, b["asset"], sum(i["amount"] for i in b["items"]))
    for item in b["items"]:
        st.credit(item["recipient"], b["asset"], item["amount"])


def check_burn(st, tx, ctx, params):
    b = tx.body
    _record(st, b["asset"])
    if b["asset"] == ROOT_ASSET and b["amount"] < params.burn_minimum:
        raise Refusal("burn_below_minimum")
    holding_check(st, tx.sender, b["asset"], b["amount"])


def effects_burn(st, tx, ctx, params):
    b = tx.body
    st.debit(tx.sender, b["asset"], b["amount"])
    rec = st.assets[b["asset"]]
    rec.burned += b["amount"]
    rec.hosted -= b["amount"]


# ---- the exit ---------------------------------------------------------------------------------------------

def check_exit(st, tx, ctx, params):
    """ROOT never exits, the asset is registered, the sender holds the amount. No allow-list, delay or flag is
    read, and the memo is never read."""
    b = tx.body
    if b["asset"] == ROOT_ASSET:
        raise Refusal("root_cannot_exit")
    _record(st, b["asset"])
    holding_check(st, tx.sender, b["asset"], b["amount"])


def effects_exit(st, tx, ctx, params):
    b = tx.body
    st.debit(tx.sender, b["asset"], b["amount"])
    rec = st.assets[b["asset"]]
    rec.migrated_out += b["amount"]
    rec.hosted -= b["amount"]
    st.exit_index.setdefault(b["asset"], []).append(
        {"txid": tx.txid(), "height": ctx.height, "sender": tx.sender, "amount": b["amount"], "memo": tx.memo})


HANDLERS = {
    "asset_exit": (check_exit, effects_exit),
    "asset_create": (check_create, effects_create),
    "asset_metadata_update": (check_metadata, effects_metadata),
    "authority_propose": (check_propose, effects_propose),
    "authority_accept": (check_accept, effects_accept),
    "authority_cancel": (check_cancel, effects_cancel),
    "authority_renounce": (check_renounce, effects_renounce),
    "transfer": (check_transfer, effects_transfer),
    "burn": (check_burn, effects_burn),
}
