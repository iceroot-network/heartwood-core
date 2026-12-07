"""The views the node API serves for assets, locks and wallets (docs/spec/assets.md, "Views"): the model's own rendering of
the content of `/asset`, `/asset/list`, `/asset/exits`, `/lock`, `/account/details`, `/account/balance` and the blocks of a
replay, with the snake-case member names of that section.
The layout is the model's and not a claim about the field names of the node API.

Amounts are decimal strings of base units; ids and addresses are lowercase hex (the text form of an address is
display only and is the API's concern). Times are given as slots and as seconds after the network epoch.
"""

from .base import ROOT_ASSET
from . import fields


def _slot(slot):
    if slot[0] == "protocol":
        return "protocol"
    if slot[0] == "renounced":
        return "renounced"
    return {"holder": slot[1].hex(), "pending": slot[2].hex() if slot[2] is not None else None}


def asset_view(st, aid):
    r = st.assets.get(aid)
    if r is None:
        return None
    idx = st.asset_index.get(aid)
    return {
        "asset_id": aid.hex(), "name": r.name.decode("utf-8"), "symbol": r.symbol.decode("ascii"),
        "decimals": r.decimals, "supply_policy": "protocol" if aid == ROOT_ASSET else "fixed",
        "metadata": None if r.metadata is None else {"uri": r.metadata["uri"].decode("ascii"),
                                                     "content_hash": r.metadata["content_hash"].hex()},
        "authorities": {"asset": _slot(r.authority_asset)},
        "supply": {"issued": str(r.issued), "burned": str(r.burned),
                   "migrated_out": str(r.migrated_out), "hosted": str(r.hosted),
                   "locked": str(st.escrow_totals.get(aid, 0))},
        "created": None if idx is None else {"transaction_id": idx["txid"].hex(), "height": idx["height"],
                                             "creator": idx["creator"].hex()},
    }


def exits_view(st, aid):
    """The exits of an asset in block order, each with its memo as the opaque blob it is: its text (the envelope
    requires UTF-8) and its hex. The chain does not read or check the memo. A note says so, for a wallet to repeat."""
    if aid not in st.assets:
        return None
    if aid == ROOT_ASSET:                       # ROOT never exits: a normal answer with no exits, the counter at zero and a note
        return {"asset_id": aid.hex(), "migrated_out": "0", "count": 0, "exits": [],
                "note": "ROOT never exits (root_cannot_exit)"}
    rows = st.exit_index.get(aid, [])
    return {"asset_id": aid.hex(), "migrated_out": str(st.assets[aid].migrated_out), "count": len(rows),
            "exits": [{"transaction_id": e["txid"].hex(), "height": e["height"], "sender": e["sender"].hex(),
                       "amount": str(e["amount"]), "memo": {"text": e["memo"].decode("utf-8"), "hex": e["memo"].hex()}}
                      for e in rows],
            "note": "the chain does not check the memo or the destination"}


def lock_view(st, eid, finalized_height=0):
    """One escrow entry, open or closed, from the state and the derived index. `expiry_final` reads the finalized
    height of the tip."""
    meta = st.escrow_index.get(eid)
    if meta is None:
        return None
    e = meta["entry"]
    closed = meta["closed"]
    out = {"escrow_id": eid.hex(), "asset_id": e.asset.hex(), "amount": str(e.amount), "sender": e.sender.hex(),
           "recipient": e.recipient.hex(), "state": "open" if closed is None else closed["kind"],
           "created": {"transaction_id": meta["created_tx"].hex(), "height": meta["created_height"]},
           "closed": None if closed is None else {"transaction_id": closed["txid"].hex(), "height": closed["height"]},
           "secret": closed["secret"].hex() if closed is not None and closed["secret"] is not None else None}
    if e.kind == "time_lock":
        out.update({"kind": "time-lock", "unlock_slot": e.unlock_slot, "unlock_time": e.unlock_slot * fields.BLOCK_TIME})
    else:
        out.update({"kind": "htlc", "hash_lock": e.hash_lock.hex(), "expiry_height": e.expiry_height,
                    "expiry_final": finalized_height >= e.expiry_height, "safe_claim_until_height": e.expiry_height})
    return out


def wallet_view(st, addr, slot, finalized_height=0):
    """Balances by asset and the locked figures of an account. `claimable_now` is true for a time-locked entry
    whose unlock slot is at or before `slot`, and for a hash-locked entry while `finalized_height` (the tip's) is
    below its expiry height: at or above it a claim is `htlc_expired`."""
    a = st.accounts.get(addr)
    out = {"address": addr.hex(), "nonce": a.nonce if a else 0,
           "balances": [{"asset_id": k.hex(), "balance": str(v)} for k, v in sorted((a.balances if a else {}).items())],
           "locks": {"as_recipient": [], "as_sender": []}}
    for eid in sorted(st.escrow):
        e = st.escrow[eid]
        if e.recipient == addr:
            claimable = finalized_height < e.expiry_height if e.kind == "htlc" else e.unlock_slot <= slot
            out["locks"]["as_recipient"].append({"escrow_id": eid.hex(), "asset_id": e.asset.hex(),
                                                 "amount": str(e.amount), "claimable_now": claimable})
        if e.sender == addr:
            out["locks"]["as_sender"].append({"escrow_id": eid.hex(), "asset_id": e.asset.hex(), "amount": str(e.amount)})
    return out


def asset_list_view(st, creator=None, symbol=None, offset=0, limit=None):
    """`/asset/list`: the asset views of every registered asset ordered by asset id (the bytes of the id), filtered by `creator`
    (the address that made the asset: ROOT has none, so a creator filter leaves it out) and by `symbol` (the record's symbol as
    text, compared as written), then the page from `offset` of at most `limit` records (all the rest when `limit` is absent).
    `total_count` is the count after the filters and before the page, as in `api.md`."""
    rows = []
    for aid in sorted(st.assets):
        v = asset_view(st, aid)
        if creator is not None and (v["created"] is None or v["created"]["creator"] != creator.hex()):
            continue
        if symbol is not None and v["symbol"] != symbol:
            continue
        rows.append(v)
    page = rows[offset:] if limit is None else rows[offset:offset + limit]
    return {"total_count": len(rows), "offset": offset, "assets": page}


def balance_view(st, addr, aid=ROOT_ASSET):
    """`/account/balance`: the balance of one asset, ROOT when no asset is named. An account that holds none of a registered asset
    is answered with a balance of 0; an asset that is not registered has no answer (None)."""
    if aid not in st.assets:
        return None
    a = st.accounts.get(addr)
    return {"address": addr.hex(), "nonce": a.nonce if a else 0,
            "balances": [{"asset_id": aid.hex(), "balance": str(a.balances.get(aid, 0) if a else 0)}]}

