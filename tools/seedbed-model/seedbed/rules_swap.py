"""The rule of the atomic swap: the maker's signed offer taken whole by a taker in one transaction."""

from . import base, ids, state as S
from .base import Refusal
from .rules_common import check_key_introduction, holding_check, member_key, required_members


def offer_of(tx):
    return tx.body["offer"]


def maker_has_keys(auth):
    return auth[0] != "none"


def offer_witness_ok(auth, entries, message, carried):
    """The offer's witness against the maker's keys: the same members rule and the same signature check as a
    transaction's."""
    exact, threshold, n = required_members(auth)
    present = {e.member for e in entries}
    if exact is not None:
        if present != exact:
            return False
    elif any(m >= n for m in present) or len(present) < threshold:
        return False
    return all(base.signature_ok(member_key(auth, e.member, carried), message, e.sig) for e in entries)


def check_swap(st, tx, ctx, params):
    """Stage 3: the swap's own rules, cheap checks first. The offer's signatures are a stage-5 check (below)."""
    o = offer_of(tx)
    if o["maker"] == tx.sender:
        raise Refusal("swap_self_trade")
    if o["give_asset"] not in st.assets or o["want_asset"] not in st.assets:
        raise Refusal("asset_not_found")
    if not ctx.height < o["expiry_height"]:
        raise Refusal("offer_expired")
    maker = st.account(o["maker"])
    nonce = maker.nonce if maker else 0
    if nonce != o["maker_nonce"] or nonce >= base.U64:       # the nonce 2^64 - 1 has no successor to advance to
        raise Refusal("offer_nonce_mismatch")
    keyless = maker is None or not maker_has_keys(maker.auth)
    carried = o["witness"][0].key or None
    if keyless:
        if carried is None or base.address_of(carried) != o["maker"]:
            raise Refusal("offer_key_mismatch")
        check_key_introduction(st, carried)
    elif carried is not None:
        raise Refusal("offer_key_mismatch")
    if st.balance(o["maker"], o["give_asset"]) < o["give_amount"]:
        raise Refusal("maker_insufficient_balance")
    holding_check(st, tx.sender, o["want_asset"], o["want_amount"])


def check_swap_embedded(st, tx, ctx, params):
    """Stage 5: the offer's witness against the maker's keys over the offer signing message."""
    o = offer_of(tx)
    maker = st.account(o["maker"])
    keyless = maker is None or not maker_has_keys(maker.auth)
    carried = o["witness"][0].key or None
    auth = ("key", carried) if keyless else maker.auth
    oid = ids.offer_id(o)
    msg = ids.offer_signing_message(params.chain_id, params.genesis_hash, oid)
    if not offer_witness_ok(auth, o["witness"], msg, carried):
        raise Refusal("offer_invalid_signature")


def effects_swap(st, tx, ctx, params):
    o = offer_of(tx)
    carried = o["witness"][0].key or None
    maker = st.account(o["maker"])
    st.debit(o["maker"], o["give_asset"], o["give_amount"])
    st.debit(tx.sender, o["want_asset"], o["want_amount"])
    st.credit(tx.sender, o["give_asset"], o["give_amount"])
    st.credit(o["maker"], o["want_asset"], o["want_amount"])
    maker.nonce = o["maker_nonce"] + 1
    if carried is not None:
        maker.auth = ("key", carried)
        st.key_index.setdefault(base.key_id_of(carried), set()).add((S.ROLE_ACCOUNT, o["maker"]))


HANDLERS = {"swap": (check_swap, effects_swap)}
EMBEDDED = {"swap": check_swap_embedded}
