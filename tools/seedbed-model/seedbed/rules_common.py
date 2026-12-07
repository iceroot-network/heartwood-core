"""The common checks and effects of every operation, and the context a rule reads.

Order (docs/spec/operations.md section 3, followed by docs/spec/assets.md section 11): stage 2 the witness (a
sender without a key sends only nonce 1, then the required members and every signature), stage 3 the pause filter
first and then the operation's own rules, stage 4 the base checks (the roles of a carried key, the fee floor, the
nonce, the ROOT balance) and stage 5 the signatures embedded in the body (a swap's offer). Stage 1, the strict decode,
is `codec.decode_transaction`.
"""

from dataclasses import dataclass

from . import base, state as S
from .base import ROOT_ASSET, Refusal
from .fees import burned_part, checked, fee_floor
from .params import PAUSE_ADMITTED


@dataclass
class Context:
    """What a rule reads besides the state. For a block at height H: the block's own height and slot, the
    finalized height as of the parent block, and whether the block is paused (its round less the round of the last
    advance, against the pause threshold; the caller decides, the rules only read the flag, and a network that does
    not enforce finality never pauses). For pool admission the same fields are those of the next block
    (docs/spec/assets.md, "What a rule reads besides the state")."""
    height: int
    slot: int
    finalized_height: int = 0
    paused: bool = False
    fees: int = 0                 # accumulated by the block being applied
    burned: int = 0


def tx_signing_message(tx, params):
    return base.sm(base.SIGNING_TAGS["tx"], params.chain_id, params.genesis_hash, tx.txid())


def required_members(auth):
    """(exact set of members, or None, threshold, member count) for an authentication record."""
    if auth[0] in ("none", "key"):
        return {0}, None, 1
    if auth[0] == "key2":
        return {0, 1}, None, 2
    return None, auth[1], len(auth[2])


def member_key(auth, member, carried):
    if auth[0] == "none":
        return carried
    if auth[0] == "key":
        return auth[1]
    if auth[0] == "key2":
        return auth[1] if member == 0 else auth[2]
    return auth[2][member]


def witness_check(auth, entries, carried_key=None):
    """Members rule. Returns nothing or raises `witness_members`."""
    present = {e.member for e in entries}
    exact, threshold, n = required_members(auth)
    if exact is not None:
        if present != exact:
            raise Refusal("witness_members")
    else:
        if any(m >= n for m in present) or len(present) < threshold:
            raise Refusal("witness_members")


def signatures_check(auth, entries, message, carried_key=None):
    """Every present signature must verify, in member order, as the key provider in use judges it (the synthetic signatures
    verify by recomputation)."""
    for e in entries:
        key = member_key(auth, e.member, carried_key)
        if not base.signature_ok(key, message, e.sig):
            raise Refusal("bad_signature")


def key_is_validator_key(st, key):
    return any(role in S.VALIDATOR_ROLES for role, _ in st.key_index.get(base.key_id_of(key), ()))


ACCOUNT_SIDE_ROLES = (S.ROLE_ACCOUNT, S.ROLE_SECOND, S.ROLE_PROVEN)


def check_key_introduction(st, key):
    """The rows of docs/spec/operations.md section 6 for an account key that no proof backs (the key a first
    transaction carries, or the key a swap binds to a maker): a key with a server membership is refused as a
    validator key; a key with an `account`, `second` or `proven` membership of any holder is in use; a `member`
    membership does not count."""
    held = st.key_index.get(base.key_id_of(key), ())
    if any(role in S.VALIDATOR_ROLES for role, _ in held):
        raise Refusal("key_is_validator_key")
    if any(role in ACCOUNT_SIDE_ROLES for role, _ in held):
        raise Refusal("key_in_use")


def _auth_of(st, tx):
    acct = st.account(tx.sender)
    return acct.auth if acct is not None else S.NONE


def witness_stage(st, tx, params):
    """Stage 2. An account with no key can only send nonce 1 (any other nonce is `bad_nonce`: it has no key to
    check a signature against); then the members, then every signature in member order."""
    auth = _auth_of(st, tx)
    carried = tx.witness[0].key or None
    if auth[0] == "none" and tx.nonce != 1:
        raise Refusal("bad_nonce")
    witness_check(auth, tx.witness, carried)
    signatures_check(auth, tx.witness, tx_signing_message(tx, params), carried)


def introduces_key(st, tx):
    """The transaction carries the account key of an account that has none."""
    return _auth_of(st, tx)[0] == "none" and tx.witness[0].key


def base_stage(st, tx, ctx, params, root_moved):
    """Stage 4. The roles of a carried key, the fee against the floor, the nonce, then the ROOT balance, which
    covers the fee and every ROOT unit the operation moves. The fee and the ROOT amount are summed in checked 128-bit
    arithmetic, as the identity layer does: a sum that does not fit is `amount_overflow`, before the balance is read."""
    if introduces_key(st, tx):
        check_key_introduction(st, tx.witness[0].key)
    units, floor = fee_floor(tx, params)
    if tx.fee < floor:
        raise Refusal("fee_too_low")
    acct = st.account(tx.sender)
    if tx.nonce != (acct.nonce if acct is not None else 0) + 1:
        raise Refusal("bad_nonce")
    needed = checked(tx.fee + root_moved)
    if st.balance(tx.sender, ROOT_ASSET) < needed:
        raise Refusal("insufficient_balance")


def pause_filter(tx, ctx):
    """The first check of stage 3 (docs/spec/assets.md section 11, step 2): a paused block refuses every kind that is not on
    the pause list, an exit of ROOT included, before the operation's own rules are read."""
    if ctx.paused and tx.kind not in PAUSE_ADMITTED:
        raise Refusal("paused")


def holding_check(st, who, asset, amount):
    """An operation rule: the account holds `amount` of a native asset. ROOT is judged at stage 4 together with
    the fee, so a ROOT amount is not checked here."""
    if asset != ROOT_ASSET and st.balance(who, asset) < amount:
        raise Refusal("insufficient_balance")


def root_moved(tx):
    """The ROOT units an operation takes from the sender besides the fee."""
    b = tx.body
    if tx.kind == "transfer":
        return sum(i["amount"] for i in b["items"]) if b["asset"] == ROOT_ASSET else 0
    if tx.kind == "time_lock_transfer":
        return sum(e["amount"] for e in b["entries"]) if b["asset"] == ROOT_ASSET else 0
    if tx.kind in ("burn", "htlc_lock", "asset_exit"):
        return b["amount"] if b["asset"] == ROOT_ASSET else 0
    if tx.kind == "swap":
        o = b["offer"]
        return o["want_amount"] if o["want_asset"] == ROOT_ASSET else 0
    return 0


def apply_common_effects(st, tx, ctx, params):
    """Debit the fee, advance the nonce, bind a carried key."""
    acct = st.account(tx.sender, create=True)
    if tx.fee:
        st.debit(tx.sender, ROOT_ASSET, tx.fee)
    acct.nonce += 1
    carried = tx.witness[0].key or None
    if acct.auth[0] == "none" and carried is not None:
        acct.auth = ("key", carried)
        st.key_index.setdefault(base.key_id_of(carried), set()).add((S.ROLE_ACCOUNT, tx.sender))
    ctx.fees += tx.fee
    ctx.burned += burned_part(tx.fee, params)
