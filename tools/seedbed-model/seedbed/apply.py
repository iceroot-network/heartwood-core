"""Applying a transaction and a block to the model's state."""

from dataclasses import dataclass

from . import state as S
from .base import ROOT_ASSET, Refusal
from .codec import decode_transaction
from .rules_common import apply_common_effects, base_stage, pause_filter, root_moved, witness_stage
from . import rules_assets, rules_escrow, rules_swap

HANDLERS = {}
for _m in (rules_assets, rules_escrow, rules_swap):
    HANDLERS.update(_m.HANDLERS)


@dataclass
class Result:
    ok: bool
    code: str = ""
    detail: str = ""
    txid: bytes = b""

    def as_json(self):
        return {"ok": True} if self.ok else {"error": self.code}


def apply_decoded(st, tx, ctx, params):
    """Apply a decoded transaction. Raises a Refusal before anything changes."""
    handler = HANDLERS.get(tx.kind)
    if handler is None:
        raise Refusal("unknown_type")
    witness_stage(st, tx, params)                           # stage 2
    pause_filter(tx, ctx)                                   # stage 3, first: after the witness, before the operation's rules
    check, effects = handler
    check(st, tx, ctx, params)                              # stage 3
    base_stage(st, tx, ctx, params, root_moved(tx))         # stage 4
    embedded = rules_swap.EMBEDDED.get(tx.kind)
    if embedded is not None:
        embedded(st, tx, ctx, params)                       # stage 5
    apply_common_effects(st, tx, ctx, params)
    effects(st, tx, ctx, params)


def apply_bytes(st, data, ctx, params):
    """Decode strictly, then apply. The state is unchanged on any refusal."""
    try:
        tx = decode_transaction(data, params, genesis=ctx.height == 1)
        apply_decoded(st, tx, ctx, params)
    except Refusal as r:
        return Result(False, r.code, r.detail)
    return Result(True, txid=tx.txid())


def settle_block(st, ctx, params, producer, reward=0):
    """The block-level effects after the transactions: the burned part of the fees leaves the supply, the
    producer is paid the reward and the rest of the fees, and the supply invariant is checked."""
    root = st.assets[ROOT_ASSET]
    root.burned += ctx.burned
    root.burned_fees += ctx.burned
    root.hosted -= ctx.burned
    if reward:
        root.issued += reward
        root.block_rewards += reward
        root.hosted += reward
    payout = reward + ctx.fees - ctx.burned
    if payout:
        st.credit(producer, ROOT_ASSET, payout)
    st.height = ctx.height
    S.check_supply(st)


def apply_block(st, txs_bytes, ctx, params, producer, reward=0):
    """Apply the transactions of one block in order; a refused transaction makes the block invalid and the
    state is restored. Returns (ok, [results])."""
    snapshot = st.copy()
    results = []
    for data in txs_bytes:
        r = apply_bytes(st, data, ctx, params)
        results.append(r)
        if not r.ok:
            st.__dict__.update(snapshot.__dict__)
            return False, results
    settle_block(st, ctx, params, producer, reward)
    return True, results
