"""Scenarios: a setup (a list of steps that build a state) and one or more transactions applied to it.

Steps (JSON objects with one key):
  {"params": {...}}                         override network parameters (features, minLockBlocks, minFee, ...)
  {"fund": {"account", "amount", "asset"?}}  credit directly and count it as issued (a stand-in for genesis)
  {"auth": {"account", "kind", ...}}         set the authentication record and the nonce directly
  {"reserve_key": {"key", "role", "holder"}} a key held by a validator role
  {"membership": {"key", "role", "holder"}}  a key index membership of any role: account, second, proven, member,
                                              consensus or node (a stand-in for the history that gave it)
  {"block": {"height", "slot", "finalized_height", "paused", "producer", "reward", "txs": [desc...]}}
                                              apply a block; every transaction must be accepted
`run` applies setup then the transactions of `steps` as single-transaction blocks and reports each result.

A replay may carry a milestone file and a round schedule (`rounds.Schedule`): `use_schedule` takes it, and `enter_block`
then sets, before the transactions of each block, the parameters in force for that block: an entry takes effect at the
first block at or after its height that opens a round.
"""

from . import base, desc as D, state as S
from .apply import apply_bytes, settle_block
from .base import Refusal
from .codec import decode_transaction
from .jsonform import body_to_json
from .params import Params
from .rounds import Schedule
from .rules_common import Context

ROLE_CODES = {"consensus": S.ROLE_CONSENSUS, "node": S.ROLE_NODE, "account": S.ROLE_ACCOUNT, "second": S.ROLE_SECOND,
              "proven": S.ROLE_PROVEN, "member": S.ROLE_MEMBER}


def make_params(overrides):
    p = Params()
    for k, v in (overrides or {}).items():
        if k == "features":
            p.features = dict(v)
        elif k == "genesis_hash" and isinstance(v, str):
            p.genesis_hash = bytes.fromhex(v)
        elif k == "min_fee":
            p = Params(**{**p.__dict__, "min_fee": v, "addon": {}})
        else:
            setattr(p, k, v)
    return p


class World:
    def __init__(self, params=None):
        self.params = params or Params()
        self.state = S.State()
        self.labels = {}
        self.setup_log = []         # the exact bytes of every setup transaction, in order
        self.txids = {}             # (sender label, nonce) -> transaction id, for scenario references
        self.schedule = None        # a round schedule over a milestone file, when a replay carries one
        self.blocks = {}            # height -> the record of the block of a replay (`note_block`)

    def use_schedule(self, spec):
        """Judge the blocks that follow under the milestone file and the round schedule of `spec` (`rounds.Schedule`)."""
        self.schedule = Schedule(spec, self.params.chain_id)

    def enter_block(self, b):
        """Before the transactions of the block `b`: with a schedule, the parameters in force for that block."""
        if self.schedule is not None:
            p = self.schedule.block(b["height"], b["slot"])
            p.genesis_hash = self.params.genesis_hash
            self.params = p

    def counters(self):
        """The counters of every asset and its escrowed total: what a block's per-asset totals are the change of."""
        return {aid: (r.issued, r.burned, r.migrated_out, self.state.escrow_totals.get(aid, 0)) for aid, r in self.state.assets.items()}

    def note_block(self, b, results, before):
        """Keep the record of a replay block: its accepted transactions (in order) and the change in each asset's counters, for
        the view `block`. A transaction the rules refused is not in the block and is counted apart."""
        after = self.counters()
        totals = {}
        for aid in sorted(after):
            old = before.get(aid, (0, 0, 0, 0))
            delta = [n - o for n, o in zip(after[aid], old)]
            if any(delta):
                totals[aid.hex()] = {"issued": f"{delta[0]:+d}", "burned": f"{delta[1]:+d}", "migrated_out": f"{delta[2]:+d}",
                                     "locked": f"{delta[3]:+d}"}
        kept = [r for r in results if r["result"].get("ok")]
        decoded = [decode_transaction(bytes.fromhex(r["tx_hex"]), self.params) for r in kept]
        self.blocks[b["height"]] = {
            "height": b["height"], "slot": b.get("slot", b["height"]), "producer": self.label(b.get("producer", "forger")).hex(),
            "transactions": [{"transaction_id": r["txid"], "kind": t.kind, "fee": r["fee"], "body": body_to_json(t.kind, t.body),
                              "balance_changes": r["balance_changes"]} for r, t in zip(kept, decoded)],
            "refused": len(results) - len(kept), "asset_totals": totals}

    def label(self, name):
        a = D.addr(name)
        self.labels[a] = name
        return a

    def ctx(self, c):
        return Context(height=c.get("height", 10), slot=c.get("slot", c.get("height", 10)),
                       finalized_height=c.get("finalized_height", 0), paused=c.get("paused", False))

    def step(self, s):
        (kind, v), = s.items()
        st = self.state
        if kind == "params":
            self.params = make_params(v)
        elif kind == "fund":
            a = self.label(v["account"])
            st.fund(a, D.parse_amount(v["amount"]) if isinstance(v["amount"], str) else v["amount"],
                    D.asset(v.get("asset", "ROOT"), self.params))
        elif kind == "auth":
            a = self.label(v["account"])
            acct = st.account(a, create=True)
            acct.nonce = v.get("nonce", acct.nonce)
            keys = [D.key_bytes(k) for k in v.get("keys", [v["account"]])]
            k = v["kind"]
            acct.auth = (S.NONE if k == "none" else ("key", keys[0]) if k == "key" else
                         ("key2", keys[0], keys[1]) if k == "key2" else ("multisig", v["threshold"], tuple(keys)))
            st._index_auth(a, acct.auth)
        elif kind == "reserve_key":
            st.reserve_validator_key(D.key_bytes(v["key"]), ROLE_CODES[v["role"]], self.label(v["holder"]))
        elif kind == "membership":
            st.key_index.setdefault(base.key_id_of(D.key_bytes(v["key"])), set()).add((ROLE_CODES[v["role"]], self.label(v["holder"])))
        elif kind == "block":
            ctx = self.ctx(v)
            producer = self.label(v.get("producer", "forger"))
            for t in v["txs"]:
                tx = D.build_tx(t, self.params)
                raw = tx.encode(validate=False)
                self.setup_log.append(raw.hex())
                r = apply_bytes(st, raw, ctx, self.params)
                if not r.ok:
                    raise AssertionError(f"setup transaction refused: {r.code} {t}")
                self.txids[(t["sender"], t["nonce"])] = r.txid
            settle_block(st, ctx, self.params, producer, D.parse_amount(v.get("reward", "0")))
        else:
            raise ValueError(kind)

    def setup(self, steps):
        for s in steps:
            self.step(s)
        return self

    def balances(self):
        out = {}
        for a, acct in self.state.accounts.items():
            out[a] = dict(acct.balances)
        return out

    def note_txid(self, tdesc, out):
        if out["result"].get("ok"):
            self.txids[(tdesc["sender"], tdesc["nonce"])] = bytes.fromhex(out["txid"])

    def run_tx(self, tdesc, c):
        """Apply one transaction as a one-transaction block; returns the output record."""
        tx = D.build_tx(tdesc, self.params)
        return self.apply_encoded(tx.encode(validate=False), c, tx)

    def run_bytes(self, data, c, description=None):
        """Apply one transaction given as stored bytes (a transaction of a recorded chain, as a node holds it), as a
        one-transaction block; returns the output record of `run_tx`. The bytes are decoded strictly and judged by the same rules;
        every signature is judged by the key provider in use. With `description`, the transaction that description builds is
        compared with the bytes, and the record says whether they are the same bytes (`matches_description`)."""
        c = c or {}
        try:
            tx = decode_transaction(data, self.params, genesis=self.ctx(c).height == 1)
        except Refusal:
            tx = None                                   # apply_encoded judges the bytes again and answers the refusal
        out = self.apply_encoded(data, c, tx)
        if description is not None:
            out["matches_description"] = D.build_tx(description, self.params).encode(validate=False) == data
        return out

    def run_item(self, item, c):
        """One transaction of a block or of an apply: a description (built and signed through the provider in use) or
        `{"hex": stored bytes, "transaction"?: description}`."""
        if "hex" in item:
            return self.run_bytes(bytes.fromhex(item["hex"]), c, item.get("transaction"))
        return self.run_tx(item, c)

    def apply_encoded(self, data, c, tx):
        """The record of one transaction applied as a one-transaction block; `tx` is its decoded form, None when the bytes do not decode."""
        st = self.state
        before = self.balances()
        escrow_before = set(st.escrow)
        assets_before = set(st.assets)
        ctx = self.ctx(c)
        r = apply_bytes(st, data, ctx, self.params)
        unsigned = tx.unsigned(validate=False) if tx is not None else None
        out = {"result": r.as_json(), "tx_hex": data.hex(), "tx_sha256": base.sha256(data).hex(), "tx_length": len(data),
               "unsigned_hex": unsigned.hex() if unsigned is not None and len(unsigned) <= 2000 else None}
        if r.ok:
            settle_block(st, ctx, self.params, self.label(c.get("producer", "forger")), D.parse_amount(c.get("reward", "0")))
            out["txid"] = r.txid.hex()
            out["fee"] = str(tx.fee)
            changes = {}
            for a, bal in self.balances().items():
                old = before.get(a, {})
                for asset in set(bal) | set(old):
                    delta = bal.get(asset, 0) - old.get(asset, 0)
                    if delta and a != self.label(c.get("producer", "forger")):
                        changes.setdefault(self.labels.get(a, a.hex()), {})[asset.hex()] = f"{delta:+d}"
            out["balance_changes"] = changes
            out["escrow_opened"] = sorted(e.hex() for e in set(st.escrow) - escrow_before)
            out["escrow_closed"] = sorted(e.hex() for e in escrow_before - set(st.escrow))
            out["assets_created"] = sorted(e.hex() for e in set(st.assets) - assets_before)
        out["digest"] = S.digest(st, self.params.features)
        return out


def run(setup, ctx, tdesc):
    w = World().setup(setup)
    return w, w.run_tx(tdesc, ctx)
