"""The JSON-lines subject: one request per line on stdin, one answer per line on stdout.

A request is {"op": ..., ...}; an answer is {"ok": ...} or {"error": code}. The state lives for the whole
session. Operations:

  reset {params?}                          a fresh world (network parameters overridden as in a scenario); the key pool is off again
  pool {size?}                             the key pool on the pipe: only on a fresh world (straight after `reset`, before any
                                           `setup`, `apply` or `replay`). From then on every public key and every signature of a
                                           built transaction or offer is asked of the caller on this same pipe, one line each way:
                                             {"call": "key", "args": {"index": i}, "id": ...}       answered by {"key": hex}
                                             {"call": "sign", "args": {"key": i, "message": hex}}   answered by {"sig": hex}
                                           (`id` is the id of the request being served, when it had one). A key label takes the next
                                           pool index the first time it is asked for; `size` (default 100,000) is how many it may take.
                                           No signature over another message is asked for: a `valid: false` entry stops the model
  setup {steps}                            apply scenario steps (docs/spec/assets.md, "Scenarios")
  decode {hex, kind?}                      a whole transaction, or a body of the named kind
  encode {transaction}                     a transaction description to bytes, with its id and fee floor
  ids {asset|entry|offer|...}              the ids of the asset layer
  fee {transaction}                        the fee units and floor of a description
  apply {transaction, context}             one transaction as a one-transaction block
  replay {blocks, milestones?}             blocks of transactions; the digest after each. With `milestones` (a milestone file and
                                           a round schedule, `rounds.Schedule`) each block is judged under the entries in force for it
  digest {}                                the model's digest of the current state
  view {view, id, ...}                     asset, exits, lock or wallet view (`id`: an asset, a lock id or an account); and
                                           asset_list {creator?, symbol?, offset?, limit?}, balance {id, asset?} (ROOT when no
                                           asset) and block {height} (a block of an earlier `replay`: its accepted transactions
                                           and the change of each asset's counters over the block; null for another height)
  invariant {}                             the supply invariant over the current state

A transaction of `apply` and of a replay block is a description, or stored bytes: {"hex": the transaction as a node holds it,
"transaction"?: a description}. Stored bytes are decoded strictly and judged by the same rules as a built transaction; every
signature in them is judged by the key provider in use (the stand-in streams, or the pool's pipe: it accepts the signatures it
made). With a description the record adds `matches_description`: whether that description builds exactly these bytes.
`"signatures": "recorded"` on an `apply` or a `replay` takes the signatures of the stored bytes as recorded, for a chain that another
tool signed and the nodes already judged: a signature of the right length for a key of the right length is accepted, and the answer
adds `unchecked_signatures`, how many were taken so. `"verified"` sends each signature the provider does not hold to the caller on the pipe
(`verify`, answered `{"ok": bool}` by the production verifier) and adds `caller_verified_signatures`. The default, `"provider"`, judges every signature as above.
"""

import contextlib
import json
import sys

from . import codec, desc as D, ids, keys, state as S, views
from .base import ROOT_ASSET, Refusal
from .fees import fee_floor
from .jsonform import body_to_json
from .scenario import World, make_params


class Session:
    """`call(name, args)` is the line to the caller of the key pool: it writes one request and returns the one answer. A session
    made without it has no pool to switch on."""

    def __init__(self, call=None):
        self.world = World()
        self.call = call
        self.fresh = True           # no setup, apply or replay since the world was made: the pool may still be switched on
        self.pipe = None            # the pool's provider, once `pool` has been answered

    def handle(self, req):
        op = req["op"]
        if op == "pool":
            return self.pool(req)
        if op in ("setup", "apply", "replay"):
            self.fresh = False
        with contextlib.ExitStack() as stack:
            if self.pipe is not None:
                stack.enter_context(keys.use(self.pipe))
            recorded = verified = None
            mode = req.get("signatures", "provider") if op in ("apply", "replay") else "provider"
            if mode == "recorded":
                recorded = stack.enter_context(keys.use(keys.Recorded(keys.current())))
            elif mode == "verified":
                if self.call is None:
                    raise keys.PipeError("signatures: verified needs a caller to verify, and this session has none")
                verified = stack.enter_context(keys.use(keys.Verified(keys.current(), self.call)))
            elif mode != "provider":
                raise ValueError(f"signatures: {mode!r} is neither provider, recorded nor verified")
            ans = self.serve(req)
        if recorded is not None:
            ans["unchecked_signatures"] = recorded.unchecked
        if verified is not None:
            ans["caller_verified_signatures"] = verified.asked
        return ans

    def pool(self, req):
        if self.call is None:
            raise keys.PipeError("pool: this session has no caller to ask for keys")
        if not self.fresh:
            raise keys.PipeError("pool: refused after a setup, an apply or a replay; send it straight after reset")
        if self.pipe is not None:
            raise keys.PipeError("pool: already on")
        self.pipe = keys.Pipe(self.call, req.get("size", keys.POOL_MAX))
        return {"ok": True, "size": self.pipe.size}

    def serve(self, req):
        op = req["op"]
        w = self.world
        if op == "reset":
            self.world = World(make_params(req.get("params")))
            self.fresh, self.pipe = True, None
            return {"ok": True}
        if op == "setup":
            w.setup(req["steps"])
            return {"ok": True, "digest": S.digest(w.state, w.params.features)}
        if op == "decode":
            raw = bytes.fromhex(req["hex"])
            if req.get("kind"):
                r = codec.Reader(raw)
                b = codec.decode_body(req["kind"], r, w.params)
                r.done()
                return {"body": body_to_json(req["kind"], b)}
            tx = codec.decode_transaction(raw, w.params)
            return {"kind": tx.kind, "txid": tx.txid().hex(), "body": body_to_json(tx.kind, tx.body)}
        if op == "encode":
            tx = D.build_tx(req["transaction"], w.params)
            raw = tx.encode(validate=False)
            return {"hex": raw.hex(), "length": len(raw), "txid": tx.txid().hex(), "fee": str(tx.fee)}
        if op == "fee":
            tx = D.build_tx({**req["transaction"], "fee": "auto"}, w.params)
            units, floor = fee_floor(tx, w.params)
            return {"fee_units": str(units), "floor": str(floor)}
        if op == "ids":
            p = w.params
            if "native_asset" in req:
                a = req["native_asset"]
                return {"asset_id": ids.native_asset_id(a.get("chain_id", p.chain_id), bytes.fromhex(a["genesis_hash"]) if "genesis_hash" in a else p.genesis_hash,
                                                        D.addr(a["creator"]), a["nonce"]).hex()}
            if "entry" in req:
                return {"escrow_id": ids.time_lock_entry_id(bytes.fromhex(req["entry"]["txid"]), req["entry"]["index"]).hex()}
            if "hash_lock" in req:
                return {"hash_lock": ids.hash_lock(bytes.fromhex(req["hash_lock"])).hex()}
            raise ValueError("ids")
        if op == "apply":
            return w.run_item(req["transaction"], req.get("context", {}))
        if op == "replay":
            outs = []
            if req.get("milestones"):
                w.use_schedule(req["milestones"])
            for b in req["blocks"]:
                w.enter_block(b)
                before = w.counters()
                res = [w.run_item(t, b) for t in b["txs"]]
                w.note_block(b, res, before)
                outs.append({"results": [r["result"] for r in res], "digest": S.digest(w.state, w.params.features)})
            return {"blocks": outs}
        if op == "digest":
            return S.digest(w.state, w.params.features)
        if op == "invariant":
            S.check_supply(w.state)
            return {"ok": True}
        if op == "view":
            v = req["view"]
            if v == "asset":
                return {"view": views.asset_view(w.state, D.asset(req["id"], w.params))}
            if v == "exits":
                return {"view": views.exits_view(w.state, D.asset(req["id"], w.params))}
            if v == "asset_list":
                return {"view": views.asset_list_view(w.state, D.addr(req["creator"]) if req.get("creator") is not None else None,
                                                      req.get("symbol"), req.get("offset", 0), req.get("limit"))}
            if v == "balance":
                return {"view": views.balance_view(w.state, D.addr(req["id"]), D.asset(req["asset"], w.params) if "asset" in req else ROOT_ASSET)}
            if v == "block":
                return {"view": w.blocks.get(req["height"])}
            if v == "lock":
                return {"view": views.lock_view(w.state, bytes.fromhex(req["id"]), req.get("finalized_height", 0))}
            if v == "wallet":
                return {"view": views.wallet_view(w.state, D.addr(req["id"]), req.get("slot", 0), req.get("finalized_height", 0))}
        raise ValueError(f"unknown op {op}")


def pipe_caller(current):
    """The line to the caller of the key pool on stdout and stdin. `current` holds the id of the request being served."""
    def call(name, args):
        out = {"call": name, "args": args}
        if current["id"] is not None:
            out["id"] = current["id"]
        print(json.dumps(out, sort_keys=True, separators=(",", ":")), flush=True)
        line = sys.stdin.readline()
        if not line:
            raise keys.PipeError("the caller closed the pipe during a call")
        ans = json.loads(line)
        if isinstance(ans, dict) and ("error" in ans or "fault" in ans):
            raise keys.PipeError(f"the caller answered a {name} call with {ans!r}")
        return ans
    return call


def main(argv):
    current = {"id": None}
    sess = Session(pipe_caller(current))
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            current["id"] = req.get("id") if isinstance(req, dict) else None
            ans = sess.handle(req)
        except Refusal as r:
            ans = {"error": r.code}
        except Exception as e:                                        # a model fault is reported, never hidden
            ans = {"fault": f"{type(e).__name__}: {e}"}
        print(json.dumps(ans, sort_keys=True, separators=(",", ":")), flush=True)
    return 0
