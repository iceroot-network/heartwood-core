"""Export random traces of the escrow abstraction for replay through a node's handlers.

    python3 -B export.py [--traces 1000] [--steps 8] [--seed N] [--out traces.jsonl]

One JSON object per line, in the shape of Quint's trace format (ITF): `#meta`, `vars` and `states`, where each
state holds the variables of escrow.qnt (`blocks`, `finalized`, `nextId`) and `#meta.index`. Beside the
states, each trace has `handler_calls`: for every block that carries an action, the context the handler is
judged under and the verdict the abstraction gives, so that a harness can replay the calls without reading the
states:

  { "block": id, "kind": "htlc_claim" | "htlc_refund", "lock": n, "submitter": "A", "secret_ok": bool,
    "height": h, "finalized_height": f, "paused": bool, "expected": "ok" }

and `refused_calls`: calls the abstraction refuses at the same points, with the refusal code the specification
gives (`escrow_entry_not_found`, `htlc_secret_mismatch`, `htlc_expired`, `not_lock_sender`, `htlc_not_expired`).

The traces come from this Python model because Quint's simulator is not installed on the build host; the same
JSON shape is what `quint run --out-itf` writes for escrow.qnt, plus the two call lists, which a converter adds.
The file ends with the counterexample of the unauthorized refund as a negative call: the unmutated handler must
answer `not_lock_sender` and leave the state unchanged.
"""

import argparse
import json
import random
import sys

import model as M

KIND = {"claim": "htlc_claim", "refund": "htlc_refund"}


def code_for(cfg, open_, action, fin):
    sender, recipient, expiry = cfg.locks[action[1]]
    if not open_:
        return "escrow_entry_not_found"
    if action[0] == "claim":
        if not action[3]:
            return "htlc_secret_mismatch"
        return "htlc_expired" if fin >= expiry else "ok"
    if action[2] != sender:
        return "not_lock_sender"
    return "ok" if fin >= expiry else "htlc_not_expired"


def walk(cfg, rng, steps):
    blocks = {}          # id -> dict
    finalized = []
    nxt = 1
    states = []
    handler, refused = [], []

    def snapshot(i):
        states.append({"#meta": {"index": i}, "blocks": {"#map": [[b["id"], b] for b in blocks.values()]},
                       "finalized": list(finalized), "nextId": nxt})

    snapshot(0)
    for step in range(1, steps + 1):
        alive = [0] + [b["id"] for b in blocks.values() if _alive(blocks, finalized, b)]
        if rng.random() < 0.3 and blocks:
            tip_children = [b for b in blocks.values() if b["chain"][:-1] == finalized]
            if tip_children:
                c = rng.choice(tip_children)
                finalized.append(c["id"])
                snapshot(step)
                continue
        parent = rng.choice(alive)
        pchain = [] if parent == 0 else blocks[parent]["chain"]
        height = len(pchain)
        if height >= cfg.max_height:
            snapshot(step)
            continue
        lo = 0 if parent == 0 else blocks[parent]["fin"]
        fin = rng.randint(lo, min(len(finalized), height))
        paused = rng.random() < 0.15
        lock = rng.randrange(len(cfg.locks))
        sender, recipient, expiry = cfg.locks[lock]
        kind = rng.choice(("claim", "refund", "none", "claim", "refund"))
        action = None
        if kind == "claim":
            action = ("claim", lock, rng.choice(M.ACCOUNTS), rng.random() < 0.85)
        elif kind == "refund":
            action = ("refund", lock, rng.choice(M.ACCOUNTS))
        open_ = not any(blocks[i]["action"] and blocks[i]["action"][1] == lock for i in pchain)
        if action is not None:
            code = code_for(cfg, open_, action, fin)
            call = {"kind": KIND[action[0]], "lock": lock, "submitter": action[2], "secret_ok": action[3] if action[0] == "claim" else None,
                    "height": height + 1, "finalized_height": fin, "paused": paused}
            if code != "ok":
                refused.append({**call, "expected": code, "after_block": parent})
                snapshot(step)
                continue
            call["block"] = nxt
            call["expected"] = "ok"
            handler.append(call)
        blocks[nxt] = {"id": nxt, "chain": pchain + [nxt], "height": height + 1, "action": list(action) if action else None,
                       "fin": fin, "paused": paused}
        nxt += 1
        snapshot(step)
    return {"#meta": {"format": "ITF", "source": "tools/models/escrow/export.py", "description": "random walk of the escrow abstraction"},
            "vars": ["blocks", "finalized", "nextId"], "states": states, "handler_calls": handler, "refused_calls": refused}


def _alive(blocks, finalized, b):
    n = min(len(b["chain"]), len(finalized))
    return b["chain"][:n] == finalized[:n]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--traces", type=int, default=1000)
    ap.add_argument("--steps", type=int, default=8)
    ap.add_argument("--seed", type=int, default=20261020)
    ap.add_argument("--locks", type=int, default=2)
    ap.add_argument("--out", default="traces.jsonl")
    a = ap.parse_args(argv)
    import explore
    cfg = M.Cfg(locks=explore.LOCK_SETS[a.locks], max_height=6, max_blocks=10)
    rng = random.Random(a.seed)
    calls = refused = 0
    with open(a.out, "w") as f:
        for _ in range(a.traces):
            t = walk(cfg, rng, a.steps)
            calls += len(t["handler_calls"])
            refused += len(t["refused_calls"])
            f.write(json.dumps(t, sort_keys=True) + "\n")
        # the counterexample of the unauthorized refund, as a negative call
        neg = {"#meta": {"format": "ITF", "description": "the refund of a lock by an account that is not its sender, after the expiry is final"},
               "vars": [], "states": [], "handler_calls": [],
               "refused_calls": [{"kind": "htlc_refund", "lock": 0, "submitter": "B", "secret_ok": None, "height": 3, "finalized_height": 2,
                                  "paused": False, "expected": "not_lock_sender", "after_block": 0}]}
        f.write(json.dumps(neg, sort_keys=True) + "\n")
    print(json.dumps({"traces": a.traces + 1, "handler_calls": calls, "refused_calls": refused, "out": a.out}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
