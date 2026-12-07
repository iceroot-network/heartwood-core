"""Replay the abstract escrow model against the rules model of tools/seedbed-model.

For random walks over the abstraction (model.py) this script builds, at every step, the concrete state of the
chain that leads to the step's block (locks opened by real transactions, earlier actions applied by the real
handlers) and compares, for every candidate action, the verdict of the abstraction with the verdict and the
refusal code of the rules model. It also exports the walks as traces (see export.py).

    python3 -B replay_check.py [--walks N] [--steps K] [--seed S] [--traces-out FILE]

The mapping: accounts A, B, C are `alice`, `bob`, `carol`; abstract height h is concrete height h + OFFSET; the
finalized height f is concrete OFFSET + f; a lock is opened by `alice` at a height below OFFSET with its expiry
OFFSET + E and a minimum lock of one block; the secret of a lock is 32 bytes of 0x11 and a wrong secret 0x12.
"""

import argparse
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "seedbed-model"))

import model as M  # noqa: E402
from seedbed.base import ROOT_ASSET, Refusal  # noqa: E402
from seedbed.desc import addr  # noqa: E402
from seedbed.scenario import World  # noqa: E402

OFFSET = 100
LABEL = {"A": "alice", "B": "bob", "C": "carol"}
ONE = 10 ** 18
GOLD = "native:alice:6"
SECRET_OK, SECRET_BAD = "11" * 32, "12" * 32


def apply_concrete_mutation(name):
    """Change the rules model in this process, to show that the comparison below notices a wrong payout."""
    from seedbed import apply as A, rules_escrow as R
    check_c, eff_c = R.HANDLERS["htlc_claim"]
    check_r, eff_r = R.HANDLERS["htlc_refund"]

    def put(kind, pair):
        R.HANDLERS[kind] = pair
        A.HANDLERS[kind] = pair                  # the dispatcher keeps its own merged table
    if name == "claim_credits_submitter":
        def eff(st, tx, ctx, params):
            e = st.close_escrow(tx.body["escrow_id"])
            st.credit(tx.sender, e.asset, e.amount)
            R._close_record(st, e, tx, ctx, "claimed", tx.body["secret"])
        put("htlc_claim", (check_c, eff))
    elif name == "refund_credits_recipient":
        def eff(st, tx, ctx, params):
            e = st.close_escrow(tx.body["escrow_id"])
            st.credit(e.recipient, e.asset, e.amount)
            R._close_record(st, e, tx, ctx, "refunded")
        put("htlc_refund", (check_r, eff))
    elif name == "claim_leaves_total":
        def eff(st, tx, ctx, params):
            e = st.close_escrow(tx.body["escrow_id"])
            st.escrow_totals[e.asset] = st.escrow_totals.get(e.asset, 0) + e.amount        # the stored total is not reduced
            st.credit(e.recipient, e.asset, e.amount)
            R._close_record(st, e, tx, ctx, "claimed", tx.body["secret"])
        put("htlc_claim", (check_c, eff))
    elif name:
        raise SystemExit("unknown concrete mutation " + name)


CONCRETE_MUTATIONS = ("claim_credits_submitter", "refund_credits_recipient", "claim_leaves_total")


def payout_difference(action, before, after, fee, total_now):
    """The balances of the three accounts and the escrow total after an accepted action, against what the abstraction's
    action says: the credited account gets one unit, the submitter pays the fee, nobody else changes, and the stored total
    is one unit per open lock (`total_after`). Returns a description of the first difference, or None."""
    credited, total_after, submitter = LABEL[action[4]], action[5], LABEL[action[2]]
    for sub in LABEL.values():
        a = addr(sub)
        delta = after.get(a, {}).get(ROOT_ASSET, 0) - before.get(a, {}).get(ROOT_ASSET, 0)
        want = (ONE if sub == credited else 0) - (fee if sub == submitter else 0)
        if delta != want:
            return f"{sub}: balance changed by {delta}, the abstraction says {want}"
    if total_now != total_after * ONE:
        return f"escrow total {total_now}, the abstraction says {total_after * ONE}"
    return None


def base_world(cfg):
    steps = [{"fund": {"account": n, "amount": str(1000 * ONE)}} for n in ("alice", "bob", "carol", "forger")]
    steps += [{"auth": {"account": n, "kind": "key", "nonce": 5}} for n in ("alice", "bob", "carol")]
    w = World().setup(steps)
    w.step({"params": {"min_lock_blocks": 1}})
    for i, (sender, recipient, expiry) in enumerate(cfg.locks):
        nonce = w.state.accounts[addr(LABEL[sender])].nonce + 1
        tx = {"kind": "htlc_lock", "sender": LABEL[sender], "nonce": nonce, "fee": "auto",
              "body": {"asset": "ROOT", "recipient": LABEL[recipient], "amount": str(ONE), "secret": SECRET_OK,
                       "expiry_height": OFFSET + expiry}}
        out = w.run_tx(tx, {"height": 10 + i, "slot": 10 + i, "finalized_height": 0})
        assert out["result"].get("ok"), out
    return w


def tx_desc(cfg, w, action, ids_by_lock):
    kind = "htlc_claim" if action[0] == "claim" else "htlc_refund"
    sub = LABEL[action[2]]
    nonce = w.state.accounts[addr(sub)].nonce + 1
    body = {"asset": "ROOT", "escrow_id": ids_by_lock[action[1]].hex()}
    if kind == "htlc_claim":
        body["secret"] = SECRET_OK if action[3] else SECRET_BAD
    return {"kind": kind, "sender": sub, "nonce": nonce, "fee": "auto", "body": body}


def expected_code(cfg, chain, action, fin):
    """The refusal code the rules model must answer for an invalid candidate, or "ok"."""
    lock = action[1]
    sender, recipient, expiry = cfg.locks[lock]
    open_ = not any(n[2] and n[2][1] == lock for n in chain)
    if M.action_spec_valid(cfg, chain, action, fin, False, 0):
        return "ok"
    if not open_:
        return "escrow_entry_not_found"
    if action[0] == "claim":
        if not action[3]:
            return "htlc_secret_mismatch"
        return "htlc_expired"
    if action[2] != sender:
        return "not_lock_sender"
    return "htlc_not_expired"


def concrete_after(cfg, chain):
    """The world after the blocks of `chain` (nodes from the root), and the escrow id of every lock."""
    w = base_world(cfg)
    ids_by_lock = {}
    # the locks were opened in order, one per transaction; the escrow id of a lock is its transaction's id
    entries = sorted(w.state.escrow.values(), key=lambda e: w.state.escrow_index[e.id]["created_height"])
    for i, e in enumerate(entries):
        ids_by_lock[i] = e.id
    for node in chain[1:]:
        a = node[2]
        if a is None:
            continue
        d = tx_desc(cfg, w, a, ids_by_lock)
        ctx = {"height": OFFSET + node[1], "slot": OFFSET + node[1], "finalized_height": OFFSET + node[3], "paused": node[4]}
        out = w.run_tx(d, ctx)
        assert out["result"].get("ok"), ("a block of the abstraction was refused by the rules model", a, out["result"], ctx)
    return w, ids_by_lock


def check_state(cfg, root, rng, stats, trace_out=None):
    """Compare every candidate at one randomly chosen alive node."""
    alive = M.alive_nodes(root)
    flen0, _ = M.final_length(root)

    def has_valid_refund(entry):
        p, n, a = entry
        ch = list(a) + [n]
        return n[1] < cfg.max_height and any(act and act[0] == "refund" and expected_code(cfg, ch, act, fin) == "ok"
                                              for act, fin, _ in M.candidates(cfg, root, p, n, ch, flen0))
    refundable = [e for e in alive if has_valid_refund(e)]
    # a refund needs a final expiry and a random node rarely offers one, so half of the choices go to nodes that do
    path, node, anc = rng.choice(refundable if refundable and rng.random() < 0.5 else alive)
    chain = list(anc) + [node]
    if node[1] >= cfg.max_height:
        return
    try:
        w, ids_by_lock = concrete_after(cfg, chain)
    except Refusal as stop:                      # the rules model's own supply check stopped it while it applied the chain
        stats["differences"].append({"chain": [n[2] for n in chain], "payout": f"the rules model stopped with {stop.code}"})
        return
    flen, _ = M.final_length(root)
    for action, fin, paused in M.candidates(cfg, root, path, node, chain, flen):
        if action is None:
            continue
        height = node[1] + 1
        want = expected_code(cfg, chain, action, fin)
        probe = w.state.copy()
        w2 = World(w.params)
        w2.state = probe
        w2.labels = dict(w.labels)
        d = tx_desc(cfg, w2, action, ids_by_lock)
        ctx = {"height": OFFSET + height, "slot": OFFSET + height, "finalized_height": OFFSET + fin, "paused": paused}
        before = w2.balances()
        try:
            out = w2.run_tx(d, ctx)
        except Refusal as stop:                  # the rules model's own supply check stopped it: a wrong payout of any kind
            stats["differences"].append({"action": action, "fin": fin, "paused": paused, "chain": [n[2] for n in chain],
                                         "payout": f"the rules model stopped with {stop.code}"})
            stats["compared"] += 1
            continue
        got = "ok" if out["result"].get("ok") else out["result"]["error"]
        stats["compared"] += 1
        if got == "ok" and want == "ok":
            stats["payouts_checked"] += 1
            diff = payout_difference(action, before, w2.balances(), int(out["fee"]), w2.state.escrow_totals.get(ROOT_ASSET, 0))
            if diff:
                stats["differences"].append({"action": action, "fin": fin, "paused": paused, "chain": [n[2] for n in chain], "payout": diff})
        if got != want:
            stats["differences"].append({"action": action, "fin": fin, "paused": paused, "chain": [n[2] for n in chain], "abstraction": want, "rules": got})
        else:
            stats["agree"] += 1
            stats["codes"][got] = stats["codes"].get(got, 0) + 1
        if trace_out is not None:
            trace_out.append({"lock": action[1], "kind": action[0], "submitter": action[2], "secret_ok": action[3] if action[0] == "claim" else None,
                              "height": height, "finalized_height": fin, "paused": paused,
                              "lock_open": not any(n[2] and n[2][1] == action[1] for n in chain), "expected": want})


def random_walk(cfg, rng, steps):
    root = M.ROOT
    seen = []
    for _ in range(steps):
        succ = [(e, r) for e, r, v in M.successors(cfg, root) if r is not None]
        if not succ:
            break
        # finality is rare in a uniform walk and a refund needs an expiry that is final, so finalizing is favoured
        ev, root = rng.choices(succ, weights=[16 if e[0] == "finalize" else 1 for e, _ in succ])[0]
        seen.append(root)
    return seen


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--walks", type=int, default=60)
    ap.add_argument("--steps", type=int, default=7)
    ap.add_argument("--seed", type=int, default=20261020)
    ap.add_argument("--locks", type=int, default=2)
    ap.add_argument("--traces-out", default=None)
    ap.add_argument("--concrete-mutation", default="", help="change the rules model; the run must then find a difference (exit 0)")
    a = ap.parse_args(argv)
    apply_concrete_mutation(a.concrete_mutation)
    import explore
    cfg = M.Cfg(locks=explore.LOCK_SETS[a.locks], max_height=5, max_blocks=7)
    rng = random.Random(a.seed)
    stats = {"compared": 0, "agree": 0, "differences": [], "codes": {}, "states": 0, "payouts_checked": 0}
    traces = []
    for _ in range(a.walks):
        for root in random_walk(cfg, rng, a.steps):
            stats["states"] += 1
            check_state(cfg, root, rng, stats, traces if a.traces_out else None)
    print(json.dumps({k: (v if k != "differences" else v[:5]) for k, v in stats.items()}, sort_keys=True))
    if a.traces_out:
        with open(a.traces_out, "w") as f:
            for t in traces:
                f.write(json.dumps(t, sort_keys=True) + "\n")
    if a.concrete_mutation:
        return 0 if stats["differences"] else 1      # a mutation must be caught
    return 1 if stats["differences"] else 0


if __name__ == "__main__":
    sys.exit(main())
