#!/usr/bin/env python3
"""Dump the states of the asset specification's reference model around every accepted operation of the nine AC-1 kinds, as
`ac1-states.txt` beside this file. The state crate's test (`testkit/ac_model_states.rs`) builds each state as a Rust state,
carries the differences with the production mutators, reverts them through the stored undo and compares with the model.

    PYTHONPATH=tools/seedbed-model python3 -B packages/state/tests/data/make-ac1-states.py [--check] [OUTPUT]

Standard library only. `--check` regenerates in memory and compares byte for byte with the file (exit 1 when they differ).
No record is written by hand and no byte is edited: every input is a stored generator record (`vectors/ac/ac-setups.jsonl`,
`ac-rules.jsonl`) and every output is the model's own state.

For every accepted `apply` record of asset_create, transfer, asset_exit, burn, asset_metadata_update and the four authority
operations, and for every setup no such record uses (kind `setup`):

  before    the state the setup builds with the model's own `World.setup` (its digest equals the stored one, or this stops)
  after     the state after the record's transaction as the generator applies it (its digest equals the record's, or this stops)
  restored  from a fresh `before`, the model's `apply_block` with the same transaction bytes twice: the first is accepted, the
            second is refused (by its own checks: `asset_already_exists` for a creation, `bad_nonce` for the rest) and the
            model puts its snapshot back. The snapshot is the one taken at the start of
            that block, so `restored` equals `before` BY CONSTRUCTION; it is not an independent result of the undo records'
            contents. What is independent is the model's `before` and `after` states.

One line per record, fields separated by one space, lists by commas:

    source <file> <sha256>                                              the stored vector files this dump is tied to
    key <kid> <key hex>                                                  once per key, at the top
    case <record id> <setup id> <kind> <height>
    before | after | restored
    supply <asset> <issued> <burned> <migrated_out> <hosted> [<block_rewards> <burned_fees> <donations>]
    account <address> <nonce> <asset:amount,...|-> <auth>                auth: - | k:<kid> | s:<kid>:<kid> | m:<threshold>:<kid>,...
    keyindex <kid> <code:holder,...>
    asset <id> <name hex> <symbol hex> <decimals> <uri hex:content hash|-> <p | h:holder:pending|- | r>
    escrow <id> t <asset> <amount> <sender> <recipient> <unlock_slot> | h <...> <hash_lock> <expiry_height>
    escrowtotal <asset> <total>
    expect <supply> <accounts> <key_index> <assets> <escrow>             the model's section hashes for the state (- for a
                                                                         section the features in force leave out)
    order <shape> <height> <hash,...> <height digest>                    the shapes of the section order, by the model's hash
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(ROOT_DIR, "tools", "seedbed-model"))

from seedbed import base, desc as D, state as S  # noqa: E402
from seedbed.base import ROOT_ASSET, TAGS, th, u32  # noqa: E402
from seedbed.apply import apply_block  # noqa: E402
from seedbed.scenario import World  # noqa: E402

KINDS = ("asset_create", "transfer", "asset_exit", "burn", "asset_metadata_update",
         "authority_propose", "authority_renounce", "authority_accept", "authority_cancel")
SETUPS = os.path.join(ROOT_DIR, "vectors", "ac", "ac-setups.jsonl")
RULES = os.path.join(ROOT_DIR, "vectors", "ac", "ac-rules.jsonl")
DEFAULT_OUT = os.path.join(HERE, "ac1-states.txt")


def lst(items):
    items = list(items)
    return ",".join(items) if items else "-"


def kid(key):
    return base.key_id_of(key).hex()


def auth_text(auth, keys):
    if auth[0] == "none":
        return "-"
    if auth[0] == "key":
        keys.add(auth[1])
        return "k:" + kid(auth[1])
    if auth[0] == "key2":
        keys.update((auth[1], auth[2]))
        return "s:%s:%s" % (kid(auth[1]), kid(auth[2]))
    keys.update(auth[2])
    return "m:%d:%s" % (auth[1], ",".join(kid(k) for k in auth[2]))


def slot_text(slot):
    if slot[0] == "protocol":
        return "p"
    if slot[0] == "held":
        return "h:%s:%s" % (slot[1].hex(), "-" if slot[2] is None else slot[2].hex())
    return "r"


def dump(st, features, tag, keys):
    out = [tag]
    for asset in sorted(st.assets):
        r = st.assets[asset]
        line = "supply %s %d %d %d %d" % (asset.hex(), r.issued, r.burned, r.migrated_out, r.hosted)
        if asset == ROOT_ASSET:
            line += " %d %d %d" % (r.block_rewards, r.burned_fees, r.donations)
        out.append(line)
    for addr in sorted(st.accounts):
        a = st.accounts[addr]
        if not S.account_exists(a):
            continue
        bal = lst("%s:%d" % (k.hex(), v) for k, v in sorted(a.balances.items()) if v)
        out.append("account %s %d %s %s" % (addr.hex(), a.nonce, bal, auth_text(a.auth, keys)))
    for k in sorted(st.key_index):
        members = sorted(st.key_index[k])
        if members:
            out.append("keyindex %s %s" % (k.hex(), ",".join("%d:%s" % (c, h.hex()) for c, h in members)))
    for asset in sorted(st.assets):
        if asset == ROOT_ASSET:
            continue
        r = st.assets[asset]
        md = "-" if r.metadata is None else "%s:%s" % (r.metadata["uri"].hex(), r.metadata["content_hash"].hex())
        out.append("asset %s %s %s %d %s %s" % (asset.hex(), r.name.hex(), r.symbol.hex(), r.decimals, md, slot_text(r.authority_asset)))
    for eid in sorted(st.escrow):
        e = st.escrow[eid]
        if e.kind == "time_lock":
            out.append("escrow %s t %s %d %s %s %d" % (eid.hex(), e.asset.hex(), e.amount, e.sender.hex(), e.recipient.hex(), e.unlock_slot))
        else:
            out.append("escrow %s h %s %d %s %s %s %d" % (eid.hex(), e.asset.hex(), e.amount, e.sender.hex(), e.recipient.hex(), e.hash_lock.hex(), e.expiry_height))
    for asset in sorted(st.escrow_totals):
        out.append("escrowtotal %s %d" % (asset.hex(), st.escrow_totals[asset]))
    d = S.digest(st, features)["sections"]
    out.append("expect %s" % " ".join(d.get(n, "-") for n in ("supply", "accounts", "key_index", "assets", "escrow")))
    return out


def height_digest(height, hashes):
    return th(TAGS["csd2_height"], u32(height) + b"".join(hashes)).hex()


def order_lines():
    """The section order of the height digest (`state.md` 11 and 12): the eight, then finality, finality-rules, assets, escrow, each only
    when present. The hashes are fixed labels' SHA-256; the digest is the model's."""
    lab = lambda s: hashlib.sha256(s.encode("ascii")).digest()
    eight = [lab("section-%d" % i) for i in range(8)]
    fin, rules, assets, escrow = lab("finality"), lab("finality-rules"), lab("assets"), lab("escrow")
    shapes = (("full", [fin, rules, assets, escrow]), ("no_finality", [assets, escrow]),
              ("finality_only", [fin, assets, escrow]), ("assets_only", [fin, rules, assets]))
    out = []
    for name, later in shapes:
        hashes = eight + later
        out.append("order %s 50 %s %s" % (name, ",".join(h.hex() for h in hashes), height_digest(50, hashes)))
    return out


def records(path):
    with open(path, encoding="ascii") as f:
        return [json.loads(line) for line in f]


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def build():
    setups = {r["id"]: r for r in records(SETUPS) if "steps" in r}
    cases = [r for r in records(RULES) if r.get("op") == "apply" and r["output"]["result"].get("ok")
             and r["input"]["transaction"]["kind"] in KINDS]
    used = {r["input"]["setup"] for r in cases}
    jobs = [("rec", r) for r in cases] + [("setup", setups[s]) for s in sorted(setups) if s not in used]
    keys = set()
    body = []
    for what, r in jobs:
        sid = r["input"]["setup"] if what == "rec" else r["id"]
        setup = setups[sid]
        w = World().setup(setup["steps"])
        features = w.params.features
        if S.digest(w.state, features) != setup["digest"]:
            raise SystemExit("the model's digest of setup %s differs from the stored one" % sid)
        if what == "setup":
            body.append("case setup:%s %s setup %d" % (sid, sid, w.state.height))
            body += dump(w.state, features, "before", keys)
            continue
        ctx, tdesc = r["input"]["context"], r["input"]["transaction"]
        body.append("case %s %s %s %d" % (r["id"], sid, tdesc["kind"], ctx["height"]))
        probe = r["input"].get("params_for_transaction")
        if probe:
            w.step({"params": probe})
        features = w.params.features
        body += dump(w.state, features, "before", keys)
        out = w.run_tx(tdesc, ctx)
        if out["digest"] != r["output"]["digest"]:
            raise SystemExit("the model's digest after record %s differs from the stored one" % r["id"])
        body += dump(w.state, features, "after", keys)
        again = World().setup(setup["steps"])
        if probe:
            again.step({"params": probe})
        raw = D.build_tx(tdesc, again.params).encode(validate=False)
        ok, results = apply_block(again.state, [raw, raw], again.ctx(ctx), again.params, again.label(ctx.get("producer", "forger")),
                                  D.parse_amount(ctx.get("reward", "0")))
        if ok or [x.ok for x in results] != [True, False]:
            raise SystemExit("the twice-applied block of record %s did not end as expected" % r["id"])
        body += dump(again.state, features, "restored", keys)
    head = ["# the states of the asset specification's model around the AC-1 operations; make-ac1-states.py writes it, --check compares",
            "source vectors/ac/ac-setups.jsonl " + sha(SETUPS), "source vectors/ac/ac-rules.jsonl " + sha(RULES)]
    head += ["key %s %s" % (kid(k), k.hex()) for k in sorted(keys, key=kid)]
    return "\n".join(head + order_lines() + body) + "\n"


def main():
    args = [a for a in sys.argv[1:] if a != "--check"]
    out = args[0] if args else DEFAULT_OUT
    text = build()
    if "--check" in sys.argv[1:]:
        with open(out, encoding="ascii") as f:
            if f.read() != text:
                sys.stderr.write("%s is not what the generator writes\n" % out)
                sys.exit(1)
        print("ok: %s is up to date" % out)
        return
    with open(out, "w", encoding="ascii") as f:
        f.write(text)
    print("wrote %s (%d bytes)" % (out, len(text)))


if __name__ == "__main__":
    main()
