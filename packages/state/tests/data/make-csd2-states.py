#!/usr/bin/env python3
"""Dump the states of the specification's reference model, one per CSD-2 section record of class I12, as
`csd2-states.txt` beside this file. The state crate's test `csd2_states` builds each state from its dump and
compares the section hashes with the vectors (vectors/id/I12.jsonl).

    PYTHONPATH=tools/idref python3 -B packages/state/tests/data/make-csd2-states.py [OUTPUT]

Standard library only. Public keys are written as key ids; the test reads the keys from
vectors/id/fixtures/signatures.json. One line per record, fields separated by one space, lists by commas:

    state <chain> <height>
    tip <height> <block id> <timestamp>
    supply <asset> <issued> <burned> <migrated_out> <hosted> [<block_rewards> <burned_fees> <donations>]
    round <number> <seated,...|-> <order,...|-> <account:blocks,...|->
    missed <start:account,...|->
    account <address> <nonce> <asset:amount,...|-> <auth> <name|-> <name:bp,...|-> <ever_validator>
    validator <account> <name> <kid:since> <kid:since> <kid:since:at_round|-> <status> <resigned> <share:days:payout:changed|->
              <registered> <produced> <forged_fees> <burned_fees> <forged_rewards> <donations> <last_block|->
    keyindex <kid> <code:holder,...>
    name <name> <holder> <registered> <transfers> <last_claim>

    expect <section hashes,...> <height digest> <payload lengths,...>     (what the model's CSD-2 gives for the state)

with auth one of `-`, `k:<kid>`, `s:<kid>:<kid>` or `m:<threshold>:<kid>,...`.
"""
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True

from idref import model as M  # noqa: E402
from idref import vectors as V  # noqa: E402


def h(b):
    return b.hex()


def lst(items):
    items = list(items)
    return ",".join(items) if items else "-"


def dump_state(chain, st):
    c = M.csd2(st)
    out = ["state %s %d" % (chain, st.height),
           "expect %s %s %s" % (",".join(h(x) for x in c.section_hashes), h(c.height_digest),
                                ",".join(str(len(p)) for _, p in c.sections)), "tip %d %s %d" % (st.height, h(st.last_id), st.last_timestamp)]
    for asset in sorted(st.supply):
        r = st.supply[asset]
        line = "supply %s %d %d %d %d" % (h(asset), r["issued"], r["burned"], r["migrated_out"], r["hosted"])
        if asset == M.ROOT:
            line += " %d %d %d" % (r["block_rewards"], r["burned_fees"], r["donations"])
        out.append(line)
    rd = st.round
    out.append("round %d %s %s %s" % (
        rd.number, lst(h(a) for a in rd.seated), lst(h(a) for a in rd.order),
        lst("%s:%d" % (h(a), n) for a, n in sorted(rd.produced.items()))))
    out.append("missed %s" % lst("%d:%s" % (t, h(a)) for t, a in st.missed))
    for addr, acc in sorted(st.accounts.items()):
        if not acc.exists():
            continue
        bal = lst("%s:%d" % (h(k), v) for k, v in sorted(acc.balances.items()) if v > 0)
        if acc.auth is None:
            auth = "-"
        elif acc.auth[0] == "key":
            auth = "k:" + h(acc.auth[1])
        elif acc.auth[0] == "key2":
            auth = "s:%s:%s" % (h(acc.auth[1]), h(acc.auth[2]))
        else:
            auth = "m:%d:%s" % (acc.auth[1], ",".join(h(k) for k in acc.auth[2]))
        name = acc.name.decode("ascii") if acc.name else "-"
        vote = lst("%s:%d" % (n.decode("ascii"), bp) for n, bp in acc.vote) if acc.vote else "-"
        out.append("account %s %d %s %s %s %s %d" % (h(addr), acc.nonce, bal, auth, name, vote, 1 if acc.ever_validator else 0))
    for addr, v in sorted(st.validators.items()):
        pend = "-" if v.pending is None else "%s:%d:%d" % (h(v.pending[0]), v.pending[1], v.pending[2])
        terms = "-" if v.terms is None else "%d:%d:%s:%d" % (v.terms[0], v.terms[1], h(v.terms[2]), v.terms[3])
        out.append("validator %s %s %s:%d %s:%d %s %d %d %s %d %d %d %d %d %d %s" % (
            h(addr), v.name.decode("ascii"), h(v.consensus[0]), v.consensus[1], h(v.node[0]), v.node[1], pend,
            v.status, v.resigned_at, terms, v.registered, v.produced, v.forged_fees, v.burned_fees,
            v.forged_rewards, v.donations, "-" if v.last_block is None else h(v.last_block)))
    for kid, s in sorted(st.key_index.items()):
        if s:
            out.append("keyindex %s %s" % (h(kid), ",".join("%d:%s" % (c, h(a)) for c, a in sorted(s))))
    for name, r in sorted(st.names.items()):
        out.append("name %s %s %d %d %d" % (name.decode("ascii"), h(r.holder), r.registered, r.transfers, r.last_claim))
    return out


def fixture_key_ids():
    path = os.path.join(HERE, "..", "..", "..", "..", "vectors", "id", "fixtures", "signatures.json")
    with open(path, encoding="ascii") as f:
        keys = json.load(f)["keys"]
    return [M.key_id(bytes.fromhex(k)) for _, k in sorted(keys.items())]


NAME_LETTERS = "abcdefghijklmnopqrstuvwxyz"


def synthetic_state(seed, kids):
    """A state made of random records that keep the invariants of state.md (several assets, every
    optional field, shared multisig members), for the fields the chains of the vectors never reach.
    The model's CSD-2 of it is the expectation."""
    r = random.Random(seed)
    rb = lambda n: bytes(r.randrange(256) for _ in range(n))
    st = M.State()
    st.height = r.randrange(2, 1 << 20)
    st.last_id, st.last_timestamp = rb(32), r.randrange(1 << 30)
    pool = list(kids)
    r.shuffle(pool)
    used = set()

    def key():
        k = pool.pop()
        return k

    names = set()

    def new_name():
        while True:
            n = "".join(r.choice(NAME_LETTERS) for _ in range(r.randrange(3, 13)))
            if n not in names:
                names.add(n)
                return n.encode("ascii")

    extra = rb(32)
    hosted = {M.ROOT: 0, extra: 0}
    count = r.randrange(0, 11)
    addrs = sorted({rb(32) for _ in range(count)})
    validators = r.sample(addrs, r.randrange(0, min(len(addrs), 6) + 1)) if addrs else []
    shared = []
    for a in addrs:
        acc = M.Account()
        acc.nonce = r.randrange(40) if r.random() < .5 else r.randrange(1 << 64)
        for asset, p in ((M.ROOT, .7), (extra, .3)):
            if r.random() < p:
                v = r.choice([r.randrange(1000), r.randrange(1 << 64), r.randrange(1 << 96)])
                if v:
                    acc.balances[asset] = v
                    hosted[asset] += v
        form = r.randrange(4) if a not in validators else 1
        if form == 1 and pool:
            k = key()
            acc.auth = ("key", k)
            M.add_membership(st, k, 0, a)
        elif form == 2 and len(pool) > 1:
            k1, k2 = key(), key()
            acc.auth = ("key2", k1, k2)
            M.add_membership(st, k1, 0, a)
            M.add_membership(st, k2, 1, a)
        elif form == 3 and len(pool) > 5:
            members = []
            for _ in range(r.randrange(2, 5)):
                k = r.choice(shared) if shared and r.random() < .4 else key()
                if k not in members:
                    members.append(k)
                if k not in shared:
                    shared.append(k)
            if len(members) >= 2:
                acc.auth = ("multi", r.randrange(1, len(members) + 1), tuple(members))
                for k in members:
                    M.add_membership(st, k, 6, a)
        if a in validators or r.random() < .25:
            acc.name = new_name()
            st.names[acc.name] = M.NameRec(a, r.randrange(1, 1000), r.randrange(4), r.randrange(1000))
        if r.random() < .15 and pool:
            M.add_membership(st, key(), 7, a)
        if not acc.exists():
            acc.nonce = 1
        st.accounts[a] = acc
    for a in validators:
        acc = st.accounts[a]
        acc.ever_validator = True
        v = M.Validator(a, acc.name, (key(), 1), (key(), r.randrange(1, 6)))
        M.add_membership(st, v.consensus[0], 2, a)
        M.add_membership(st, v.node[0], 3, a)
        if r.random() < .3 and pool:
            v.pending = (key(), r.randrange(1, 500), r.randrange(2, 40))
            M.add_membership(st, v.pending[0], 2, a)
        if r.random() < .3 and pool:
            M.add_membership(st, key(), r.choice((2, 3)), a)
        v.status = r.choice((0, 0, 0, 1, 2))
        v.resigned_at = r.randrange(300)
        if r.random() < .4:
            v.terms = (r.randrange(10001), r.choice((1, 7)), rb(32), r.randrange(400))
        v.registered, v.produced = 1, r.randrange(90)
        v.forged_fees, v.burned_fees, v.forged_rewards, v.donations = (r.randrange(1 << 80) for _ in range(4))
        v.last_block = rb(32) if r.random() < .7 else None
        st.validators[a] = v
    vnames = [st.validators[a].name for a in validators]
    for a, acc in st.accounts.items():
        if a not in validators and vnames and r.random() < .35:
            chosen = sorted(set(r.choice(vnames) for _ in range(r.randrange(1, 4))))
            left, shares = 10000, []
            for i in range(len(chosen)):
                take = left if i == len(chosen) - 1 else r.randrange(1, left - (len(chosen) - 1 - i) + 1)
                shares.append(take)
                left -= take
            acc.vote = list(zip(chosen, shares))
    for asset in (M.ROOT, extra):
        rec = M.new_supply_record(asset == M.ROOT)
        rec["hosted"] = hosted[asset]
        rec["burned"] = r.randrange(1 << 64)
        rec["issued"] = rec["hosted"] + rec["burned"]
        if asset == M.ROOT:
            rec["block_rewards"], rec["burned_fees"], rec["donations"] = r.randrange(1 << 64), r.randrange(1 << 40), r.randrange(1 << 40)
        st.supply[asset] = rec
    seats = list(validators)
    r.shuffle(seats)
    order = list(seats)
    r.shuffle(order)
    st.round = M.RoundState(r.randrange(1, 500), seats, order, {a: r.randrange(1, 6) for a in seats if r.random() < .5})
    t = r.randrange(1 << 20)
    for _ in range(r.randrange(5) if seats else 0):
        t += r.randrange(1, 30)
        st.missed.append((t, r.choice(seats)))
    return st


def main(argv):
    path = argv[0] if argv else os.path.join(HERE, "csd2-states.txt")
    ctx = V.build(V.load_signer(), final=True)
    wanted = {}
    for rec in ctx.records["I12"]:
        if rec["op"] == "csd2_sections":
            wanted.setdefault(rec["input"]["chain"], []).append(rec["input"]["height"])
    lines = []
    for chain in sorted(wanted):
        world = ctx.worlds[chain]
        for height in sorted(wanted[chain]):
            lines += dump_state(chain, world.states[height - 1])
    kids = fixture_key_ids()
    for seed in range(40):
        st = synthetic_state(seed, kids)
        lines += dump_state("synthetic-%d" % seed, st)
    with open(path, "w", encoding="ascii", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print("wrote %d lines for %d states to %s" % (len(lines), sum(len(v) for v in wanted.values()), path))


if __name__ == "__main__":
    main(sys.argv[1:])
