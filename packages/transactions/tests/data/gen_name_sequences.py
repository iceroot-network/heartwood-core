"""Writes name_sequences.txt: random sequences of name registrations and claims, judged and applied
by the reference model (tools/idref). Run from anywhere:
    python3 -B gen_name_sequences.py [SEED [COUNT]] > name_sequences.txt

A sequence is a block of lines:

    seq <n>
    acct <i> nonce=<n> bound=<0|1> name=<name|-> at=<height of its registration> val=<0|1>   accounts 0 to 9; address = 32 bytes of i + 1
    <step> => <verdict> <state hash>                          one line per step

Steps (heights never decrease inside a sequence; every transaction nonce is the sender's nonce + 1):

    reg <h> <acct> <name>                       NAME_REGISTER
    claim <h> <claimant> <holder> <name> <holder_nonce> <expiry> <members,...>
                                                NAME_CLAIM; the members are the signers the holder's
                                                record asks for (an honest authorization), the
                                                signatures themselves are not modelled here
    bump <acct>                                 the account sends some other transaction (nonce + 1)
    upgrade <acct> <k2|m<t>of<n>>               the account gains a second key or becomes a multisig
    val <acct>                                  the account registers a validator (ever_validator)

The verdict is the first refusal of stages 3 and 5 of operations.md (`ok` when none). The state hash
is the first 16 hex digits of the SHA-256 of the state text the Rust test builds the same way:
for the accounts 0 to 9 `i:nonce:name:auth:val` (auth `-`, `k`, `k2` or `m<t>of<n>`), then for the
names ascending `name:holder:registered:transfers:last_claim`, lines joined by `|`.
A first transaction (nonce 1) binds the account key; a refused step changes nothing.
No signature is made or checked: this is the state part of P-ID10.
"""
import hashlib
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools", "idref"))

from idref import banned as BANNED  # noqa: E402
from idref.model import (Account, Config, Model, NameRec, Refusal, SigContext, State, Tx, example_key,  # noqa: E402
                         get_account, key_id)

NACC = 10
NAMES = ["alice", "bob", "carol", "dave", "erin", "frank", "ab", "abc", "xy", "zed"]
BAD_NAMES = ["admin", "team", "iceroot", "myheartwood", "scammer", "ab", "alice"]


def addr(i):
    return bytes([i + 1]) * 32


def kid_of(i, j=0):
    key = example_key(f"seq-acct{i}-k{j}")
    return key_id(key), key


def auth_kind(a):
    if a.auth is None:
        return "-"
    if a.auth[0] == "key":
        return "k"
    if a.auth[0] == "key2":
        return "k2"
    return f"m{a.auth[1]}of{len(a.auth[2])}"


def world_text(st):
    parts = []
    for i in range(NACC):
        a = st.accounts.get(addr(i))
        if a is None or not (a.nonce or a.name or a.auth or a.ever_validator):
            parts.append(f"{i}:0:-:-:0")
        else:
            name = a.name.decode() if a.name else "-"
            parts.append(f"{i}:{a.nonce}:{name}:{auth_kind(a)}:{int(a.ever_validator)}")
    for name, rec in sorted(st.names.items()):
        parts.append(f"{name.decode()}:{addr_index(rec.holder)}:{rec.registered}:{rec.transfers}:{rec.last_claim}")
    return "|".join(parts)


def addr_index(holder):
    return holder[0] - 1


def digest(st):
    return hashlib.sha256(world_text(st).encode()).hexdigest()[:16]


def members_for(a, rng):
    if a is None or a.auth is None:
        return [0]
    if a.auth[0] == "key":
        return [0]
    if a.auth[0] == "key2":
        return [0, 1]
    thr, n = a.auth[1], len(a.auth[2])
    size = rng.randint(thr, n)
    return sorted(rng.sample(range(n), size))


def run(model, st, tx, sender_index, height, is_claim):
    """Stages 3 and 5, then the common effects (key bound at nonce 1, nonce) and the effects."""
    work = st.copy()
    sender = addr(sender_index)
    acct = work.accounts.get(sender)
    try:
        model._stage3(work, tx, height, None, acct)
        if is_claim:
            sc = SigContext(model.cfg.chain_id, b"\x07" * 32)
            model._stage5(work, tx, sc, acct)
        acct = get_account(work, sender)
        if acct.auth is None:
            kid, key = kid_of(sender_index)
            acct.auth = ("key", kid)
            work.key_bytes[kid] = key
        acct.nonce = tx.nonce
        model._effects(work, tx, height, None)
        return "ok", work
    except Refusal as refusal:
        return refusal.code, st


def initial(rng):
    st = State()
    lines = []
    free = list(NAMES)
    rng.shuffle(free)
    for i in range(NACC):
        veteran = rng.random() < 0.4
        nonce = rng.randint(1, 4) if veteran else 0
        name = None
        at = 0
        val = False
        if veteran and free and rng.random() < 0.6:
            name = free.pop()
            val = rng.random() < 0.18
        a = Account(nonce=nonce)
        if veteran:
            kid, key = kid_of(i)
            a.auth = ("key", kid)
            st.key_bytes[kid] = key
        if name:
            a.name = name.encode()
            at = rng.randint(1, 3)
            st.names[name.encode()] = NameRec(holder=addr(i), registered=at)
        a.ever_validator = val
        if veteran:
            st.accounts[addr(i)] = a
        lines.append(f"acct {i} nonce={nonce} bound={int(veteran)} name={name or '-'} at={at} val={int(val)}")
    return st, lines


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 10
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
    rng = random.Random(seed)
    roots = BANNED.load_list()
    model = Model(Config(banned_roots=tuple(roots)))
    print(f"# name sequences of tools/idref, seed {seed}, {count} sequences")
    for n in range(count):
        st, header = initial(rng)
        print(f"seq {n}")
        for line in header:
            print(line)
        height = rng.randint(2, 20)
        for _ in range(rng.randint(6, 16)):
            height += rng.choice([0, 0, 1, 1, 2, 5])
            r = rng.random()
            if r < 0.28:
                i = rng.randrange(NACC)
                name = rng.choice(NAMES + BAD_NAMES)
                a = st.accounts.get(addr(i))
                nonce = (a.nonce if a else 0) + 1
                tx = Tx(4, 0, nonce, addr(i), 0, {"name": name.encode()})
                verdict, st = run(model, st, tx, i, height, False)
                print(f"reg {height} {i} {name} => {verdict} {digest(st)}")
            elif r < 0.78:
                fresh = [i for i in range(NACC) if not (st.accounts.get(addr(i)) and st.accounts[addr(i)].nonce)]
                claimant = rng.choice(fresh) if fresh and rng.random() < 0.8 else rng.randrange(NACC)
                named = [(nm, rec) for nm, rec in st.names.items()]
                if named and rng.random() < 0.85:
                    nm, rec = rng.choice(named)
                    name, holder = nm.decode(), addr_index(rec.holder)
                    if rng.random() < 0.1:
                        holder = rng.randrange(NACC)
                else:
                    name, holder = rng.choice(NAMES), rng.randrange(NACC)
                ha = st.accounts.get(addr(holder))
                hn = ha.nonce if ha else 0
                hn_sent = hn if rng.random() < 0.8 else max(0, hn + rng.choice([-1, 1, 2]))
                if rng.random() < 0.03:
                    hn_sent = 2**64 - 1
                expiry = rng.choice([height + 1, height + 1, height + 5, height, max(height - 1, 0), 0,
                                     4_294_967_295, height + 1000])
                members = members_for(ha, rng)
                ca = st.accounts.get(addr(claimant))
                nonce = (ca.nonce if ca else 0) + 1
                tx = Tx(4, 1, nonce, addr(claimant), 0,
                        {"name": name.encode(), "holder": addr(holder), "holder_nonce": hn_sent, "expiry": expiry,
                         "authorization": [type("E", (), {"member": m, "key": None, "sig": None})() for m in members]})
                verdict, st = run(model, st, tx, claimant, height, True)
                print(f"claim {height} {claimant} {holder} {name} {hn_sent} {expiry} "
                      f"{','.join(map(str, members))} => {verdict} {digest(st)}")
            elif r < 0.88:
                i = rng.randrange(NACC)
                a = st.accounts.get(addr(i))
                if a is not None and a.nonce:
                    a.nonce += 1
                    print(f"bump {i} => ok {digest(st)}")
                else:
                    print(f"bump {i} => skip {digest(st)}")
            elif r < 0.95:
                i = rng.randrange(NACC)
                a = st.accounts.get(addr(i))
                if a is not None and a.auth is not None and a.auth[0] == "key":
                    kind = rng.choice(["k2", "m1of2", "m2of3", "m3of5", "m2of2", "m1of3"])
                    if kind == "k2":
                        kid2, key2 = kid_of(i, 1)
                        a.auth = ("key2", a.auth[1], kid2)
                    else:
                        t, nn = int(kind[1]), int(kind[4])
                        kids = tuple(kid_of(i, 10 + j)[0] for j in range(nn))
                        a.auth = ("multi", t, kids)
                    print(f"upgrade {i} {kind} => ok {digest(st)}")
                else:
                    print(f"upgrade {i} k2 => skip {digest(st)}")
            else:
                i = rng.randrange(NACC)
                a = st.accounts.get(addr(i))
                if a is not None and a.name:
                    a.ever_validator = True
                    print(f"val {i} => ok {digest(st)}")
                else:
                    print(f"val {i} => skip {digest(st)}")
        print("end")


if __name__ == "__main__":
    main()
