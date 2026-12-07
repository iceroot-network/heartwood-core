"""Writes key_verdicts.txt: random SECOND_KEY_REGISTER, KEY_ROTATE and MULTISIG_REGISTER bodies against
random states, judged by the reference model (tools/idref). Run from anywhere:

    python3 -B gen_key_verdicts.py [SEED [COUNT]] > key_verdicts.txt

One case per line, fields separated by single spaces:

    op=<sk|kr|ms>          SECOND_KEY_REGISTER, KEY_ROTATE or MULTISIG_REGISTER
    auth=<none|absent|k:A|k2:A:B|m:T:A,B,..>
                           the sender's authentication record: no key (the account exists, or does not
                           exist at all), a key, a key and a second key, or a multisig record with
                           its threshold and members; keys are the names k0 to k11 of the universe
    carried=<key|->        the account key the transaction carries (a first transaction only)
    index=<kid:code:holder,...|->   the memberships of the key index that the auth record does not
                           imply: key name, role code (0 account, 1 second, 2 consensus, 3 node,
                           6 member, 7 proven) and holder byte (0x10 is the sender)
    body=<...>             sk: key=<name>; kr: target=<0|1>,key=<name>; ms: threshold=<t>,members=<names>
    verdict=<code|ok>

The record the auth field gives is also in the index, for the sender (holder byte 0x10). The state is
always consistent in that way. Valid signatures are not involved: the rules judge the state and the
keys, and a proof is checked in the last stage.
"""
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "..", "..", "tools", "idref")))

from idref.model import (  # noqa: E402
    Account, Config, KEY_ROTATE, M_ACCOUNT, M_CONSENSUS, M_MEMBER, M_NODE, M_PROVEN, M_SECOND,
    MULTISIG_REGISTER, Model, Refusal, SECOND_KEY_REGISTER, State, Tx, example_key, key_id,
)

SENDER = bytes([0x10]) * 32
KEYS = [f"k{i}" for i in range(12)]
RAW = {name: example_key(name) for name in KEYS}
KID = {name: key_id(RAW[name]) for name in KEYS}
OTHER_HOLDERS = [0x21, 0x22, 0x23]


def add(st, name, code, holder):
    st.key_index.setdefault(KID[name], set()).add((code, holder))


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 11
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 3000
    rng = random.Random(seed)
    model = Model(Config())
    print(f"# key verdicts of tools/idref, seed {seed}, {count} cases")
    for _ in range(count):
        pool = list(KEYS)
        rng.shuffle(pool)
        st = State()
        kind = rng.choices(["none", "absent", "k", "k2", "m"], [14, 6, 28, 22, 30])[0]
        carried = None
        if kind == "none":
            auth, auth_text = None, "none"
            st.accounts[SENDER] = Account()
        elif kind == "absent":
            auth, auth_text = None, "absent"
        elif kind == "k":
            a = pool.pop()
            auth, auth_text = ("key", KID[a]), f"k:{a}"
            st.accounts[SENDER] = Account(auth=auth)
            add(st, a, M_ACCOUNT, SENDER)
        elif kind == "k2":
            a, b = pool.pop(), pool.pop()
            auth, auth_text = ("key2", KID[a], KID[b]), f"k2:{a}:{b}"
            st.accounts[SENDER] = Account(auth=auth)
            add(st, a, M_ACCOUNT, SENDER)
            add(st, b, M_SECOND, SENDER)
            if rng.random() < 0.7:
                add(st, b, M_PROVEN, SENDER)
            if rng.random() < 0.3:
                add(st, a, M_PROVEN, SENDER)
        else:
            n = rng.randint(2, 5)
            members = [pool.pop() for _ in range(n)]
            t = rng.randint(1, n)
            auth = ("multi", t, tuple(KID[m] for m in members))
            auth_text = f"m:{t}:" + ",".join(members)
            st.accounts[SENDER] = Account(auth=auth)
            for m in members:
                add(st, m, M_MEMBER, SENDER)
        if kind in ("none", "absent") and rng.random() < 0.85:
            carried = pool.pop()
        extra = []
        for _ in range(rng.choice([0, 0, 1, 2, 3, 5])):
            name = rng.choice(KEYS)
            code = rng.choice([M_ACCOUNT, M_SECOND, M_CONSENSUS, M_NODE, M_MEMBER, M_PROVEN, M_PROVEN, M_MEMBER])
            holder = rng.choice(OTHER_HOLDERS + [0x10])
            if holder == 0x10 and code in (M_CONSENSUS, M_NODE):
                continue
            if holder == 0x10 and code in (M_ACCOUNT, M_SECOND):
                # the sender's own current keys are those of its record, nothing else
                continue
            if (code, bytes([holder]) * 32) in st.key_index.get(KID[name], set()):
                continue
            add(st, name, code, bytes([holder]) * 32)
            extra.append(f"{name}:{code}:{holder:02x}")

        # a key that is mostly fresh, sometimes one of the sender's, sometimes one on record
        def choose_key():
            r = rng.random()
            own = [m for m in KEYS if any(h == SENDER for _, h in st.key_index.get(KID[m], set()))]
            if r < 0.25 and own:
                return rng.choice(own)
            if r < 0.30 and carried:
                return carried
            return rng.choice(KEYS)

        op = rng.choice(["sk", "kr", "ms"])
        acct = st.accounts.get(SENDER)
        carried_kid = KID[carried] if carried else None
        if op == "sk":
            key = choose_key()
            body_text = f"key={key}"
            tx = Tx(*SECOND_KEY_REGISTER, 1, SENDER, 0, {"key": RAW[key]})
        elif op == "kr":
            target = rng.choice([0, 1, 1]) if kind == "k2" else rng.choice([0, 0, 1])
            key = choose_key()
            body_text = f"target={target},key={key}"
            tx = Tx(*KEY_ROTATE, 1, SENDER, 0, {"target": target, "key": RAW[key]})
        else:
            n = rng.randint(2, 5)
            members = []
            while len(members) < n:
                k = choose_key()
                if k not in members:
                    members.append(k)
            t = rng.randint(1, n)
            body_text = f"threshold={t},members=" + ",".join(members)
            tx = Tx(*MULTISIG_REGISTER, 1, SENDER, 0, {"threshold": t, "keys": [RAW[m] for m in members]})
        try:
            model._stage3(st, tx, 2, carried_kid, acct)
            verdict = "ok"
        except Refusal as refusal:
            verdict = refusal.code
        print(f"op={op} auth={auth_text} carried={carried or '-'} index={','.join(extra) or '-'} "
              f"body={body_text} verdict={verdict}")


main()
