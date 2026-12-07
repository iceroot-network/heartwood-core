"""Writes validator_verdicts.txt: VALIDATOR_REGISTER, VALIDATOR_UPDATE, VALIDATOR_RESIGN and
SHARE_DECLARE against random states, judged by the reference model (tools/idref). Run from anywhere:
python3 -B gen_validator_verdicts.py [SEED [COUNT]] > validator_verdicts.txt

One case per line, fields separated by single spaces:

    op=register|update|resign|share
    av=<n> delay=<n> height=<n>   activeValidators, validator.revokeDelay and the block's height
    sender=<hex byte>             the sender's account (a byte repeated 32 times)
    held=<name>|-  vote=0|1       the name the sender holds and whether it has a vote
    taken=<name>@<hex>,...|-      the registered names with their holders (validators' names included)
    validators=<v>;...|-          <hex>/<status>/<resigned>/<consensus>/<node>/<pending>|- per validator,
                                  status 0 active, 1 resigned temporarily, 2 permanently, keys are labels
    index=<label>:<code>@<hex>,...|-   the key index (role codes 0 account, 1 second, 2 consensus,
                                  3 node, 6 member, 7 proven); it holds the validators' memberships
    carried=<label>|-             the account key the transaction carries (nonce 1)
    register: name=<name>|- cons=<label> node=<label> names=0|1   (names=1: the verdict needs the
                                  name rules of group ID2-D, which a case reaches only past VR-2)
    update:   role=2|3 key=<label>
    resign:   kind=0|1|2
    verdict=<code>|ok

A key is the specification's example key of its label (primitives.md); no signature or proof is
involved, and none is made.
"""
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "..", "..", "tools", "idref")))

from idref.banned import load_list  # noqa: E402
from idref.model import (  # noqa: E402
    Account, Config, Model, NameRec, Refusal, State, Tx, Validator, enactment_round, example_key, key_id,
)

KEYS = 12
SENDERS = 8


def addr(byte):
    return bytes([byte]) * 32


def kid_of(label):
    return key_id(example_key(label))


FREE = ["alpha", "bravo", "carol", "delta", "echo", "fox", "golf", "hotel", "india", "juliet", "kilo", "lima"]
SPECIAL = ["root", "validator", "system", "myiceroot", "heartwoodx", "iceroot", "heartwood"]


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 21
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 4000
    rng = random.Random(seed)
    roots = load_list()
    banned_name = roots[0]
    names_pool = [n for n in FREE if not any(r in n for r in roots)] + SPECIAL + [banned_name]
    print(f"# validator verdicts of tools/idref, seed {seed}, {count} cases")
    for _ in range(count):
        av = rng.randint(1, 5)
        delay = rng.choice([2, 5, 106])
        height = 1 if rng.random() < 0.08 else rng.randint(2, 400)
        cfg = Config()
        cfg.active_validators = av
        cfg.revoke_delay = delay
        cfg.banned_roots = tuple(roots)
        model = Model(cfg)
        st = State()
        nv = rng.randint(0, 6)
        holders = list(range(1, SENDERS + 1))
        rng.shuffle(holders)
        vals = holders[:nv]
        label = lambda: f"k{rng.randrange(KEYS)}"
        memberships = set()
        v_lines = []
        used_names = list(names_pool)
        rng.shuffle(used_names)
        taken = {}
        for byte in vals:
            status = rng.choices([0, 1, 2], [55, 30, 15])[0]
            resigned = 0
            if status:
                resigned = max(1, height - 1 - delay + rng.choice([-2, -1, 0, 0, 1, 2, 10]))
            c, n = label(), label()
            while n == c:
                n = label()
            p = None
            if rng.random() < 0.3:
                p = label()
                while p in (c, n):
                    p = label()
            vname = f"v{chr(96 + byte)}"
            taken[vname] = byte
            at = enactment_round(max(1, height - 1), av)
            st.validators[addr(byte)] = Validator(
                account=addr(byte), name=vname.encode(), consensus=(kid_of(c), 1), node=(kid_of(n), 1),
                pending=(kid_of(p), height - 1, at) if p else None, status=status, registered=1,
                resigned_at=resigned,
            )
            memberships.add((c, 2, byte))
            memberships.add((n, 3, byte))
            if p:
                memberships.add((p, 2, byte))
            v_lines.append(f"{byte:02x}/{status}/{resigned}/{c}/{n}/{p or '-'}")
        # Noise: account-side memberships, members, proven keys, shared node keys, replaced keys.
        for _ in range(rng.randint(0, 8)):
            code = rng.choice((0, 1, 6, 7, 7, 3, 2))
            memberships.add((label(), code, rng.randint(1, SENDERS)))
        for lab, code, byte in memberships:
            st.key_index.setdefault(kid_of(lab), set()).add((code, addr(byte)))
        op = rng.choice(("register", "register", "update", "update", "resign", "resign", "share"))
        others = [b for b in range(1, SENDERS + 1) if b not in vals]
        want_validator = rng.random() < (0.12 if op == "register" else 0.8)
        if vals and want_validator:
            sender = rng.choice(vals)
        elif others:
            sender = rng.choice(others)
        else:
            sender = rng.choice(vals)
        held = None
        voted = False
        if sender not in vals:
            if rng.random() < 0.4:
                held = rng.choice(["held", "mine", "zed"])
                taken[held] = sender
            voted = rng.random() < 0.2
        for name in rng.sample(names_pool, rng.randint(0, 4)):
            taken.setdefault(name, rng.randint(1, SENDERS))
        for name, byte in taken.items():
            st.names[name.encode()] = NameRec(holder=addr(byte), registered=1)
        acct = Account(name=held.encode() if held else None, vote=[(b"vx", 100)] if voted else None)
        st.accounts[addr(sender)] = acct
        carried = label() if rng.random() < 0.25 else None
        carried_kid = kid_of(carried) if carried else None
        extra = ""
        names_flag = ""
        if op == "register":
            name = rng.choice(names_pool) if rng.random() < 0.6 else None
            if name is None and rng.random() < 0.5 and held is not None:
                name = None
            cons, node = label(), label()
            if rng.random() < 0.08:
                node = cons
            tx = Tx(1, 2, 1, addr(sender), 0, {
                "name": name.encode() if name else b"",
                "consensus_key": example_key(cons), "node_key": example_key(node),
            })
            reaches = bool(name) and held is None and sender not in vals
            names_flag = f" names={int(reaches)}"
            extra = f"name={name or '-'} cons={cons} node={node}"
        elif op == "update":
            role = rng.choice((2, 3))
            key = label()
            tx = Tx(2, 4, 2, addr(sender), 0, {"role": role, "key": example_key(key)})
            extra = f"role={role} key={key}"
        elif op == "resign":
            kind = rng.choice((0, 1, 2))
            tx = Tx(1, 7, 2, addr(sender), 0, {"kind": kind})
            extra = f"kind={kind}"
        else:
            tx = Tx(4, 2, 2, addr(sender), 0, {"share_bp": 100, "days": 1, "payout": addr(9)})
        try:
            model._stage3(st, tx, height, carried_kid, acct)
            verdict = "ok"
        except Refusal as refusal:
            verdict = refusal.code
        index = ",".join(f"{lab}:{code}@{byte:02x}" for lab, code, byte in sorted(memberships)) or "-"
        tk = ",".join(f"{n}@{b:02x}" for n, b in sorted(taken.items())) or "-"
        print(
            f"op={op} av={av} delay={delay} height={height} sender={sender:02x} held={held or '-'} "
            f"vote={int(voted)} taken={tk} validators={';'.join(v_lines) or '-'} index={index} "
            f"carried={carried or '-'} {extra}{names_flag} verdict={verdict}"
        )


if __name__ == "__main__":
    main()
