"""Writes key_index_verdicts.txt: introductions of a key against random key indexes, judged by the
reference model (tools/idref). Run from anywhere:  python3 -B gen_key_index_verdicts.py [SEED [COUNT]] > key_index_verdicts.txt

One case per line, fields separated by single spaces:

    index=<k>:<code>@<h>,...   the memberships on record: key id <k>, role code (0 account, 1 second,
                               2 consensus, 3 node, 6 member, 7 proven), holder <h>; a key id or a
                               holder is one hex byte, repeated 32 times; "-" for an empty index
    kind=first|second|member|consensus|node   the introduction (first: the account key carried at
                               nonce 1; second: a second key or a rotation target)
    key=<k>                    the key introduced
    sender=<h>                 the sender
    account=<k>|-  second=<k>|-   the sender's current account key and second key
    carried=<k>|-              the account key the transaction carries (nonce 1)
    verdict=<code>|ok

No key, signature or proof is involved: a case is about key ids and the index only.
"""
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "..", "..", "tools", "idref")))

from idref.model import Config, Model, Refusal, State  # noqa: E402

KEYS = 9
HOLDERS = 4
CODES = (0, 1, 2, 3, 6, 7)


def b32(byte):
    return bytes([byte]) * 32


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 13
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 4000
    rng = random.Random(seed)
    model = Model(Config())
    print(f"# key index verdicts of tools/idref, seed {seed}, {count} cases")
    for _ in range(count):
        st = State()
        # Each holder has at most one account key and one second key (the invariant of the index).
        account_key, second_key = {}, {}
        for h in range(1, HOLDERS + 1):
            if rng.random() < 0.6:
                account_key[h] = rng.randrange(KEYS)
            if h in account_key and rng.random() < 0.4:
                second_key[h] = rng.randrange(KEYS)
        memberships = set()
        for h, k in account_key.items():
            memberships.add((k, 0, h))
        for h, k in second_key.items():
            memberships.add((k, 1, h))
        for _ in range(rng.randint(0, 9)):
            memberships.add((rng.randrange(KEYS), rng.choice((2, 3, 6, 6, 7, 7, 3)), rng.randint(1, HOLDERS)))
        for k, code, h in memberships:
            st.key_index.setdefault(b32(k), set()).add((code, b32(h)))
        kind = rng.choice(("first", "second", "member", "consensus", "node"))
        sender = rng.randint(1, HOLDERS)
        key = rng.randrange(KEYS)
        carried = rng.randrange(KEYS) if rng.random() < 0.4 else None
        if rng.random() < 0.15:
            carried = key
        model_kind = {"first": "account"}.get(kind, kind)
        try:
            model.check_intro(st, b32(key), model_kind, b32(sender), b32(carried) if carried is not None else None)
            verdict = "ok"
        except Refusal as refusal:
            verdict = refusal.code
        index = ",".join(f"{k:02x}:{code}@{h:02x}" for k, code, h in sorted(memberships)) or "-"
        fmt = lambda v: "-" if v is None else f"{v:02x}"
        print(
            f"index={index} kind={kind} key={key:02x} sender={sender:02x} "
            f"account={fmt(account_key.get(sender))} second={fmt(second_key.get(sender))} "
            f"carried={fmt(carried)} verdict={verdict}"
        )


if __name__ == "__main__":
    main()
