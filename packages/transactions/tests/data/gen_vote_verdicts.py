"""Writes vote_verdicts.txt: random VOTE bodies against random states, judged by the reference
model (tools/idref). Run from anywhere:  python3 -B gen_vote_verdicts.py [SEED [COUNT]] > vote_verdicts.txt

One case per line, fields separated by single spaces:

    nv=<n> status=<digits>   the first n names of the universe are registered validators, holder
                             byte i + 1 for name i, with the status digit of the same position
                             (0 active, 1 resigned temporarily, 2 resigned permanently)
    sender=<hex byte>        the sender's account (a validator's holder byte, 0xc8 to 0xcb for a
                             holder of one of the four names after the validators, or 0x96)
    current=<name>:<bp>,... | -   the sender's current vote
    body=<hex>   verdict=<code> | ok

The first line that is not a comment is "universe <name> <name> ...": the names the cases draw from.
Names n to n + 3 of the universe (after the validators) are held by accounts that are not
validators (holder bytes 0xc8 to 0xcb); the others are not registered.

The body is the VOTE body bytes (votes.md, section 1): the Rust decoder reads them and the
transactions crate's rule judges the result. Valid signatures are not involved. Every name in a
body is a well-formed name: no case carries a name that could only exist as hand-written bytes.
"""
import os
import random
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "..", "..", "tools", "idref")))

from idref.model import Account, Config, Model, NameRec, Refusal, State, Tx, Validator  # noqa: E402


def addr(byte):
    return bytes([byte]) * 32


def random_name(rng):
    if rng.random() < 0.5:
        return "".join(rng.choice("abc") for _ in range(rng.randint(1, 5)))
    return "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(rng.randint(1, 20)))


def distinct_names(rng, count, taken):
    out = []
    seen = set(taken)
    while len(out) < count:
        name = random_name(rng)
        if name not in seen:
            seen.add(name)
            out.append(name)
    return out


def split_basis_points(rng, k):
    """k values in 1..500 summing to 10,000 (k from 20 to 53)."""
    base, extra = divmod(10_000, k)
    values = [base + (1 if i < extra else 0) for i in range(k)]
    for _ in range(80):
        i, j = rng.randrange(k), rng.randrange(k)
        delta = rng.randint(1, 60)
        if i != j and values[i] + delta <= 500 and values[j] - delta >= 1:
            values[i] += delta
            values[j] -= delta
    return values


def valid_vote(rng, pool):
    k = rng.randint(20, min(53, len(pool)))
    names = sorted(rng.sample(pool, k), key=lambda n: n.encode())
    return list(zip(names, split_basis_points(rng, k)))


def encode_body(entries):
    out = bytes([len(entries)])
    for name, bp in entries:
        raw = name if isinstance(name, bytes) else name.encode()
        out += bytes([len(raw)]) + raw + struct.pack("<H", bp)
    return out


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 8
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
    rng = random.Random(seed)
    model = Model(Config())
    universe = distinct_names(rng, 110, [])
    print(f"# vote verdicts of tools/idref, seed {seed}, {count} cases")
    print("universe " + " ".join(universe))
    for _ in range(count):
        nv = rng.choice([rng.randint(0, 19), rng.randint(20, 40), rng.randint(41, 70), rng.randint(41, 70)])  # at most 70, with 4 others and free names after
        names = universe
        v_names, other_names, free_names = names[:nv], names[nv:nv + 4], names[nv + 4:]
        st = State()
        statuses = {}
        for i, name in enumerate(v_names):
            holder = addr(i + 1)
            status = rng.choices([0, 1, 2], [70, 15, 15])[0]
            statuses[name] = status
            st.names[name.encode()] = NameRec(holder=holder, registered=1)
            st.validators[holder] = Validator(account=holder, name=name.encode(), consensus=(b"", 0),
                                              node=(b"", 0), status=status)
            st.accounts[holder] = Account(name=name.encode(), ever_validator=True)
        for i, name in enumerate(other_names):
            holder = addr(200 + i)
            st.names[name.encode()] = NameRec(holder=holder, registered=1)
            st.accounts[holder] = Account(name=name.encode())

        # the sender and its current vote
        r = rng.random()
        if r < 0.22 and v_names:
            sender_byte = rng.randrange(len(v_names)) + 1
        elif r < 0.30:
            sender_byte = 200 + rng.randrange(4)
        else:
            sender_byte = 150
        sender = addr(sender_byte)
        current = None
        if sender_byte not in range(1, nv + 1) and nv >= 20 and rng.random() < 0.45:
            current = valid_vote(rng, v_names)
        if current is not None:
            acct = st.accounts.setdefault(sender, Account())
            acct.vote = [(n.encode(), bp) for n, bp in current]
            acct.balances[b"\x00" * 32] = 1

        # the body
        pool = v_names + other_names + free_names
        kind = rng.choices(
            ["withdraw", "valid", "same", "mutate", "garbage"], [10, 32, 10, 38, 10])[0]
        if kind == "withdraw":
            entries = []
        elif kind == "same" and current is not None:
            entries = list(current)
        elif kind == "garbage":
            n = rng.randint(1, 60)
            entries = [(random_name(rng), rng.randint(0, 600)) for _ in range(n)]
        else:
            usable = v_names if (len(v_names) >= 20 and (kind == "valid" or rng.random() < 0.7)) else pool
            if len(usable) < 20:
                usable = pool
            entries = valid_vote(rng, usable)
            if kind == "mutate":
                entries = mutate(rng, entries, other_names + free_names, other_names)
        wire = [(n, bp) for n, bp in entries]
        body = encode_body(wire)

        # the model's verdict
        byte_entries = [((n if isinstance(n, bytes) else n.encode()), bp) for n, bp in wire]
        try:
            model.check_vote_body(byte_entries)
            tx = Tx(2, 2, 2, sender, 0, {"entries": byte_entries})
            model._stage3(st, tx, 2, None, st.accounts.get(sender))
            verdict = "ok"
        except Refusal as refusal:
            verdict = refusal.code

        status = "".join(str(statuses[n]) for n in v_names) or "-"
        cur = ",".join(f"{n}:{bp}" for n, bp in current) if current else "-"
        print(f"nv={nv} status={status} sender={sender_byte:02x} current={cur} "
              f"body={body.hex()} verdict={verdict}")


def mutate(rng, entries, foreign, others):
    entries = list(entries)
    which = rng.choice(["swap", "dup", "zero", "high", "sum", "short", "long", "unknown",
                        "resort_unknown", "unknown", "other", "other"])
    k = len(entries)
    if which == "swap" and k >= 2:
        i = rng.randrange(k - 1)
        entries[i], entries[i + 1] = entries[i + 1], entries[i]
    elif which == "dup":
        i = rng.randrange(k)
        entries[i] = entries[i - 1] if i else entries[0]
    elif which == "zero":
        entries[rng.randrange(k)] = (entries[0][0], 0) if k == 1 else (entries[rng.randrange(k)][0], 0)
    elif which == "high":
        i = rng.randrange(k)
        entries[i] = (entries[i][0], rng.choice([501, 600, 10_000]))
    elif which == "sum":
        i = rng.randrange(k)
        n, bp = entries[i]
        entries[i] = (n, bp - 1 if bp > 1 else bp + 1)
    elif which == "short":
        entries = entries[: rng.randint(1, 19)]
    elif which == "long":
        extra = distinct_names(rng, rng.randint(1, 8), [n for n, _ in entries])
        entries = entries + [(n, rng.randint(1, 200)) for n in extra]
    elif which in ("unknown", "resort_unknown"):
        i = rng.randrange(k)
        entries[i] = (rng.choice(foreign), entries[i][1])
        entries.sort(key=lambda e: e[0].encode())
    elif which == "other":
        # a name held by an account that is not a validator
        i = rng.randrange(k)
        entries[i] = (rng.choice(others), entries[i][1])
        entries.sort(key=lambda e: e[0].encode())
    return entries


if __name__ == "__main__":
    main()
