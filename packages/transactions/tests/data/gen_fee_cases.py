"""Writes fee_floor_cases.txt: random transactions of every fee-bearing operation with the length,
the signature count and the fee floor that the reference model (tools/idref) computes for them.
Run from anywhere:  python3 -B gen_fee_cases.py [SEED [COUNT]] > fee_floor_cases.txt

One case per line, fields separated by single spaces:

    kind=<NAME> a=<n> b=<n> memo=<bytes> nwit=<1..5> nonce1=<0|1> allowance=<n> minfee=<n>
    names=<name>:<bp>,... (VOTE only)  len=<n> w=<n> floor=<n>

`a` and `b` are the kind's shape: TRANSFER the recipients (a); NAME_REGISTER and VALIDATOR_REGISTER
the name length (a, 0 to 20 for a registration); MULTISIG_REGISTER the threshold (a) and the
members (b); KEY_ROTATE the target (a, 0 or 1); VALIDATOR_UPDATE the role (a, 2 or 3);
VALIDATOR_RESIGN the kind (a, 0 to 2). `memo` is the memo length in bytes, `nwit` the witness
entries (members 0 to nwit - 1; at nonce 1 the first carries the account key), and `len`, `w` and
`floor` are the model's length of the whole transaction, its signature count and the fee floor at
a height above 1.

The Rust side builds the same transaction with the builders and real signatures and checks the
three numbers. No signature is altered or verified.

After the transactions come 2,000 lines of the form

    raw len=<n> w=<n> addon=<n> allowance=<n> minfee=<n> floor=<n | overflow>

the formula of `fees.md` section 1 alone, at the rounding edges and at the extremes of `u128`
(a product that does not fit is `overflow`, never wrapped).
"""
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "..", "..", "tools", "idref")))

from idref import model as m  # noqa: E402

KINDS = [
    ("TRANSFER", m.TRANSFER),
    ("BURN", m.BURN),
    ("VOTE", m.VOTE),
    ("VALIDATOR_RESIGN", m.VALIDATOR_RESIGN),
    ("SECOND_KEY_REGISTER", m.SECOND_KEY_REGISTER),
    ("KEY_ROTATE", m.KEY_ROTATE),
    ("VALIDATOR_UPDATE", m.VALIDATOR_UPDATE),
    ("MULTISIG_REGISTER", m.MULTISIG_REGISTER),
    ("VALIDATOR_REGISTER", m.VALIDATOR_REGISTER),
    ("NAME_REGISTER", m.NAME_REGISTER),
    ("SHARE_DECLARE", m.SHARE_DECLARE),
]
CONFIGS = [(3000, 31_250_000_000_000), (0, 31_250_000_000_000), (3000, 1), (1500, 7_000_000_000_000), (2999, 3)]
LETTERS = "abcdefghijklmnopqrstuvwxyz"


def letters(n, width):
    """A name of `width` letters that is distinct for each n below 676."""
    core = LETTERS[n // 26] + LETTERS[n % 26]
    return core + "".join(LETTERS[(n + j) % 26] for j in range(width - 2))


def build(rng, name):
    """The (tx, a, b, names) of a random transaction of the kind `name`."""
    key = m.example_key
    sender = bytes([7]) * 32
    a = b = 0
    names = ""
    if name == "TRANSFER":
        a = rng.randint(1, 8)
        body = {"asset": m.ROOT, "lines": [(rng.randint(1, 10**20), bytes([i + 1]) * 32) for i in range(a)]}
    elif name == "BURN":
        body = {"asset": m.ROOT, "amount": rng.randint(1, 10**20)}
    elif name == "VOTE":
        a = rng.randint(20, 53)
        width = rng.randint(2, 20)
        base, extra = divmod(10_000, a)
        entries = [(letters(i, rng.randint(2, width)).encode(), base + (1 if i < extra else 0)) for i in range(a)]
        entries.sort()
        body = {"entries": entries}
        names = ",".join(f"{n.decode()}:{bp}" for n, bp in entries)
    elif name == "VALIDATOR_RESIGN":
        a = rng.randint(0, 2)
        body = {"kind": a}
    elif name == "SECOND_KEY_REGISTER":
        body = {"key": key("second")}
    elif name == "KEY_ROTATE":
        a = rng.randint(0, 1)
        body = {"target": a, "key": key("rotate")}
    elif name == "VALIDATOR_UPDATE":
        a = rng.randint(2, 3)
        body = {"role": a, "key": key("update")}
    elif name == "MULTISIG_REGISTER":
        b = rng.randint(2, 5)
        a = rng.randint(1, b)
        body = {"threshold": a, "keys": [key(f"member{i}") for i in range(b)]}
    elif name == "VALIDATOR_REGISTER":
        a = rng.randint(0, 20)
        body = {"name": letters(3, a).encode() if a >= 2 else (b"a" * a), "consensus_key": key("consensus"), "node_key": key("node")}
    elif name == "NAME_REGISTER":
        a = rng.randint(1, 20)
        body = {"name": letters(5, a).encode() if a >= 2 else b"a"}
    else:  # SHARE_DECLARE
        body = {"share_bp": rng.randint(1, 10_000), "days": rng.choice([1, 7]), "payout": bytes([9]) * 32}
    return body, a, b, names


U128 = 2**128


def raw_floor(length, w, allowance, addon, min_fee):
    """fees.md section 1 in unbounded integers; None when a step does not fit u128."""
    size = max(length - allowance * w, 0)
    units = addon + (size + 1) // 2
    if units >= U128:
        return None
    floor = units * min_fee
    return floor if floor < U128 else None


def raw_cases(rng, count):
    edges = [0, 1, 2, 3, 2999, 3000, 3001, 5999, 6000, 6001, 32_767, 32_768, 2**31, 2**64 - 1]
    big = [2**64, 2**127, U128 - 1, U128 // 2, U128 // 3, 2**100]
    for _ in range(count):
        length = rng.choice(edges + [rng.randint(0, 40_000)])
        w = rng.choice([0, 1, 2, 3, 4, 5, 7, 9])
        allowance = rng.choice([0, 1, 1500, 2999, 3000, 3001])
        addon = rng.choice([0, 1, 16, 85, 99, 800_000, 4_000_000, 8_000_000, rng.randint(0, 10**9), rng.choice(big)])
        min_fee = rng.choice([1, 2, 7, 31_250_000_000_000, rng.randint(1, 10**15), rng.choice(big)])
        floor = raw_floor(length, w, allowance, addon, min_fee)
        yield (
            f"raw len={length} w={w} addon={addon} allowance={allowance} minfee={min_fee} "
            f"floor={'overflow' if floor is None else floor}"
        )


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 11
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 240
    rng = random.Random(seed)
    print("# fee floor cases (gen_fee_cases.py, seed %d, %d cases)" % (seed, count))
    for i in range(count):
        name, pair = KINDS[i % len(KINDS)]
        allowance, min_fee = rng.choice(CONFIGS)
        body, a, b, names = build(rng, name)
        nwit = rng.randint(1, 5)
        nonce1 = rng.random() < 0.4
        memo = rng.choice([0, 0, 1, 2, rng.randint(0, 255), 255])
        entries = [m.Entry(member=j, key=m.example_key("account") if (nonce1 and j == 0) else None) for j in range(nwit)]
        tx = m.Tx(pair[0], pair[1], 1 if nonce1 else 2, bytes([7]) * 32, 0, body, memo=b"x" * memo, witness=entries)
        cfg = m.Config(min_fee=min_fee, witness_allowance=allowance)
        model = m.Model(cfg)
        floor = model.fee_floor(tx, 2)
        print(
            f"kind={name} a={a} b={b} memo={memo} nwit={nwit} nonce1={int(nonce1)} allowance={allowance} "
            f"minfee={min_fee} names={names or '-'} len={m.tx_length(tx)} w={m.signature_count(tx)} floor={floor}"
        )
    for line in raw_cases(rng, 2000):
        print(line)


main()
