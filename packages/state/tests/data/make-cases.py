#!/usr/bin/env python3
"""Make the two case files of the state crate's reference tests from the independent Python
reference in tools/idref. Run from anywhere: python3 packages/state/tests/data/make-cases.py

  shuffle-cases.json  the forging order for every seat count 1 to 53 and 47 rounds each
  economics-cases.json  3,000 block economics cases (reward, fees, fee rate, donations)

The output is deterministic: running it again must leave both files unchanged.
"""
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools", "idref"))
from idref import model, vecref  # noqa: E402


def dump(name, value):
    with open(os.path.join(HERE, name), "w") as out:
        json.dump(value, out, separators=(",", ":"))
        out.write("\n")


shuffle = []
for seats in range(1, 54):
    for rnd in list(range(1, 45)) + [1054879, 4294967295, 123456789]:
        order, rejected = vecref.forging_order_ref(seats, rnd)
        shuffle.append({"seats": seats, "round": rnd, "order": order, "rejected": rejected})
dump("shuffle-cases.json", shuffle)

rng = random.Random(7)
economics = []
for _ in range(3000):
    reward = rng.choice(
        [1_800_000_000_000_000_000, 2_200_000_000_000_000_000, rng.randrange(1, 10**20), rng.randrange(1, 2**100)]
    )
    fees = [
        rng.choice([0, 1, 9, 10, 11, rng.randrange(10**18), rng.randrange(2**64)])
        for _ in range(rng.randrange(0, 6))
    ]
    fee_bp = rng.choice([0, 9000, 10000, rng.randrange(10001)])
    n = rng.randrange(0, 5)
    addrs = sorted(set(bytes([rng.randrange(256)]) * 32 for _ in range(n)))
    left = 10000
    donations = []
    for a in addrs:
        bp = rng.randrange(0, left // max(1, len(addrs)) + 1)
        donations.append((a, bp))
        left -= bp
    producer = bytes([rng.randrange(256)]) * 32
    burned = sum(model.mul_div(f, fee_bp, 10000) for f in fees)
    amounts = [model.mul_div(reward, bp, 10000) for _, bp in donations]
    payout = reward - sum(amounts) + sum(fees) - burned
    h = model.economics_hash(burned, [(a, m) for (a, _), m in zip(donations, amounts)], producer, payout)
    economics.append(
        {
            "reward": str(reward),
            "fees": [str(f) for f in fees],
            "fee_bp": fee_bp,
            "donations": [[a.hex(), bp] for a, bp in donations],
            "producer": producer.hex(),
            "burned_fees": str(burned),
            "forger_payout": str(payout),
            "donation_amounts": [str(m) for m in amounts],
            "hash": h.hex(),
        }
    )
dump("economics-cases.json", economics)
print("shuffle cases", len(shuffle), "economics cases", len(economics))
