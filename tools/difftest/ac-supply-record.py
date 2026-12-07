#!/usr/bin/env python3
"""Add the supply record to a live corpus the collector wrote before it recorded one.

`difftest ac-api` checks ROOT's counters of a funded corpus (the model has no genesis) against the
recomputation of docs/spec/economics.md from the chain: the genesis issuance, each block's reward, the
fee of every transaction and each ROOT BURN (levels/ac_supply.rs). A corpus collected by the earlier
collector has the chain's answers for the replayed transactions only, so the record is read here from
what the run left of the chain: a copy of one node's blockchain.db (the header's reward and total_fee
and every transaction's fee, stored as 16-byte big-endian numbers) and the ceremony's genesisBlock.json
(the genesis issuance lines). ROOT burns are read from the corpus's own transaction answers.

The donations and the producer's payout are not stored in the database (they are derived), so the record
has neither and the judge says that no withheld share is taken into account.

    ac-supply-record.py --corpus DIR --db blockchain.db --genesis genesisBlock.json --out NEWDIR

NEWDIR must not exist: the corpus is copied into it and its corpus.json gets "funded" and "supply".
Nothing in --corpus, --db or --genesis is written.
"""
import argparse
import glob
import json
import os
import shutil
import sqlite3
import sys

ROOT_ID = "00" * 32


def big(blob):
    return int.from_bytes(blob, "big")


def genesis_issue(path):
    with open(path) as f:
        view = json.load(f)["view"]
    total = 0
    for tx in view["transactions"]:
        if tx["type"] == "GENESIS_ISSUE":
            total += sum(int(line["amount"]) for line in tx["lines"])
    return total


def root_burns(corpus):
    burns = {}
    for path in sorted(glob.glob(os.path.join(corpus, "answers", "transaction", "*.json"))):
        with open(path) as f:
            answer = json.load(f)
        meta = answer["transaction"]["metadata"]
        body = meta.get("body") or {}
        if meta.get("type_name") == "BURN" and body.get("asset_id") == ROOT_ID:
            height = answer["block_identifier"]["index"]
            burns.setdefault(height, []).append(int(body["amount"]))
    return burns


def supply_record(corpus, db_path, genesis_path):
    burns = root_burns(corpus)
    db = sqlite3.connect(db_path)
    blocks = []
    for height, count, total_fee, reward in db.execute(
        "SELECT height, number_of_transactions, total_fee, reward FROM blocks ORDER BY height"
    ):
        fees = [big(f) for (f,) in db.execute(
            "SELECT fee FROM transactions WHERE block_height = ? ORDER BY sequence", (height,))]
        if len(fees) != count:
            sys.exit(f"height {height}: the header counts {count} transactions, the database holds {len(fees)}")
        blocks.append({
            "height": height,
            "reward": str(big(reward)),
            "total_fee": str(big(total_fee)),
            "tx_fees": [str(f) for f in fees],
            "root_burns": [str(b) for b in burns.get(height, [])],
        })
    return {
        "fee_basis_points": "9000",
        "genesis_issue": str(genesis_issue(genesis_path)),
        "blocks": blocks,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--db", required=True)
    ap.add_argument("--genesis", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    if os.path.exists(args.out):
        sys.exit(f"{args.out} exists: give a new directory")
    supply = supply_record(args.corpus, args.db, args.genesis)
    shutil.copytree(args.corpus, args.out)
    path = os.path.join(args.out, "corpus.json")
    with open(path) as f:
        head = json.load(f)
    head["funded"] = True
    head["supply"] = supply
    with open(path, "w") as f:
        json.dump(head, f, indent=2)
        f.write("\n")
    print(f"{args.out}: supply record of {len(supply['blocks'])} blocks, genesis issue {supply['genesis_issue']}, "
          f"{sum(len(b['root_burns']) for b in supply['blocks'])} ROOT burns")


if __name__ == "__main__":
    main()
