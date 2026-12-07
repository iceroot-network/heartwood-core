"""The finality reference's judgement of an enforced chain with set changes (standard library and
tools/finality-ref).

An enforced chain (first milestone entry with `finality.rulesFrom`) changes its seated set only through the
finality-gated set change of docs/finality.md section 11. The Rust side builds such a chain with the block
processor (production builders, valid signatures) and hands this script a **summary of plain values**: no
signature, key or frame, only accounts, key ids, heights, rounds, hashes the headers carried and what the
state held at each round start. The script recomputes everything from `finality_ref` and the text of the
specification, never from the node's own code:

* the finalized height and the expected prevoted height after every block (`finality_ref.tally`), and that the
  header of every block carries the honest fields (the producer's previous block, the expected prevoted
  height);
* at every round start that has a block (the opener): a recorded change takes effect exactly when the opener's
  parent already has a finalized height at or above the election block's height (`setchange.takes_effect`);
  the seated set after it is the set before it with the one leaving seat replaced by the entering one; the set
  sequence is counted by effects and is the sequence the state holds;
* the election check of the opener (`setchange.election_check`): it runs only in a round whose number is a
  multiple of the cadence, never in the round the genesis block opens, never while a change is pending; the
  change it records (leaving, entering and the election block's height, the opener's own) is the one the state
  holds, or none when the reference records none;
* the set hash of every header is the hash of the block's round's seated set with the consensus keys in force
  and the counted sequence (`recovery.set_hash`);
* the one-seat bound between the seated sets in force when the finalized height first reached consecutive values
  (`setchange.one_seat_ok`).

Named limit: the ranking, the jailed and the resigned validators of each round start are the node's own state
(the vote weights are ID's code, pinned by ID's vectors); the script takes them as given and judges the choice
made from them. The summary carries no evidence, so the seated validators that must leave after their jail
(docs/finality.md section 9.3) are not modelled here; chains with evidence are judged by `ref_check.py`.

Input (JSON on stdin):
    {"chain": {"chain_id": u64, "genesis_hash": hex, "seats": n, "cadence": c},
     "genesis": {"seated": [account hex], "keys": {account hex: key id hex}},
     "rounds": [{"round": r, "opening_height": h, "ranking": [account], "jailed": [account], "resigned": [account],
                 "seated": [account], "keys": {account: key id}, "sequence": s,
                 "recorded": null | {"leaving": account, "entering": account, "election_height": h}}],
     "blocks": [{"height": h, "round": r, "producer": account, "mhpf": n, "mhp": n, "set_hash": hex,
                 "finalized": n, "expected": n}]}
Output (JSON on stdout):  {"ok": true, "counts": {...}} or {"ok": false, "errors": [...]}

Usage:  python3 -I -B gate_check.py
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "..", "finality-ref")))

from finality_ref.params import scaled  # noqa: E402
from finality_ref.recovery import set_hash  # noqa: E402
from finality_ref.setchange import Pending, election_check, is_check_round, one_seat_ok, takes_effect  # noqa: E402
from finality_ref.tally import Tally, TallyError  # noqa: E402


def judge(req: dict) -> dict:
    chain = req["chain"]
    n, cadence = chain["seats"], chain["cadence"]
    params = scaled(n, election_check_rounds=cadence)
    genesis_hash = bytes.fromhex(chain["genesis_hash"])
    errors = []

    def fail(message):
        if len(errors) < 40:
            errors.append(message)

    ids = {}
    accounts = []

    def vid(account):
        if account not in ids:
            ids[account] = len(accounts)
            accounts.append(account)
        return ids[account]

    def name(i):
        return accounts[i]

    seated = [vid(a) for a in sorted(req["genesis"]["seated"])]
    if len(seated) != n:
        fail("the genesis set has %d validators, the chain has %d seats" % (len(seated), n))
    keys = dict(req["genesis"]["keys"])
    tally = Tally.anchored(params, 1, seated)
    rounds = {r["round"]: r for r in req["rounds"]}
    sequence = 0
    pending = None
    last_own = {}
    snapshots = [(1, tuple(sorted(seated)))]
    counts = {"blocks": 0, "openers": 0, "checks": 0, "records": 0, "effects": 0}
    previous_round = 1
    for b in req["blocks"]:
        counts["blocks"] += 1
        height, rnd = b["height"], b["round"]
        if rnd > previous_round:
            counts["openers"] += 1
            info = rounds.get(rnd)
            if info is None or info["opening_height"] != height:
                fail("height %d opens round %d and the summary has no round start for it" % (height, rnd))
                info = None
            else:
                # 1. the effect: the first opener whose parent already finalized the election block
                if pending is not None and takes_effect(pending, tally.finalized, True):
                    seated = sorted((set(seated) - {pending.leaving}) | {pending.entering})
                    sequence += 1
                    counts["effects"] += 1
                    try:
                        tally.seat_change(pending.leaving, pending.entering, height)
                    except TallyError as e:
                        fail("round %d: the reference's tally refuses the seat change: %s" % (rnd, e))
                        break
                    pending = None
                held = sorted(vid(a) for a in info["seated"])
                if held != sorted(seated):
                    fail("round %d: the state seats %s, the gate leaves %s" % (
                        rnd, sorted(info["seated"]), sorted(name(v) for v in seated)))
                if info["sequence"] != sequence:
                    fail("round %d: the state's set sequence is %d, the effects counted say %d" % (
                        rnd, info["sequence"], sequence))
                keys.update(info["keys"])
                # 2. the election check of this opener, on the ranking and the lists the state held
                ranking = [vid(a) for a in info["ranking"]]
                jailed = {vid(a) for a in info["jailed"]}
                resigned = {vid(a) for a in info["resigned"]}
                eligible = [v for v in ranking if v not in jailed and v not in resigned]
                res = election_check(rnd, params, ranking, seated, jailed & set(seated), eligible, pending)
                counts["checks"] += int(is_check_round(rnd, params))   # a check round only
                held_change = info["recorded"]
                if res is None:
                    if held_change is not None:
                        fail("round %d: the state records a change, the reference records none" % rnd)
                else:
                    pending = Pending(height, res[0], res[1])
                    counts["records"] += 1
                    want = {"leaving": name(res[0]), "entering": name(res[1]), "election_height": height}
                    if held_change != want:
                        fail("round %d: the state records %s, the reference records %s" % (rnd, held_change, want))
            previous_round = rnd
        # the header: the honest fields, and the set hash of this round with the counted sequence
        if b["mhpf"] != last_own.get(vid(b["producer"]), 0):
            fail("height %d: max_height_previously_forged %d, the producer's previous block is %d" % (
                height, b["mhpf"], last_own.get(vid(b["producer"]), 0)))
        if b["mhp"] != tally.expected:
            fail("height %d: max_height_prevoted %d, the expected prevoted height is %d" % (
                height, b["mhp"], tally.expected))
        unkeyed = [name(v) for v in seated if name(v) not in keys]
        if unkeyed:
            fail("height %d: the summary holds no key id for %s, which the reference seats in round %d" % (
                height, unkeyed[0], rnd))
            break
        seats = [(bytes.fromhex(name(v)), bytes.fromhex(keys[name(v)])) for v in seated]
        want_hash = set_hash(chain["chain_id"], genesis_hash, sequence, seats)
        if bytes.fromhex(b["set_hash"]) != want_hash:
            fail("height %d: the set hash is not the hash of round %d's seats with sequence %d" % (
                height, rnd, sequence))
        before = tally.finalized
        try:
            tally.apply(height, vid(b["producer"]), b["mhpf"])
        except TallyError as e:   # a producer the reference does not seat: the chains have parted
            fail("height %d: the reference's tally refuses the header: %s" % (height, e))
            break
        last_own[vid(b["producer"])] = height
        if (b["finalized"], b["expected"]) != (tally.finalized, tally.expected):
            fail("height %d: finalized %d and expected %d, the reference's tally says %d and %d" % (
                height, b["finalized"], b["expected"], tally.finalized, tally.expected))
        if tally.finalized != before:
            snapshots.append((tally.finalized, tuple(sorted(seated))))
    for (_, a), (h, c) in zip(snapshots, snapshots[1:]):
        if not one_seat_ok(a, c, params.seats_per_change):
            fail("the seated sets in force when the finalized height reached %d and the value before it differ "
                 "by more than one seat" % h)
    return {"ok": not errors, "errors": errors, "counts": counts}


def main() -> int:
    try:
        answer = judge(json.load(sys.stdin))
    except Exception as e:  # the harness reports it; nothing is retried
        answer = {"ok": False, "errors": ["%s: %s" % (type(e).__name__, e)]}
    sys.stdout.write(json.dumps(answer, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
