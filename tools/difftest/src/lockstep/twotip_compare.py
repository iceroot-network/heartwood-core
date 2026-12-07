"""The finality reference's views of the held trees handed over by `difftest finality compare twotip` and
`difftest finality compare partition` (standard library and tools/finality-ref).

The Rust harness makes chains of plain headers (an id, the parent's id, height, slot, producer, MHPF and MHP; no
key, no signature, no body), delivers them to one or two views of a node and records what each view holds after
each step. It hands the same operations to this script, which runs them through the reference alone, written from
docs/finality.md: the tally (`finality_ref.tally`), header rules 1 to 3 (`finality_ref.validity.header_validity`
in the enforced phase), the evidence predicate (`finality_ref.evidence.contradicting`), the fork choice
(`finality_ref.forkchoice.prefer_in`, enforced form), the demotion (`forkchoice.demotion`, applied to the tip and
to each parent that is a pair member) and the re-selection (`forkchoice.reselect_candidates`,
`forkchoice.demotion_reselect`). It answers its own record for every operation; the comparison is made on the
Rust side, record by record.

A `make` operation is judged, not followed: the record says what the header's parent, height, producer, MHPF and
MHP must be by the reference's own view (`next`: on the view's tip, the producer's highest signed height, the
expected prevoted height of the branch; `on_second`: the same on the named second header; `second`: the first
header's MHPF on the first's parent, or on its parent's parent, with the expected prevoted height of that branch).
The producer of a slot is `1 + slot mod seats`, or, when the request carries the forging orders of a state machine's
rounds (`orders`, the state-level two-tip), the validator at the slot's index in the order of its round.

A `make` operation may name the forger that signs it (`"first"` or `"second"`: a producer whose key two forgers run,
each with a signing record of its own). Such a header is judged by docs/finality.md section 12 literally: its MHPF is
`max(record.height, own_latest)`, the record's height being the last height that forger signed (a header made
without a forger counts in the first forger's record when it is higher) and `own_latest` the producer's latest header
on the branch the header extends; the second header of a two-tip signed by the second forger is judged the same way
(its record starts empty: it starts from the chain its relay shows). A header made without a forger keeps the
convention above (the highest height the producer signed; the first's MHPF for a second header).
With `cross` in the request every delivery's record also names (`contradicts`) each held header of the same producer
in another slot that the delivered header contradicts (`finality_ref.evidence.contradicting`), by id.

Input (JSON on stdin):
    {"name": str, "params": {"seats", "reach", "round_slots"}, "anchor": 1, "genesis": hex, "members": [n...],
     "views": k, "orders": {round: [producer...]} (optional: a state machine's forging orders),
     "cross": true (optional),
     "ops": [["make", view, {"id", "parent", "height", "slot", "producer", "mhpf", "mhp"}, made (, forger)]
             | ["deliver", view, id_hex, received_in_slot], ...]}
    made: ["next"] | ["second", first_hex, sibling] | ["on_second", second_hex]
Output (JSON on stdout):
    {"ok": true, "records": [record, ...]} or {"ok": false, "errors": [...]}
    make record:    {"op": "make", "id", "parent", "height", "producer", "mhpf", "mhp"}   (the values expected)
    deliver record: {"op": "deliver", "rules": [n...], "tally": [finalized, expected, digest_hex] | null,
                     "pair": [other_hex, kind | null] | null, "fork": verdict | "pair" | "invalid",
                     "demotion": [count, "current" | "parent" | leaf_hex] | null, "tip": hex, "floor": n
                     (, "contradicts": [[other_hex, kind], ...] with `cross`, by id)}

Usage:  python3 -I -B twotip_compare.py
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "..", "finality-ref")))

from finality_ref import forkchoice  # noqa: E402
from finality_ref.evidence import HV, contradicting  # noqa: E402
from finality_ref.params import Params  # noqa: E402
from finality_ref.tally import Tally  # noqa: E402
from finality_ref.validity import ENFORCED, header_validity  # noqa: E402


class Block:
    """A held header and what the view knows of its branch."""

    def __init__(self, bid, parent, height, slot, producer, mhpf, mhp, valid, tally, in_slot):
        self.bid, self.parent, self.height, self.slot = bid, parent, height, slot
        self.producer, self.mhpf, self.mhp = producer, mhpf, mhp
        self.valid, self.tally, self.in_slot = valid, tally, in_slot

    def hv(self):
        return HV(self.height, self.producer.to_bytes(32, "big"), self.mhpf, self.mhp, self.bid)


class View:
    def __init__(self, params, anchor, genesis, members, cross=False):
        self.p = params
        self.cross = cross
        self.genesis = genesis
        self.held = {genesis: Block(genesis, None, anchor, 0, 0, 0, 0, True,
                                    Tally.anchored(params, anchor, members), True)}
        self.chain = [genesis]
        self.floor, self.floor_id = anchor, genesis
        # the pair book: (slot, producer) -> ids in the order noted; entries at or below the floor are forgotten
        self.book = {}

    def tip(self):
        return self.chain[-1]

    def ancestor_at(self, bid, height):
        while bid is not None and bid in self.held:
            b = self.held[bid]
            if b.height == height:
                return bid
            if b.height < height:
                return None
            bid = b.parent
        return None

    def is_member(self, bid):
        b = self.held[bid]
        return len(self.book.get((b.slot, b.producer), [])) >= 2 and bid in self.book[(b.slot, b.producer)]

    def view_of(self, bid):
        b = self.held[bid]
        return forkchoice.TipView(b.mhp, b.height, b.in_slot, self.ancestor_at(bid, self.floor) == self.floor_id)

    def path(self, bid):
        out = []
        while bid is not None:
            out.append(bid)
            bid = self.held[bid].parent
        return out[::-1]

    def raise_floor(self):
        finalized = self.held[self.tip()].tally.finalized if self.held[self.tip()].tally else self.floor
        if finalized > self.floor:
            self.floor = finalized
            self.floor_id = self.chain[finalized - 1]
            for key in list(self.book):
                self.book[key] = [i for i in self.book[key] if self.held[i].height > self.floor]
                if not self.book[key]:
                    del self.book[key]

    def latest_own(self, parent, producer, height):
        """The producer's latest block on the branch below `height`, 0 if none (the genesis block has no producer)."""
        bid = parent
        while bid is not None:
            b = self.held[bid]
            if b.producer == producer and b.bid != self.genesis:
                return b.height
            bid = b.parent
        return 0

    def deliver(self, h, in_slot):
        if h["id"] in self.held:
            raise ValueError("delivered twice")
        parent = self.held[h["parent"]]
        if h["height"] != parent.height + 1:
            raise ValueError("not one above its parent")
        judged = header_validity(
            phase=ENFORCED, height=h["height"], mhpf=h["mhpf"], mhp=h["mhp"], set_hash=None,
            expected_mhp=parent.tally.expected if parent.tally else h["mhp"],
            chain_latest_own=self.latest_own(h["parent"], h["producer"], h["height"]),
            expected_set_hash=None, reach=self.p.reach, set_hash_kept=False)
        rules = sorted(judged["invalid"])
        valid = parent.valid and not rules
        tally = None
        if valid and parent.tally is not None:
            tally = parent.tally.clone()
            tally.apply(h["height"], h["producer"], h["mhpf"], h["mhp"])
        b = Block(h["id"], h["parent"], h["height"], h["slot"], h["producer"], h["mhpf"], h["mhp"], valid, tally,
                  in_slot)
        key = (b.slot, b.producer)
        noted = self.book.setdefault(key, [])
        if len(noted) >= 2:
            raise ValueError("a third header for one slot and producer")
        pair = None
        if noted:
            other = self.held[noted[0]]
            pair = [other.bid.hex(), contradicting(b.hv(), other.hv())]
        across = None
        if self.cross:
            across = []
            for oid in sorted(self.held):
                o = self.held[oid]
                if oid == self.genesis or o.producer != b.producer or o.slot == b.slot:
                    continue
                kind = contradicting(b.hv(), o.hv())
                if kind is not None:
                    across.append([oid.hex(), kind])
        noted.append(b.bid)
        self.held[b.bid] = b
        if self.is_member(b.bid):
            fork = "pair"
        elif not valid:
            fork = "invalid"
        else:
            fork = forkchoice.prefer_in(forkchoice.ENFORCED, self.view_of(self.tip()), self.view_of(b.bid))
            if fork == forkchoice.TAKE:
                self.chain = self.path(b.bid)
        self.raise_floor()
        demotion = self.demote()
        record = {"op": "deliver", "rules": rules,
                  "tally": [tally.finalized, tally.expected, tally.digest().hex()] if tally else None,
                  "pair": pair, "fork": fork, "demotion": demotion, "tip": self.tip().hex(), "floor": self.floor}
        if across is not None:
            record["contradicts"] = across
        return record

    def demote(self):
        if not self.is_member(self.tip()):
            return None
        count = 0
        for bid in reversed(self.chain):
            b = self.held[bid]
            if forkchoice.demotion(self.is_member(bid), False, b.height, self.floor) != "RevertTip":
                break
            count += 1
        if count == 0:
            return [0, "current"]
        lowest = self.chain[len(self.chain) - count]
        self.chain = self.chain[:len(self.chain) - count]
        parent = self.view_of(self.tip())
        blocks = []
        for bid, b in self.held.items():
            v = self.view_of(bid)
            blocks.append(forkchoice.HeldBlock(bid, None if bid == self.genesis else b.parent, v.max_height_prevoted,
                                               v.height, v.received_in_slot, v.contains_finalized, b.valid,
                                               self.is_member(bid)))
        leaves = forkchoice.reselect_candidates(blocks, lowest, self.floor)
        chosen = forkchoice.demotion_reselect(True, False, parent.height + 1, self.floor, parent, leaves)
        if chosen.where not in ("current", "parent"):
            self.chain = self.path(chosen.tip)
        self.raise_floor()
        return [count, chosen.where]


def producer_of(request, slot, seats):
    """The producer of `slot`: `1 + slot mod seats` at the header level; on a chain of a state machine's rounds
    (`orders`, the forging order of each round by round number), the validator at index `slot mod seats` of the
    order of the slot's round (`1 + slot div seats`)."""
    orders = request.get("orders") or {}
    if not orders:
        return 1 + slot % seats
    return orders[str(1 + slot // seats)][slot % seats]


def run(request):
    p = request["params"]
    params = Params(seats=p["seats"], reach=p["reach"], round_slots=p["round_slots"])
    genesis = bytes.fromhex(request["genesis"])
    seats = p["seats"]
    cross = bool(request.get("cross"))
    views = [View(params, request["anchor"], genesis, request["members"], cross) for _ in range(request["views"])]
    made = {}
    signed = {}
    # the records of the forgers of a producer with two forgers: (producer, "first" | "second") -> the last height
    # signed (section 12 literally)
    record = {}
    records = []
    for op in request["ops"]:
        if op[0] == "make":
            k, h, how = op[1], op[2], op[3]
            forger = op[4] if len(op) > 4 else None
            if forger not in (None, "first", "second"):
                raise ValueError("unknown forger %r" % (forger,))
            v = views[k]
            header = dict(h, id=bytes.fromhex(h["id"]), parent=bytes.fromhex(h["parent"]))
            producer = producer_of(request, h["slot"], seats)
            if how[0] == "next":
                parent = v.tip()
            elif how[0] == "on_second":
                parent = bytes.fromhex(how[1])
            elif how[0] == "second":
                first = made[bytes.fromhex(how[1])]
                parent = first["parent"] if how[2] else v.held[first["parent"]].parent
            else:
                raise ValueError("unknown way to make a header %r" % (how[0],))
            if forger is not None:
                # prev = max(record.height, own_latest): the forger's own record and the producer's latest header
                # on the branch the header extends
                mhpf = max(record.get((h["producer"], forger), 0), v.latest_own(parent, h["producer"], None))
            elif how[0] == "second":
                mhpf = first["mhpf"]
            else:
                mhpf = signed.get(h["producer"], 0)
            pb = v.held[parent]
            records.append({"op": "make", "id": h["id"], "parent": parent.hex(), "height": pb.height + 1,
                            "producer": producer, "mhpf": mhpf, "mhp": pb.tally.expected})
            made[header["id"]] = header
            signed[h["producer"]] = max(signed.get(h["producer"], 0), h["height"])
            if forger is None:
                key = (h["producer"], "first")
                record[key] = max(record.get(key, 0), h["height"])
            else:
                record[(h["producer"], forger)] = h["height"]
        elif op[0] == "deliver":
            _, k, bid, in_slot = op
            records.append(views[k].deliver(made[bytes.fromhex(bid)], in_slot))
        else:
            raise ValueError("unknown operation %r" % (op[0],))
    return records


def main():
    try:
        answer = {"ok": True, "records": run(json.load(sys.stdin))}
    except Exception as e:  # the harness reports it; nothing is retried
        answer = {"ok": False, "errors": ["%s: %s" % (type(e).__name__, e)]}
    json.dump(answer, sys.stdout)


if __name__ == "__main__":
    main()
