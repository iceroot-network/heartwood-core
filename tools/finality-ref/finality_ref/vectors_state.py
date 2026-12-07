"""V-F3 records of the tally in the consensus state: the finality section of CSD-2 and the tally part of a
block's undo record (docs/spec/state.md). Appended after V-F3's earlier records, which stay as they are.

Chains here are blocks of a fresh network: the tally is anchored on the genesis block (height 1) with the
first round's seated set, and every later block applies its header. A block that opens a round may first
change seats (the seated set of a round before enforcement is the top N, docs/finality.md section 4): the
accounts that leave and those that enter, the entering ones voting from the opening block's height. The
headers are legal for the tally (a seated producer, MHPF below the height); no record holds a signature.
"""
from typing import Dict, List, Optional, Tuple

from . import csd2_today, statedigest as sd
from .params import ICEROOT, Params, scaled
from .rng import Rng
from .tally import Tally

ANCHOR = 1


def gen_blocks(rng: Rng, p: Params, prof: Dict) -> Tuple[List[int], List[Dict]]:
    """A legal chain of blocks above the genesis block: [{"seat": [[leaving, entering], ...], "header":
    [producer, mhpf]}]. Profile keys: rounds, miss and offline (as chains.gen_headers), change (permille
    of round starts that change seats), many (permille of those that change every seat), switch (permille
    of headers whose MHPF names an older height than the producer's latest block), stall ([from, to,
    extra offline])."""
    n = p.seats
    pool = list(range(1, 2 * n + 1))
    seated = sorted(rng.sample(pool, n))
    members = list(seated)
    last_own: Dict[int, int] = {}
    offline = set(rng.sample(pool, prof.get("offline", 0)))
    tip = ANCHOR
    blocks: List[Dict] = []
    for r in range(prof.get("rounds", 4)):
        seat: List[List[int]] = []
        if r > 0 and rng.chance(prof.get("change", 0)):
            k = n if rng.chance(prof.get("many", 0)) else 1 + rng.below(min(3, n))
            out = sorted(rng.sample(seated, k))
            outside = [v for v in pool if v not in seated]
            inn = sorted(rng.sample(outside, k))
            seat = [[a, b] for a, b in zip(out, inn)]
        extra = set()
        a, b, k = prof.get("stall", [0, 0, 0])
        if a <= r < b:
            extra = set(rng.sample(seated, k))
        after = sorted((set(seated) - {x for x, _ in seat}) | {y for _, y in seat})
        opened = False
        for v in rng.shuffle(after):
            if v in offline or v in extra or rng.chance(prof.get("miss", 0)):
                continue
            h = tip + 1
            last = last_own.get(v, 0)
            mhpf = last
            if h - 1 > last and rng.chance(prof.get("switch", 0)) and last > 0:
                mhpf = rng.below(last)
            blocks.append({"seat": seat if not opened else [], "header": [v, mhpf]})
            opened = True
            last_own[v] = h
            tip = h
        if opened:
            seated = after
    return members, blocks


def run(p: Params, members: List[int], blocks: List[Dict]):
    """Apply the blocks; per block the tally record after it and the encoded tally part of its undo."""
    t = Tally.anchored(p, ANCHOR, members)
    records = [sd.tally_record(t)]
    parts: List[bytes] = []
    for b in blocks:
        h = t.tip + 1
        ops = [t.seat_change(x, y, h) for x, y in b["seat"]]
        ops.append(t.apply(h, b["header"][0], b["header"][1]))
        parts.append(sd.encode_undo(sd.block_undo(ops)))
        records.append(sd.tally_record(t))
    return t, records, parts


def revert_check(p: Params, members, blocks, records, parts, plans) -> List[list]:
    """Apply the blocks; after block `at` take back the last k through their stored parts (decoded), then
    apply them again. [at, k, record digest after the revert, after the reapply] (first 8 bytes)."""
    t = Tally.anchored(p, ANCHOR, members)
    plan: Dict[int, List[int]] = {}
    for at, k in plans:
        plan.setdefault(at, []).append(k)
    out = []
    for i, b in enumerate(blocks):
        h = t.tip + 1
        for x, y in b["seat"]:
            t.seat_change(x, y, h)
        t.apply(h, b["header"][0], b["header"][1])
        for k in plan.get(i, []):
            for j in range(i, i - k, -1):
                height = ANCHOR + 1 + j
                sd.revert_block(t, sd.decode_undo(parts[j], height, p), height)
            back = sd.tally_record(t)
            if back != records[i - k + 1]:
                raise AssertionError("a revert through the stored parts differs from the forward tally")
            for j in range(i - k + 1, i + 1):
                hh = t.tip + 1
                for x, y in blocks[j]["seat"]:
                    t.seat_change(x, y, hh)
                t.apply(hh, blocks[j]["header"][0], blocks[j]["header"][1])
            if sd.tally_record(t) != records[i + 1]:
                raise AssertionError("the reapply differs from the forward tally")
            out.append([i, k, sd.th(sd.TAG_TALLY, back)[:8].hex(), sd.tally_digest(t)[:8].hex()])
    return out


def _pd(p: Params) -> Dict:
    return {"seats": p.seats, "reach": p.reach, "threshold": p.threshold}


PROFILES = (
    {"rounds": 5},
    {"rounds": 6, "change": 600, "miss": 80},
    {"rounds": 6, "change": 900, "many": 300, "switch": 200},
    {"rounds": 8, "stall": [1, 5, 2], "change": 400},
    {"rounds": 7, "offline": 1, "miss": 150, "change": 500, "switch": 100},
)
SECTION_STEPS_NOTE = ("steps maps a block index (-1: the genesis block, before any header) to the tally record "
                      "after it, its section payload TH(\"heartwood/finality-tally/v1\", record) and the section "
                      "hash TH(\"heartwood/csd2/section/v1\", 08 \"finality\" payload); accounts are the vector "
                      "ids written big-endian in the last four bytes")


def gen_sections() -> List[Dict]:
    rng = Rng(0x5EC7)
    out = []
    cases = [(scaled(4), PROFILES[i % 5]) for i in range(10)] + [(scaled(7), PROFILES[i % 5]) for i in range(5)]
    cases += [(ICEROOT, {"rounds": 4}), (ICEROOT, {"rounds": 5, "change": 700, "miss": 50}),
              (ICEROOT, {"rounds": 6, "stall": [1, 4, 18], "change": 500}),
              (ICEROOT, {"rounds": 4, "change": 1000, "many": 1000})]
    for p, prof in cases:
        seed = rng.u64()
        members, blocks = gen_blocks(Rng(seed), p, prof)
        _, records, _ = run(p, members, blocks)
        m = len(blocks)
        at = sorted({-1, 0, m // 2, m - 1}) if p.seats < 53 else sorted({-1, m - 1})
        steps = {}
        for i in at:
            r = records[i + 1]
            pay = sd.th(sd.TAG_TALLY, r)
            steps[str(i)] = {"record": r.hex(), "payload": pay.hex(),
                             "section_hash": sd.section_hash(sd.FINALITY, pay).hex()}
        out.append({"class": "V-F3", "op": "tally_section",
                    "input": {"params": _pd(p), "anchor": ANCHOR, "members": members, "profile": prof,
                              "seed": seed, "blocks": blocks},
                    "output": {"steps": steps,
                               "payloads": [sd.th(sd.TAG_TALLY, r)[:8].hex() for r in records[1:]]},
                    "note": "blocks = [{seat: [[leaving, entering]] at the block's round start, header: [producer, "
                            "max_height_previously_forged]}], heights from anchor + 1; " + SECTION_STEPS_NOTE +
                            "; payloads lists the first 8 bytes of the payload after every block"})
    return out


def gen_heights() -> List[Dict]:
    """The height digest of stored chains' states as today (no finality section: the chain has no key, or
    the height is below the lift) and the same state with a finality section from the lift."""
    out = []
    p = scaled(4)
    members, blocks = gen_blocks(Rng(0xD16E), p, {"rounds": 3})
    t, records, _ = run(p, members, blocks)
    payload = sd.th(sd.TAG_TALLY, records[-1])
    for chain, vec, h, eight, today in csd2_today.STATES:
        eight_b = [bytes.fromhex(x) for x in eight]
        got = sd.height_digest(h, eight_b)
        if got.hex() != today:
            raise AssertionError("the eight-section digest of %s at %d is not today's" % (chain, h))
        out.append({"class": "V-F3", "op": "csd2_height",
                    "input": {"chain": chain, "vectors": vec, "height": h, "sections": list(eight), "finality": None},
                    "output": {"height_digest": got.hex()},
                    "note": "a height with no finality section (a chain without finality.fieldsFrom, or a height "
                            "below the lift): the digest of the eight sections, the one the node computes today"})
        if h >= 2:
            lifted = sd.height_digest(h, eight_b, payload)
            out.append({"class": "V-F3", "op": "csd2_height",
                        "input": {"chain": chain, "vectors": vec, "height": h, "sections": list(eight),
                                  "finality": payload.hex()},
                        "output": {"height_digest": lifted.hex()},
                        "note": "the same eight sections at a height at or above the lift, with a finality section "
                                "(its payload a fixed tally's): nine section hashes"})
    return out


def gen_undo() -> List[Dict]:
    rng = Rng(0x0D0E)
    out = []
    cases = [(scaled(4), PROFILES[i % 5]) for i in range(10)] + [(scaled(7), PROFILES[i % 5]) for i in range(5)]
    cases += [(ICEROOT, {"rounds": 5, "change": 700, "miss": 50, "switch": 100}),
              (ICEROOT, {"rounds": 7, "stall": [1, 5, 18], "change": 500}),
              (ICEROOT, {"rounds": 4, "change": 1000, "many": 1000})]
    for p, prof in cases:
        seed = rng.u64()
        members, blocks = gen_blocks(Rng(seed), p, prof)
        _, records, parts = run(p, members, blocks)
        m = len(blocks)
        for i, part in enumerate(parts):
            height = ANCHOR + 1 + i
            if sd.encode_undo(sd.decode_undo(part, height, p)) != part:
                raise AssertionError("a part does not read back to its bytes")
            if len(part) > sd.size_bound(p.seats, p.reach):
                raise AssertionError("a part above the bound")
        plans = []
        for _ in range(3):
            if m > 3:
                at = 2 + rng.below(m - 2)
                plans.append([at, 1 + rng.below(min(at, p.reach + 5))])
        small = p.seats < 53
        big = sorted(range(m), key=lambda i: (-len(parts[i]), i))[:2]
        shown = list(range(m)) if small else sorted(set(big) | {i for i, b in enumerate(blocks) if b["seat"]})
        out.append({"class": "V-F3", "op": "tally_undo",
                    "input": {"params": _pd(p), "anchor": ANCHOR, "members": members, "profile": prof,
                              "seed": seed, "blocks": blocks, "reverts": plans},
                    "output": {"parts": {str(i): parts[i].hex() for i in shown},
                               "lengths": [len(x) for x in parts],
                               "bound": sd.size_bound(p.seats, p.reach),
                               "revert_digests": revert_check(p, members, blocks, records, parts, plans)},
                    "note": "the tally part of the undo record of every block (block index i is height anchor + 1 + i); "
                            "parts lists the bytes of the blocks shown (all on small sets; the two largest and every "
                            "round start that changed seats on 53 seats), lengths every part's size; each revert "
                            "plan [at, k] applies blocks 0..at, takes the last k back through their decoded parts, "
                            "then applies them again: [at, k, first 8 bytes of the payload after the revert, after "
                            "the reapply]"})
    return out


def gen_bounds() -> List[Dict]:
    out = []
    for n, w in [(53, 158), (4, 11), (7, 20), (10, 29), (101, 302), (1, 2)]:
        out.append({"class": "V-F3", "op": "tally_undo_bound", "input": {"seats": n, "reach": w},
                    "output": {"bound": sd.size_bound(n, w), "no_seat_change": 73 + 13 * (w + 2) + 8 * (w + 1) + 36 * (n - 1)},
                    "note": "the largest tally part: 107 + 21 W + 84 N bytes (all N seats change at the round "
                            "start); with no seat change 73 + 13 (W + 2) + 8 (W + 1) + 36 (N - 1)"})
    for entry, h, note in [(None, 1, "no key"), (None, 2, "no key"), (None, 100000, "no key"),
                           (1, 1, "the genesis block is never judged by the lift"),
                           (1, 2, "the lift of a key at height 1"), (1, 3, "above the lift"),
                           (1, 4294967295, "the last height")]:
        lift = sd.lift_height(entry)
        out.append({"class": "V-F3", "op": "finality_written",
                    "input": {"fields_from_entry": entry, "height": h},
                    "output": {"lift": lift, "written": sd.written(h, lift)},
                    "note": "whether the finality section and the tally part exist at the height: " + note})
    return out


def gen_all() -> List[Dict]:
    return gen_sections() + gen_heights() + gen_undo() + gen_bounds()
