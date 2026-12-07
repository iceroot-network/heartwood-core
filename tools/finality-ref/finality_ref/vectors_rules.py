"""V-F3 records of the finality-rules section of CSD-2 and of the rules parts of the undo record and the chain record
(docs/spec/state.md). Appended after every earlier V-F3 record, which stay as they are.

The rules states and the block effects are plain values: accounts are the vector ids written big-endian in the
last four bytes (as in the tally records), and key ids and block ids are 32-byte values drawn from a seed. No
record holds a key, a signature or a block. Every state is one a chain can reach: penalties are those of their
round under the parameters, every recorded pair has its accused's record, and the key histories follow on.
"""
from typing import Dict, List, Optional

from . import csd2_today, rulesrecord as rr, statedigest as sd
from .params import Params
from .rng import Rng
from .setchange import jail_end_round, withheld_until_round

OPS_NOTE = ("accounts are the vector ids written big-endian in the last four bytes; key ids and block ids are "
            "32-byte values; a state is {sequence, pending: null or [election height, leaving, entering], stall: "
            "[round, height of the last advance], penalties: [[accused, jail_end, withheld_until, evidence_height, "
            "last_round]], pairs: [[accused, a, b]], history: [[account, since_round, [[key id, first, last]]]]}")


def _acc(i: int) -> bytes:
    return sd.account_of_id(i)


def _pd(p: Params) -> Dict:
    return {"election_check_rounds": p.election_check_rounds, "jail_election_checks": p.jail_election_checks,
            "withheld_rounds": p.withheld_rounds}


def state_json(s: rr.RulesState) -> Dict:
    return {
        "sequence": s.sequence,
        "pending": None if s.pending is None else [s.pending[0], s.pending[1].hex(), s.pending[2].hex()],
        "stall": list(s.stall),
        "penalties": [[a.hex()] + list(s.penalties[a]) for a in sorted(s.penalties)],
        "pairs": [[a.hex(), x.hex(), y.hex()] for a, x, y in sorted(s.pairs)],
        "history": [[a.hex(), s.history[a][0], [[k.hex(), f, l] for k, f, l in s.history[a][1]]]
                    for a in sorted(s.history)],
    }


def effect_json(e: rr.Effect) -> Dict:
    sc = None
    if e.set_change is not None:
        seq, pend = e.set_change
        sc = {"sequence": seq, "pending": None if pend is None else [pend[0], pend[1].hex(), pend[2].hex()]}
    return {"round": e.round, "opens": e.opens, "set_change": sc, "advance": e.advance,
            "evidence": [[a.hex(), x.hex(), y.hex()] for a, x, y in e.evidence],
            "registered": [a.hex() for a in e.registered],
            "enacted": [[a.hex(), k.hex()] for a, k in e.enacted]}


# ---- the worked examples of state.md ------------------------------------------------------------------

def example_a() -> rr.RulesState:
    """The lift of a network of four seats (genesis validators 1 to 4) with nothing recorded."""
    return rr.RulesState.at_lift([_acc(i) for i in range(1, 5)])


EXAMPLE_B_PARAMS = Params(election_check_rounds=1, jail_election_checks=8, withheld_rounds=128)


def example_b() -> rr.RulesState:
    """C 1, J 8, R 128: sequence 1; pending (election height 40, leaving 4, entering 5); last advance in round 7 at
    height 38; evidence against 4 recorded at height 33 in round 6 with one pair (aa..aa, bb..bb); validator 2
    replaced one key (key id 22..22, rounds 1 to 4; the current one since round 5); validator 5 registered in
    round 3."""
    p = EXAMPLE_B_PARAMS
    s = example_a()
    s.sequence, s.pending, s.stall = 1, (40, _acc(4), _acc(5)), (7, 38)
    s.penalties[_acc(4)] = (jail_end_round(6, p), withheld_until_round(6, p), 33, 6)
    s.pairs.add((_acc(4), b"\xaa" * 32, b"\xbb" * 32))
    s.history[_acc(2)] = (5, [(b"\x22" * 32, 1, 4)])
    s.history[_acc(5)] = (3, [])
    return s


# ---- chains of plain block effects --------------------------------------------------------------------

def gen_chain(rng: Rng, p: Params, prof: Dict):
    """The validators at the lift and a list of legal block effects from height 2. Profile keys: validators,
    blocks, slots (per round), open (permille of round starts that record or enact a set change), advance
    (permille of blocks that advance the finalized height), evidence (permille of blocks with evidence), many
    (most evidence in one block), register (permille of blocks with a registration), rotate (permille of round
    starts that enact keys), stall ([from block, to block] with no advance)."""
    n = prof.get("validators", 4)
    validators = [_acc(i) for i in range(1, n + 1)]
    state = rr.RulesState.at_lift(validators)
    registered = list(validators)
    nxt = n + 1
    rnd = 1
    pos = 1
    effects: List[rr.Effect] = []
    slots = prof.get("slots", 4)
    stall_from, stall_to = prof.get("stall", [0, 0])
    for i in range(prof.get("blocks", 30)):
        height = rr.LIFT + i
        pos += 1 + (rng.below(3) if rng.chance(200) else 0)
        opens = False
        if pos > slots:
            rnd += 1 + (1 if rng.chance(100) else 0)
            pos = 1 + rng.below(2)
            opens = True
        e = rr.Effect(round=rnd, opens=opens)
        if opens:
            if rng.chance(prof.get("open", 400)):
                seq, pend = state.sequence, state.pending
                if pend is not None and rng.chance(600):
                    seq, pend = seq + 1, None
                if pend is None and rng.chance(700):
                    a, b = rng.sample(registered, 2)
                    pend = (height, a, b)
                if (seq, pend) != (state.sequence, state.pending):
                    e.set_change = (seq, pend)
            if rng.chance(prof.get("rotate", 300)):
                for a in rng.sample(registered, 1 + rng.below(min(3, len(registered)))):
                    e.enacted.append((a, rng.bytes(32)))
                e.enacted.sort()
        if rng.chance(prof.get("register", 100)):
            a = _acc(nxt)
            nxt += 1
            e.registered.append(a)
        if rng.chance(prof.get("evidence", 150)):
            free = [a for a in registered if a not in state.penalties
                    or (rnd >= state.penalties[a][0] and rnd >= state.penalties[a][1])]
            k = 1 + rng.below(min(prof.get("many", 2), len(free))) if free else 0
            for a in sorted(rng.sample(free, k)):
                e.evidence.append((a, rng.bytes(32), rng.bytes(32)))
        if not stall_from <= i < stall_to and rng.chance(prof.get("advance", 500)):
            e.advance = True
        rr.apply_block(state, e, height, p)
        registered.extend(e.registered)
        effects.append(e)
    return validators, effects


def run(p: Params, validators, effects):
    """Apply the effects; the rules record after the lift's state and after every block, and every undo part."""
    s = rr.RulesState.at_lift(validators)
    records = [rr.rules_record(s)]
    parts = []
    for i, e in enumerate(effects):
        parts.append(rr.encode_undo_part(rr.apply_block(s, e, rr.LIFT + i, p)))
        records.append(rr.rules_record(s))
    return s, records, parts


def revert_check(p: Params, validators, effects, records, parts, plans) -> List[list]:
    """Apply the blocks; after block `at` take back the last k through their stored parts (decoded and checked),
    then apply them again. [at, k, first 8 bytes of the payload after the revert, after the reapply]."""
    s = rr.RulesState.at_lift(validators)
    plan: Dict[int, List[int]] = {}
    for at, k in plans:
        plan.setdefault(at, []).append(k)
    out = []
    for i, e in enumerate(effects):
        rr.apply_block(s, e, rr.LIFT + i, p)
        for k in plan.get(i, []):
            for j in range(i, i - k, -1):
                height = rr.LIFT + j
                u = rr.decode_undo_part(parts[j], height, p)
                rr.revert_block(s, u, height, effects[j].round, effects[j].opens)
            back = rr.rules_record(s)
            if back != records[i - k + 1]:
                raise AssertionError("a revert through the stored parts differs from the forward record")
            if rr.decode_rules_record(back, p) != s:
                raise AssertionError("a record does not read back to its state")
            for j in range(i - k + 1, i + 1):
                rr.apply_block(s, effects[j], rr.LIFT + j, p)
            if rr.rules_record(s) != records[i + 1]:
                raise AssertionError("the reapply differs from the forward record")
            out.append([i, k, sd.th(rr.TAG_RULES, back)[:8].hex(), rr.rules_payload(s)[:8].hex()])
    return out


PROFILES = (
    {"blocks": 30},
    {"blocks": 40, "open": 900, "rotate": 600, "register": 200},
    {"blocks": 40, "evidence": 500, "many": 3, "advance": 300},
    {"blocks": 50, "stall": [10, 35], "evidence": 200, "rotate": 500},
    {"blocks": 60, "validators": 7, "slots": 7, "open": 700, "evidence": 300, "many": 3, "register": 150},
)


def _params(i: int) -> Params:
    """Small election cadences so that jail and withheld bounds end inside a chain."""
    return Params(election_check_rounds=1 + i % 3, jail_election_checks=1 + i % 4, withheld_rounds=2 + 3 * (i % 3))


def gen_sections() -> List[Dict]:
    out = []

    def section(s: rr.RulesState, p: Params, note: str) -> Dict:
        r = rr.rules_record(s)
        if rr.decode_rules_record(r, p) != s:
            raise AssertionError("a record does not read back to its state")
        pay = rr.rules_payload(s)
        return {"class": "V-F3", "op": "rules_section", "input": {"params": _pd(p), "state": state_json(s)},
                "output": {"record": r.hex(), "length": len(r), "payload": pay.hex(),
                           "section_hash": sd.section_hash(rr.RULES, pay).hex()},
                "note": note + "; record = set-change part, stall part, penalty part, pair part, key-history part; "
                        "payload TH(\"heartwood/finality-rules/v1\", record); section hash TH(\"heartwood/csd2/"
                        "section/v1\", 0e \"finality-rules\" payload); " + OPS_NOTE}

    out.append(section(example_a(), Params(), "the worked example A of state.md: the lift of four seats"))
    out.append(section(example_b(), EXAMPLE_B_PARAMS, "the worked example B of state.md"))
    rng = Rng(0x7E1E5)
    for i in range(24):
        p = _params(i)
        prof = dict(PROFILES[i % 5])
        validators, effects = gen_chain(Rng(rng.u64()), p, prof)
        s, _, _ = run(p, validators, effects)
        out.append(section(s, p, "the state after a chain of %d blocks" % len(effects)))
    p = Params()
    s = rr.RulesState.at_lift([_acc(i) for i in range(1, 54)])
    out.append(section(s, p, "the lift of 53 seats"))
    return out


def gen_heights() -> List[Dict]:
    """The ten-section height digest at heights of the stored chains' states: the eight section hashes as today,
    a finality payload, and the payloads of the two worked examples."""
    out = []
    finality = sd.th(sd.TAG_TALLY, b"")
    for chain, vec, h, eight, today in csd2_today.STATES:
        if h < rr.LIFT:
            continue
        eight_b = [bytes.fromhex(x) for x in eight]
        for name, s in (("A", example_a()), ("B", example_b())):
            rules = rr.rules_payload(s)
            nine = sd.height_digest(h, eight_b, finality)
            ten = rr.height_digest_rules(h, eight_b, finality, rules)
            out.append({"class": "V-F3", "op": "csd2_height_rules",
                        "input": {"chain": chain, "vectors": vec, "height": h, "sections": list(eight),
                                  "finality": finality.hex(), "rules": rules.hex()},
                        "output": {"height_digest": ten.hex(), "without_rules": nine.hex()},
                        "note": "a height at or above the lift of a chain that enforces finality: the eight "
                                "section hashes, the finality section's, then the finality-rules section's (the "
                                "payload of worked example %s; the finality payload TH(\"heartwood/finality-tally/v1\", "
                                "empty)); without_rules is the nine-section digest of the same values" % name})
    return out


def gen_chain_parts() -> List[Dict]:
    out = []
    cases = [(example_a(), 2, "the lift: sequence 0, nothing pending, the anchor's stall record"),
             (example_b(), 40, "worked example B at the election height"),
             (example_b(), 41, "worked example B above the election height")]
    rng = Rng(0xC4A1)
    for i in range(12):
        p = _params(i)
        validators, effects = gen_chain(Rng(rng.u64()), p, dict(PROFILES[i % 5]))
        s, _, _ = run(p, validators, effects)
        cases.append((s, rr.LIFT + len(effects) - 1, "the tip of a chain of %d blocks" % len(effects)))
    for s, tip, note in cases:
        part = rr.encode_chain_part(s)
        if rr.decode_chain_part(part, tip) != (s.sequence, s.pending, s.stall):
            raise AssertionError("a chain part does not read back")
        out.append({"class": "V-F3", "op": "rules_chain_part",
                    "input": {"tip": tip, "state": state_json(s)},
                    "output": {"part": part.hex(), "length": len(part)},
                    "note": note + "; part = u8 form (1), set-change part, stall part (14 or 82 bytes), written "
                                   "after the tally part of the chain record; " + OPS_NOTE})
    return out


def gen_undo() -> List[Dict]:
    rng = Rng(0x0D0F)
    out = []
    for i in range(15):
        p = _params(i)
        prof = dict(PROFILES[i % 5])
        validators, effects = gen_chain(Rng(rng.u64()), p, prof)
        _, records, parts = run(p, validators, effects)
        m = len(effects)
        for j, part in enumerate(parts):
            u = rr.decode_undo_part(part, rr.LIFT + j, p)
            if rr.encode_undo_part(u) != part:
                raise AssertionError("a part does not read back to its bytes")
            if len(part) > rr.undo_part_bound(len(u.records), len(u.pairs), len(u.histories)):
                raise AssertionError("a part above its bound")
        plans = []
        for _ in range(3):
            at = 2 + rng.below(m - 2)
            plans.append([at, 1 + rng.below(at + 1)])
        plans.append([m - 1, m])
        out.append({"class": "V-F3", "op": "rules_undo",
                    "input": {"params": _pd(p), "validators": [v.hex() for v in validators],
                              "blocks": [effect_json(e) for e in effects], "reverts": plans},
                    "output": {"parts": [x.hex() for x in parts],
                               "payloads": [sd.th(rr.TAG_RULES, r)[:8].hex() for r in records],
                               "revert_digests": revert_check(p, validators, effects, records, parts, plans)},
                    "note": "the rules part of the undo record of every block (block index i is height 2 + i): u8 "
                            "form (1), set-change undo, stall undo (00: the block left the record unchanged), "
                            "penalty undo; payloads lists the first 8 bytes of the payload at the lift and after "
                            "every block; each revert [at, k] applies blocks 0..at, takes the last k back "
                            "through their decoded parts, then applies them again: [at, k, first 8 bytes of the "
                            "payload after the revert, after the reapply]; a block's effect lists its round, whether "
                            "it opens one, the set sequence and pending change after its round start (null: "
                            "unchanged), whether it advanced the finalized height, the pairs it recorded, the "
                            "accounts it registered and the keys its round start replaced; " + OPS_NOTE})
    return out


def gen_bounds() -> List[Dict]:
    out = []
    for r, q, g in [(0, 0, 0), (1, 1, 0), (0, 0, 1), (3, 3, 2), (53, 53, 53)]:
        out.append({"class": "V-F3", "op": "rules_undo_bound", "input": {"records": r, "pairs": q, "histories": g},
                    "output": {"bound": rr.undo_part_bound(r, q, g)},
                    "note": "the largest rules part of an undo record: 1 + 74 + 9 + 12 + 49 r + 96 q + 41 g bytes; "
                            "15 bytes when the block changed nothing"})
    for entry, rules, h, note in [(None, False, 2, "no key"), (1, False, 1, "the fields lifted, no rules key"),
                                  (1, False, 2, "the fields lifted, no rules key"),
                                  (1, False, 100000, "the fields lifted, no rules key"),
                                  (1, True, 1, "the genesis block is never judged by the lift"),
                                  (1, True, 2, "the lift of a key at height 1"), (1, True, 3, "above the lift"),
                                  (1, True, 4294967295, "the last height")]:
        out.append({"class": "V-F3", "op": "rules_written",
                    "input": {"fields_from_entry": entry, "rules_from": rules, "height": h},
                    "output": {"lift": rr.rules_lift(entry, rules), "written": rr.written(h, entry, rules)},
                    "note": "whether the finality-rules section and the rules parts exist at the height: " + note})
    return out


def gen_all() -> List[Dict]:
    return gen_sections() + gen_heights() + gen_chain_parts() + gen_undo() + gen_bounds()
