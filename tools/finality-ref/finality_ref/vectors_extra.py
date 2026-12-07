"""Vector writers added in the refresh: reliability across the first activation (V-F1), proofs with
authenticated history (V-F6) and the signing record file (V-F7). Same conventions as vectors.py."""
import json
import os
from typing import Dict, List, Optional

from . import authchain as ac, proofchain as pc, reliability as rl, rounds as rd, signingrecord as sr
from .params import Overflow, Params, scaled
from .rng import Rng


def rec(cls, op, inp, out, note=""):
    return {"class": cls, "op": op, "input": inp, "output": out, "note": note}


def _pdict(p: Params) -> Dict:
    return {"seats": p.seats, "reach": p.reach, "round_slots": p.round_slots,
            "election_check_rounds": p.election_check_rounds}


# ---- V-F1: reliability across the first activation ------------------------------------------

def gen_f1_reliability(count: int = 60) -> List[Dict]:
    rng = Rng(0xF1A1)
    out = []
    for i in range(count):
        n = 53 if i % 12 == 11 else 3 + rng.below(6)
        a1h = n * (2 + rng.below(6)) + 1
        a1s = 100 + rng.below(1000)
        sch = rd.Scheme(n, a1h, rd.in_place(a1h, a1s, n))
        before, after = (rng.below(2 * n) + 1, rng.below(5 * n) + n)
        slots = {a1h: a1s}
        for hh in range(a1h - 1, a1h - before - 1, -1):
            slots[hh] = slots[hh + 1] - 1 - (rng.below(3) if rng.chance(250) else 0)
        for hh in range(a1h + 1, a1h + after):
            slots[hh] = slots[hh - 1] + 1 + (rng.below(4) if rng.chance(250) else 0) + (rng.below(n) if rng.chance(40) else 0)
        blocks = []
        for hh in sorted(slots):
            s = slots[hh]
            if hh >= a1h:
                r = sch.slots.round_of_slot(s)
                v = rl.order_of_round(r, n)[sch.slots.producer_index(s)]
            else:
                r = sch.block_round(hh, 0)
                v = rl.order_of_round(r, n)[s % n]
            blocks.append([hh, s, v])
        f = rl.figures([tuple(b) for b in blocks], sch)
        out.append(rec("V-F1", "reliability_across_a1",
                       {"n": n, "a1_height": a1h, "a1_slot": a1s, "blocks": blocks}, f,
                       "slots assigned and missed by validator; from the activation every complete round "
                       "assigns each validator one slot"))
    return out


# ---- V-F1: bounds of the slot arithmetic (fresh genesis path) ---------------------------------

U32 = 0xFFFFFFFF
_REASONS = {"slot before the origin": "before_origin", "round before the first round": "before_first_round"}


def _refusal(exc: ValueError) -> Dict:
    if isinstance(exc, Overflow):
        return {"refused": "overflow"}
    return {"refused": _REASONS[str(exc)]}


def _round_edge(origin: int, first: int, n: int, slot: int, note: str) -> Dict:
    sr_ = rd.SlotRounds(origin, first, n)
    inp = {"origin": origin, "first_round": first, "n": n, "slot": slot}
    try:
        out = {"round": sr_.round_of_slot(slot), "producer_index": sr_.producer_index(slot)}
    except ValueError as exc:
        out = _refusal(exc)
    return rec("V-F1", "round_of_slot_edge", inp, out, note)


def _first_slot(origin: int, first: int, n: int, rnd: int, note: str) -> Dict:
    inp = {"origin": origin, "first_round": first, "n": n, "round": rnd}
    try:
        out = {"first_slot": rd.SlotRounds(origin, first, n).round_first_slot(rnd)}
    except ValueError as exc:
        out = _refusal(exc)
    return rec("V-F1", "round_first_slot", inp, out, note)


def _gap_chain(op: str, n: int, chain: List[List[int]], note: str, activation: Optional[int] = None) -> Dict:
    """A chain on a fresh genesis (origin slot 0, first round 1) whose slots leave gaps."""
    sch = rd.Scheme(n, 1, rd.fresh_genesis(n))
    blocks = [tuple(c) for c in chain]
    inp = {"n": n, "chain": chain, "fresh_genesis": True, "origin_round": 1, "parent_round": 0}
    if op == "opens_round_gap":
        out = {"opens": [1 if f else 0 for f in rd.opens_round(blocks, sch, 0)],
               "rounds": [sch.block_round(h, s) for h, s in blocks]}
    else:
        inp["activation"] = activation
        out = {"effective_height": rd.activation_effective_height(blocks, sch, 0, activation)}
    return rec("V-F1", op, inp, out, note)


def gen_f1_bounds() -> List[Dict]:
    """The edges of the slot arithmetic and the rounds that stay empty. Appended after the earlier V-F1
    rows, which it leaves as they were. Operations: `round_of_slot_edge` (as `round_of_slot`, with
    refusals), `round_first_slot`, `opens_round_gap` and `activation_effective_gap` (a fresh genesis
    whose chain leaves slots and whole rounds empty)."""
    out: List[Dict] = []
    # the origin slot itself, one seat and the smallest and largest round lengths
    for n in (1, 2, 6, 53):
        out.append(_round_edge(804_779, 735, n, 804_779, "the origin slot opens the first round at index 0"))
        out.append(_round_edge(804_779, 735, n, 804_779 + n - 1, "the last slot of the first round"))
        out.append(_round_edge(804_779, 735, n, 804_779 + n, "the first slot of the second round"))
        out.append(_round_edge(0, 1, n, 0, "fresh genesis: slot 0 is round 1, index 0"))
        out.append(_round_edge(804_779, 735, n, 804_778, "a slot before the origin has no round"))
    out.append(_round_edge(100, 9, 53, 99, "a slot before the origin has no round"))
    out.append(_round_edge(1, 1, 6, 0, "a slot before the origin has no round"))
    # the u32 edges
    out.append(_round_edge(0, 1, 1, U32 - 1, "one seat: the last slot whose round fits"))
    out.append(_round_edge(0, 1, 1, U32, "one seat: the round after the last would not fit"))
    out.append(_round_edge(0, 1, 53, U32, "the last slot of the u32 range with 53 seats"))
    out.append(_round_edge(0, 1, 53, U32 + 1, "a slot outside the u32 range"))
    out.append(_round_edge(0, U32, 53, 52, "the largest first round: its 53 slots fit"))
    out.append(_round_edge(0, U32, 53, 53, "the largest first round: the next round would not fit"))
    out.append(_round_edge(U32 - 105, 7, 53, U32, "an origin near the end of the slot range"))
    # the first slot of a round
    for n in (1, 2, 6, 53):
        for origin, first in ((0, 1), (804_779, 735)):
            out.append(_first_slot(origin, first, n, first, "the first round starts at the origin"))
            out.append(_first_slot(origin, first, n, first + 1, "the second round"))
            out.append(_first_slot(origin, first, n, first + 40, "forty rounds on"))
            out.append(_first_slot(origin, first, n, first - 1, "a round below the first round has no first slot"))
        out.append(_first_slot(0, 1, n, 0, "round 0 is below the first round"))
    out.append(_first_slot(100, 9, 53, 8, "round 8 of a scheme that starts at round 9: refused, not slot 47"))
    out.append(_first_slot(0, 1, 1, U32, "one seat: the last round whose first slot fits"))
    out.append(_first_slot(0, 1, 53, U32, "the first slot of the largest round does not fit"))
    out.append(_first_slot(U32 - 52, 3, 53, 4, "the second round starts past the u32 range"))
    out.append(_first_slot(U32 - 52, 3, 53, 3, "the first round starts inside the range"))
    # rounds that stay empty: the first block after a gap opens exactly one round
    for n in (3, 6, 53):
        out.append(_gap_chain("opens_round_gap", n, [[1, 0], [2, 1], [3, 4 * n + 1], [4, 4 * n + 2]],
                              "a gap of four rounds: the block after it opens one round, not four"))
        out.append(_gap_chain("opens_round_gap", n, [[1, 0], [2, n - 1], [3, n]],
                              "no gap: the block at the next round's first slot opens it"))
        out.append(_gap_chain("opens_round_gap", n, [[1, 0], [2, n + 1], [3, n + 2], [4, 3 * n]],
                              "slot n, the first of round 2, is empty: the block at slot n + 1 opens round 2"))
        out.append(_gap_chain("opens_round_gap", n, [[1, 0], [2, 2 * n + n - 1], [3, 3 * n]],
                              "the last slot of round 3 after a long gap, then the first slot of round 4"))
    rng = Rng(0xF1B0)
    for i in range(30):
        n = (53, 6, 2, 3, 7)[i % 5]
        h, s, chain = 1, 0, []
        for _ in range(2 * n + 3):
            chain.append([h, s])
            h += 1
            s += 1 + (rng.below(n) if rng.chance(300) else 0) + (rng.below(5 * n) if rng.chance(60) else 0)
        out.append(_gap_chain("opens_round_gap", n, chain, "random gaps"))
    # activation heights with empty slots around them
    for n in (3, 6, 53):
        chain = [[1, 0], [2, 1], [3, 2 * n + 4], [4, 2 * n + 5], [5, 5 * n], [6, 5 * n + 1]]
        for act, note in ((1, "at genesis"), (2, "the block after genesis does not open a round: the next that does"),
                          (3, "the block after a gap opens a round and carries the activation"),
                          (4, "just past the opening block: the next opening block"),
                          (5, "on a block that opens a round after a longer gap"),
                          (6, "past the last opening block: never"), (9, "past the chain: never")):
            out.append(_gap_chain("activation_effective_gap", n, chain, note, act))
    for i in range(30):
        n = (53, 6, 2, 3, 7)[i % 5]
        h, s, chain = 1, 0, []
        for _ in range(3 * n):
            chain.append([h, s])
            h += 1
            s += 1 + (rng.below(n) if rng.chance(250) else 0) + (rng.below(4 * n) if rng.chance(40) else 0)
        out.append(_gap_chain("activation_effective_gap", n, chain, "random gaps and a random activation height",
                              1 + rng.below(chain[-1][0])))
    seen, unique = set(), []
    for r in out:                               # a row once, however many cases reach it
        key = (r["op"], json.dumps(r["input"], sort_keys=True))
        if key not in seen:
            seen.add(key)
            unique.append(r)
    return unique


# ---- V-F6: proofs with authenticated history -------------------------------------------------

def _scenarios():
    """(name, params, rounds, kwargs for gen_chain, trust height or None, target)."""
    s5 = scaled(5, election_check_rounds=2)
    s7 = scaled(7, election_check_rounds=1)
    s7b = scaled(7, election_check_rounds=3)
    s4 = scaled(4, election_check_rounds=2)
    return [
        ("plain_suffix", s5, 10, {}, None, 6),
        ("one_rotation", s5, 12, {"rotations": {2: [(1, "a1.1")]}}, None, 20),
        ("rotation_then_target_in_the_rotation_round", s5, 12, {"rotations": {3: [(2, "a2.1")]}}, None, 13),
        ("every_seat_rotates_at_once", s7, 12, {"rotations": {3: [(a, "a%d.1" % a) for a in range(7)]}}, None, 40),
        ("rotation_in_the_last_block_of_a_round", s5, 12, {"rotations_last": {3: [(2, "a2.1")]}}, None, 45),
        ("rotation_twice_in_a_row", s5, 14, {"rotations": {2: [(1, "a1.1")], 3: [(1, "a1.2")]}}, None, 45),
        ("one_election", s5, 14, {"elections": {2: (0, 5)}}, None, 50),
        ("election_with_continuing_rotations", s7, 14,
         {"elections": {2: (0, 7)}, "rotations": {2: [(1, "a1.1"), (2, "a2.1")]}}, None, 60),
        ("election_delayed_by_a_stall_cadence_1", s7, 16,
         {"elections": {1: (0, 7), 2: (1, 8), 3: (2, 9)}, "stall": {2: [0, 1, 2], 3: [0, 1, 2], 4: [0, 1, 2]}},
         None, 70),
        ("election_delayed_by_a_stall_cadence_3", s7b, 18,
         {"elections": {3: (0, 7), 6: (1, 8)}, "stall": {4: [3, 4, 5], 5: [3, 4, 5]}}, None, 90),
        ("two_elections_in_sequence", s5, 18, {"elections": {2: (0, 5), 6: (1, 6)}}, None, 80),
        ("seat_entry_inside_the_reach", s5, 14, {"elections": {2: (0, 5)}}, None, 22),
        ("target_after_a_long_stall", s7, 20,
         {"stall": {4: [0, 1, 2], 5: [0, 1, 2], 6: [0, 1, 2], 7: [0, 1, 2]}}, None, 50),
        ("trust_point_with_pending_change", s5, 18,
         {"elections": {2: (0, 5), 4: (1, 6)}, "rotations": {3: [(2, "a2.1")]}}, 18, 60),
        ("trust_point_late", s4, 16, {"rotations": {2: [(0, "a0.1")], 5: [(1, "a1.1")]}}, 20, 40),
        ("small_cadence_two_seats", s4, 14, {"elections": {2: (0, 4), 4: (1, 5)}}, None, 30),
    ]


def gen_f6(edited: Optional[bool] = None) -> List[Dict]:
    """The V-F6 records. `edited` says whether the edited-proof records are included: True always, False
    never, None (what `vectors write` passes) leaves the choice to FINALITY_VECTORS_NO_EDITED=1, which
    leaves them out. `vectors check` and the mutation score pass True, so that they always compare with
    the full committed set whatever the variable says."""
    if edited is None:
        edited = os.environ.get("FINALITY_VECTORS_NO_EDITED") != "1"
    out = []
    for si, (name, p, rounds, kw, trust_h, target) in enumerate(_scenarios()):
        chain = ac.gen_chain(Rng(0x6600 + si), p, rounds, **kw)
        trust = ac.initial_trust(p) if trust_h is None else ac.trust_at(chain, trust_h)
        target = max(target, trust["height"] + 1)
        while ac.final_height_of(chain, target) is None:
            target -= 1
        proof = ac.build_proof(chain, trust, target)
        base = {"params": _pdict(p), "binding": chain["binding"]}
        verdict = pc.verify(proof, p, chain["binding"])
        full = ac.final_height_of(chain, target)
        assert verdict["ok"] and verdict["finalizing_height"] == full, (name, verdict, full)
        out.append(rec("V-F6", "verify_proof", dict(base, proof=proof), dict(verdict, full_replay_height=full),
                       name + ": a proof built from the whole chain; the finalizing height equals the full replay's"))
        if not edited:
            continue                 # a set without the edited-proof records (see the readme)
        for vname, q, reason in ac.broken_variants(proof, p, chain):
            w = pc.verify(q, p, chain["binding"])
            assert not w["ok"] and w["reason"] == reason, (name, vname, w, reason)
            out.append(rec("V-F6", "verify_proof", dict(base, proof=q), dict(w, full_replay_height=full),
                           "%s, edited: %s" % (name, vname)))
    return out


def gen_f6_sizes() -> List[Dict]:
    """The measured byte figures of proofs on 53 seats, from the abstract chain (signed headers at
    the two header sizes plus distinct 1,952-byte keys). PROVISIONAL (ID format)."""
    out = []
    p = Params(election_check_rounds=2)
    chain = ac.gen_chain(Rng(0x6650), p, 14, rotations={2: [(a, "a%d.1" % a) for a in range(0, 53, 4)]},
                         elections={2: (0, 53), 4: (1, 54), 6: (2, 55)})
    trust = ac.initial_trust(p)
    for target in (30, 300, 600):
        proof = ac.build_proof(chain, trust, target)
        v = pc.verify(proof, p, chain["binding"])
        assert v["ok"], v
        out.append(rec("V-F6", "proof_size", {"seats": 53, "target": target, "set_hash_in_header": True},
                       ac.proof_sizes(proof), "53 seats, headers signed with ML-DSA-65"))
    return out


# ---- V-F7: the signing record file -----------------------------------------------------------

def _hex(rng: Rng, n=32) -> str:
    return rng.bytes(n).hex()


def gen_f7_records() -> List[Dict]:
    rng = Rng(0xF7F7)
    out = []
    genesis = _hex(rng)
    base = {"format": sr.FORMAT, "chainId": 7, "genesisHash": genesis, "validator": _hex(rng),
            "keyId": _hex(rng), "height": 100, "slot": 5000, "blockId": _hex(rng), "bytes": _hex(rng, 40),
            "maxHeightPreviouslyForged": 100, "maxHeightPrevoted": 0, "confirmedAt": None}
    out.append(rec("V-F7", "record_check", {"record": base}, {"ok": True, "text": sr.encode(base).decode()},
                   "canonical text: sorted keys, no spaces, one newline"))
    top = dict(base, slot=sr.U32_MAX)
    out.append(rec("V-F7", "record_check", {"record": top}, {"ok": True, "text": sr.encode(top).decode()},
                   "the slot at the u32 maximum is a good record"))
    wide = dict(base, chainId=(1 << 53) - 1)
    out.append(rec("V-F7", "record_check", {"record": wide}, {"ok": True, "text": sr.encode(wide).decode()},
                   "the chain id just below 2^53 is a good record"))
    confirmed = sr.confirm(base, own_latest=90, tip=120, expected_mhp=95, operator_mhp=110, at_height=121)
    out.append(rec("V-F7", "record_check", {"record": confirmed}, {"ok": True, "text": sr.encode(confirmed).decode()},
                   "a confirmation sets the bound above the block and records the height"))
    bad = [("format", dict(base, format="heartwood-signing-record/2")),
           ("fields", dict(base, extra=1)),
           ("fields", {k: v for k, v in base.items() if k != "slot"}),
           ("bad_chainId", dict(base, chainId=-1)),
           ("bad_genesisHash", dict(base, genesisHash=genesis[:-2])),
           ("bad_validator", dict(base, validator=genesis.upper())),
           ("bad_height", dict(base, height=0)),
           ("bad_height", dict(base, height=1 << 32)),
           ("bad_slot", dict(base, slot=-1)),
           ("bad_slot", dict(base, slot=1 << 32)),
           ("bad_bytes", dict(base, bytes="")),
           ("bad_bytes", dict(base, bytes="abc")),
           ("triple_above_height", dict(base, maxHeightPreviouslyForged=101)),
           ("bad_maxHeightPrevoted", dict(base, maxHeightPrevoted=True)),
           ("bad_confirmedAt", dict(base, confirmedAt=-5)),
           ("bad_chainId", dict(base, chainId=1 << 53))]
    for reason, r in bad:
        try:
            sr.check(r)
            res = {"ok": True}
        except sr.RecordError as e:
            res = {"ok": False, "reason": e.reason}
        assert res.get("reason") == reason, (reason, res)
        out.append(rec("V-F7", "record_check", {"record": r}, res, "a record file that is refused whole"))
    # conversion from the per-key files of format 2
    nethash = _hex(rng)
    marker = {"format": sr.FORMAT_2_MARKER, "nethash": nethash, "keys": "signing-record"}
    keys = [(_hex(rng, 32), _hex(rng), _hex(rng)) for _ in range(4)]    # (public key, validator, key id)
    table = {k: (v, i) for k, v, i in keys[:3]}

    def kf(key, height, slot, bid=None, net=None):
        return {"format": sr.FORMAT_2_KEY, "nethash": net or nethash, "key": key, "height": height,
                "slot": slot, "id": bid or _hex(rng), "bytes": _hex(rng, 24)}

    cases = [
        ("one_key_per_validator", marker, [kf(keys[0][0], 10, 100), kf(keys[1][0], 11, 101)], table),
        ("a_key_without_a_seat_is_listed", marker, [kf(keys[0][0], 10, 100), kf(keys[3][0], 9, 90)], table),
        ("two_keys_one_validator_keep_the_later_slot", marker,
         [kf(keys[0][0], 10, 100), kf("%064x" % 5, 12, 120)], dict(table, **{"%064x" % 5: (keys[0][1], keys[0][2])})),
        ("two_blocks_for_one_slot", marker,
         [kf(keys[0][0], 10, 100, "11" * 32), kf("%064x" % 5, 10, 100, "22" * 32)],
         dict(table, **{"%064x" % 5: (keys[0][1], keys[0][2])})),
        ("marker_of_another_network", dict(marker, nethash=_hex(rng)), [kf(keys[0][0], 10, 100)], table),
        ("key_file_of_another_network", marker, [kf(keys[0][0], 10, 100, net=_hex(rng))], table),
        ("marker_of_the_first_layout", dict(marker, format="heartwood-signing-record/1"), [], table),
        ("height_zero", marker, [kf(keys[0][0], 0, 100)], table),
        ("no_files", marker, [], table),
    ]
    for name, mk, files, tb in cases:
        res = sr.convert_from_format_2(mk, files, tb, 7, genesis, nethash)
        out.append(rec("V-F7", "convert_format_2",
                       {"marker": mk, "key_files": files, "key_table": tb, "chain_id": 7,
                        "genesis_hash": genesis, "nethash": nethash}, res,
                       name + ": the triple is rebuilt as (height, height, 0); nothing is deleted"))
    return out
