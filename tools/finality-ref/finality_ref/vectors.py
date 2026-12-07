"""Vector writers. Output format: JSON lines {class, op, input, output, note}, one file per
class, plus a manifest with the SHA-256 of every file. Everything is deterministic from the seeds
below; `check` regenerates in memory and compares byte for byte.
"""
import hashlib
import json
import os
from typing import Callable, Dict, List, Optional

from . import chains, evidence as ev, forkchoice as fc, recovery as rc, rounds as rd
from . import setchange as sc, stall as st, validity as vd, worlds
from .hashing import signing_message, TAG_SIGN_BLOCK
from .header import Header, WITNESS_LEN, check_fields_zero
from .params import ICEROOT, Overflow, Params, U32_MAX, scaled
from .rng import Rng
from .tally import Tally, TallyError, TallyOverflow, precommit_floor
from . import vectors_extra as vx
from . import vectors_fin4 as vf4
from . import vectors_mode as vm
from . import vectors_recovery as vrec
from . import vectors_reselect as vr
from . import vectors_rules as vrl
from . import vectors_state as vs

FORMAT = "heartwood-vectors/2"


def rec(cls, op, inp, out, note=""):
    return {"class": cls, "op": op, "input": inp, "output": out, "note": note}


def pdict(p: Params) -> Dict:
    return {"seats": p.seats, "reach": p.reach, "round_slots": p.round_slots,
            "election_check_rounds": p.election_check_rounds,
            "stall_alert_rounds": p.stall_alert_rounds, "stall_pause_rounds": p.stall_pause_rounds,
            "jail_election_checks": p.jail_election_checks, "withheld_rounds": p.withheld_rounds,
            "set_hash_in_header": p.set_hash_in_header}


# The penalty values that the frozen records (V-F3 tally and apply bounds, V-F7 re-anchor) carry in their
# parameters. Those operations never read them; the records are frozen, so they keep the values they were
# written with and the defaults of Params can move without changing one of them.
FROZEN_JAIL_ELECTION_CHECKS = 24
FROZEN_WITHHELD_ROUNDS = 512


def frozen_pdict(p: Params) -> Dict:
    """`pdict` with the penalty values of the frozen files. The pin: the generators of a frozen file
    (V-F3 `tally` and `apply_bounds`, V-F7 `reanchor`) write the values that file was frozen with, J = 24 and
    R = 512, through this function; every new record uses `pdict`, whose values are the defaults of `Params`
    (J = 8 and R = 128). The pin is held by `tests/test_frozen_pin.py` (the generators, and the checksums of
    the frozen files) and, for the head of vf3.jsonl, by `tests/test_reselect_vectors.py`."""
    d = pdict(p)
    d["jail_election_checks"] = FROZEN_JAIL_ELECTION_CHECKS
    d["withheld_rounds"] = FROZEN_WITHHELD_ROUNDS
    return d


# ---------------------------------------------------------------------------------------------
# V-F1 round arithmetic
# ---------------------------------------------------------------------------------------------

def gen_f1(count: int = 2000) -> List[Dict]:
    rng = Rng(0xF1F1)
    out = []
    for i in range(count):
        kind = i % 5
        n = 53 if rng.chance(800) else 2 + rng.below(8)
        if kind == 0:
            origin = rng.below(1_000_000)
            first = rng.below(5000)
            slot = origin + rng.below(53 * 40)
            sr = rd.SlotRounds(origin, first, n)
            out.append(rec("V-F1", "round_of_slot", {"origin": origin, "first_round": first, "n": n,
                                                     "slot": slot},
                           {"round": sr.round_of_slot(slot), "producer_index": sr.producer_index(slot)}))
        elif kind == 1:
            a1h = n * rng.below(100) + 1
            a1s = rng.below(1_000_000)
            sch = rd.Scheme(n, a1h, rd.in_place(a1h, a1s, n))
            height = max(1, a1h - 2 * n + rng.below(4 * n))
            slot = a1s + (height - a1h) + rng.below(30) if height >= a1h else 0
            out.append(rec("V-F1", "block_round", {"n": n, "a1_height": a1h, "a1_slot": a1s,
                                                   "height": height, "slot": slot},
                           {"round": sch.block_round(height, slot)}))
        elif kind == 2:
            a1h = n * rng.below(50) + 1
            a1s = rng.below(1000)
            sch = rd.Scheme(n, a1h, rd.in_place(a1h, a1s, n))
            chain, h, s = [], max(1, a1h - n), a1s
            for _ in range(3 * n):
                chain.append([h, s if h >= a1h else 0])
                h += 1
                s += 1 + (rng.below(4) if rng.chance(300) else 0) + (rng.below(2 * n) if rng.chance(30) else 0)
            parent = sch.block_round(chain[0][0] - 1, 0) if chain[0][0] - 1 >= 1 and chain[0][0] - 1 < a1h else 0
            if chain[0][0] == a1h:
                parent = rd.height_round(a1h - 1, n) if a1h > 1 else 0
            flags = rd.opens_round([tuple(c) for c in chain], sch, parent)
            out.append(rec("V-F1", "opens_round", {"n": n, "a1_height": a1h, "a1_slot": a1s,
                                                   "parent_round": parent, "chain": chain},
                           {"opens": [1 if f else 0 for f in flags]}))
        elif kind == 3:
            sr = rd.fresh_genesis(n)
            chain, h, s = [], 1, 1
            for _ in range(2 * n):
                chain.append([h, s])
                h += 1
                s += 1 + (rng.below(3) if rng.chance(250) else 0) + (rng.below(3 * n) if rng.chance(15) else 0)
            sch = rd.Scheme(n, 1, sr)
            act = 1 + rng.below(chain[-1][0])
            eff = rd.activation_effective_height([tuple(c) for c in chain], sch, 0, act)
            out.append(rec("V-F1", "activation_effective", {"n": n, "chain": chain, "activation": act,
                                                            "fresh_genesis": True, "origin_round": sr.first_round,
                                                            "parent_round": 0},
                           {"effective_height": eff}))
        else:
            a = rng.below(5000)
            cur = a - 1 + rng.below(4)
            out.append(rec("V-F1", "attestation_valid", {"attested_round": a, "current_round": max(0, cur)},
                           {"valid": rd.attestation_valid(a, max(0, cur))},
                           "valid in the named round and the next"))
    return out


# ---------------------------------------------------------------------------------------------
# V-F2 header fields (the field offsets follow the block format draft)
# ---------------------------------------------------------------------------------------------

def _rand_header(rng: Rng, set_hash=True, **kw) -> Header:
    fields = dict(height=1 + rng.below(1 << 31), producer=rng.bytes(32), mhpf=0, mhp=0,
                  timestamp=rng.below(1 << 31), previous_block=rng.bytes(32),
                  number_of_transactions=rng.below(150), total_fee=rng.below(1 << 100),
                  reward=rng.below(1 << 64), payload_length=rng.below(1 << 20),
                  payload_root=rng.bytes(32), witness_root=rng.bytes(32), economics_hash=rng.bytes(32),
                  set_hash=rng.bytes(32) if set_hash else None)
    fields.update(kw)
    return Header(**fields)


def gen_f2_pre_lift() -> List[Dict]:
    """Rule 0 of section 5: before the fields are lifted MHPF, MHP and the set hash are all zero."""
    zero, one = bytes(32), bytes([0] * 31 + [1])
    out = []
    for mhpf, mhp, sh in ((0, 0, zero), (0, 0, None), (0, 0, one), (0, 0, bytes([1]) + bytes(31)),
                          (0, 0, bytes([0xff]) * 32), (1, 0, zero), (0, 1, zero), (1, 1, one),
                          (0xFFFFFFFF, 0, None), (0, 0xFFFFFFFF, None)):
        out.append(rec("V-F2", "fields_zero",
                       {"mhpf": mhpf, "mhp": mhp, "set_hash": None if sh is None else sh.hex()},
                       {"fields_zero": check_fields_zero(Header(height=1, producer=zero, mhpf=mhpf, mhp=mhp, set_hash=sh))},
                       "all three values must be zero before the lift; an absent set hash counts as zero"))
    return out


def gen_f2(count: int = 200) -> List[Dict]:
    rng = Rng(0xF2F2)
    out = []
    chain_id, genesis = 0x1CE00001, rng.bytes(32)
    for i in range(count):
        set_hash = (i % 4 != 3)
        h = _rand_header(rng, set_hash)
        height = h.height
        bounds = [0, 1, height - 1, height, height + 1, 0xFFFFFFFF, rng.below(1 << 32)]
        mhpf = bounds[i % len(bounds)]
        mhp = bounds[(i // 2) % len(bounds)]
        h = h.with_(mhpf=mhpf, mhp=mhp)
        raw = h.encode()
        out.append(rec("V-F2", "header_encode",
                       {"set_hash_in_header": set_hash, "fields": {
                           "height": h.height, "producer": h.producer.hex(), "mhpf": h.mhpf, "mhp": h.mhp,
                           "timestamp": h.timestamp, "previous_block": h.previous_block.hex(),
                           "number_of_transactions": h.number_of_transactions, "total_fee": str(h.total_fee),
                           "reward": str(h.reward), "payload_length": h.payload_length,
                           "payload_root": h.payload_root.hex(), "witness_root": h.witness_root.hex(),
                           "economics_hash": h.economics_hash.hex(),
                           "set_hash": h.set_hash.hex() if h.set_hash is not None else None}},
                       {"bytes": raw.hex(), "length": len(raw), "block_id": h.block_id().hex(),
                        "signing_message": h.signing_message(chain_id, genesis).hex(),
                        "rule1_mhpf_below_height": h.mhpf < h.height,
                        "fields_zero": check_fields_zero(h)},
                       "chain_id=%d genesis=%s" % (chain_id, genesis.hex())))
    # the validator set hash
    for i in range(10):
        seats = [(rng.bytes(32), rng.bytes(32)) for _ in range(53)]
        seq = rng.below(1000)
        out.append(rec("V-F2", "validator_set_hash",
                       {"chain_id": chain_id, "genesis_hash": genesis.hex(), "sequence": seq,
                        "seats": [[a.hex(), b.hex()] for a, b in seats]},
                       {"hash": rc.set_hash(chain_id, genesis, seq, seats).hex()},
                       "seats are sorted bytewise by validator before hashing; the input order here is random"))
    out += gen_f2_pre_lift()
    # decode refusals
    for k in range(20):
        h = _rand_header(rng, True).encode()
        bad = [h[:-1], h + b"\x00", bytes([2]) + h[1:], bytes([0]) + h[1:], h[:100], b""][k % 6]
        try:
            Header.decode(bad)
            res = "ok"
        except ValueError:
            res = "refused"
        out.append(rec("V-F2", "header_decode", {"bytes": bad.hex()}, {"result": res}))
    return out


def _validity_case(phase, height, producer, mhpf, mhp, set_hash, expected_mhp, expected_set_hash, chain,
                   reach=158, kept=True, note=""):
    res = vd.header_validity(phase=phase, height=height, mhpf=mhpf, mhp=mhp, set_hash=set_hash,
                             expected_mhp=expected_mhp, chain_latest_own=vd.latest_own_on_chain(chain, producer),
                             expected_set_hash=expected_set_hash, reach=reach, set_hash_kept=kept)
    return rec("V-F2", "header_validity",
               {"phase": phase, "reach": reach, "set_hash_kept": kept, "height": height, "producer": producer,
                "mhpf": mhpf, "mhp": mhp, "set_hash": None if set_hash is None else set_hash.hex(),
                "expected_mhp": expected_mhp,
                "expected_set_hash": None if expected_set_hash is None else expected_set_hash.hex(),
                "chain": [list(b) for b in chain]},
               {"invalid": res["invalid"], "counted_only": res["counted_only"],
                "chain_latest_own": vd.latest_own_on_chain(chain, producer)}, note)


def gen_f2_validity(random_count: int = 60) -> List[Dict]:
    """Validity rules 0 to 4 of section 5, with the boundary of each and the re-entry case of rule 3."""
    rng = Rng(0xF2F9)
    z, good, bad = bytes(32), bytes([7]) * 32, bytes([9]) * 32
    P = vd.PRE_LIFT, vd.SHADOW, vd.ENFORCED
    out = []
    c = _validity_case
    out.append(c(P[0], 50, 3, 0, 0, z, 0, good, [], note="rule 0: all zero is valid before the lift"))
    out.append(c(P[0], 50, 3, 0, 0, None, 0, None, [], kept=False, note="rule 0: an absent hash counts as zero"))
    out.append(c(P[0], 50, 3, 0, 0, good, 0, good, [], note="rule 0: a non-zero hash is invalid before the lift"))
    out.append(c(P[0], 50, 3, 1, 0, z, 0, good, [], note="rule 0: a non-zero MHPF"))
    out.append(c(P[0], 50, 3, 0, 1, z, 0, good, [], note="rule 0: a non-zero MHP"))
    out.append(c(P[1], 50, 3, 49, 20, good, 20, good, [(49, 3)], note="shadow: valid"))
    out.append(c(P[1], 50, 3, 50, 20, good, 20, good, [], note="rule 1: MHPF equal to the height"))
    out.append(c(P[1], 50, 3, 51, 20, good, 20, good, [], note="rule 1: MHPF above the height"))
    out.append(c(P[1], 50, 3, 49, 21, good, 20, good, [], note="rule 2 is counted, not enforced, in the shadow"))
    out.append(c(P[2], 50, 3, 49, 21, good, 20, good, [], note="rule 2 from enforcement"))
    out.append(c(P[2], 50, 3, 49, 19, good, 20, good, [], note="rule 2: lower than expected"))
    out.append(c(P[1], 50, 3, 0, 20, bad, 20, good, [], note="rule 4: wrong set hash in the shadow"))
    out.append(c(P[2], 50, 3, 49, 20, None, 20, good, [], note="rule 4: hash expected but absent"))
    out.append(c(P[2], 50, 3, 49, 20, None, 20, None, [(49, 3)], kept=False, note="rule 4 off: no hash kept"))
    # rule 3 boundaries: height 200, reach 158 -> blocks at 42 and above are within the reach
    out.append(c(P[2], 200, 3, 41, 0, good, 0, good, [(42, 3)], note="rule 3: latest block at height - reach, MHPF one below"))
    out.append(c(P[2], 200, 3, 42, 0, good, 0, good, [(42, 3)], note="rule 3: MHPF equal to the latest block"))
    out.append(c(P[2], 200, 3, 0, 0, good, 0, good, [(41, 3)], note="rule 3: latest block one below the reach is not counted"))
    out.append(c(P[2], 100, 3, 0, 0, good, 0, good, [(1, 3)], note="rule 3: the reach saturates at 0"))
    out.append(c(P[1], 200, 3, 0, 0, good, 0, good, [(150, 3)], note="rule 3 is not applied in the shadow"))
    out.append(c(P[2], 200, 3, 0, 0, good, 0, good, [(150, 4)], note="rule 3: another validator's block does not count"))
    out.append(c(P[2], 200, 3, 150, 0, good, 0, good, [(100, 3), (150, 3), (170, 4)], note="rule 3: the latest block of the validator"))
    # re-entry: validator 5 produced at 10 and 60, left the seated set and returned; the tally's own
    # record for it restarted at 0, but the chain still holds the blocks and the rule reads the chain
    reentry = [(10, 5), (11, 1), (60, 5), (61, 2), (62, 1)]
    out.append(c(P[2], 90, 5, 0, 0, good, 0, good, reentry, note="rule 3 re-entry: MHPF 0 after a block at 60 on the chain"))
    out.append(c(P[2], 90, 5, 10, 0, good, 0, good, reentry, note="rule 3 re-entry: MHPF 10 is below the block at 60"))
    out.append(c(P[2], 90, 5, 60, 0, good, 0, good, reentry, note="rule 3 re-entry: MHPF 60 is valid"))
    for _ in range(random_count):
        phase = P[rng.below(3)]
        height = 1 + rng.below(400)
        chain = sorted({(1 + rng.below(max(1, height - 1)), rng.below(6)) for _ in range(rng.below(30))})
        seen = set()
        chain = [b for b in chain if b[0] < height and not (b[0] in seen or seen.add(b[0]))]
        producer = rng.below(6)
        mhpf = rng.below(height + 2)
        exp_m = rng.below(height)
        mhp = exp_m if rng.chance(700) else rng.below(height + 1)
        sh = good if rng.chance(700) else bad
        out.append(c(phase, height, producer, mhpf if phase != P[0] else (0 if rng.chance(700) else mhpf),
                     mhp if phase != P[0] else (0 if rng.chance(700) else mhp), sh if phase != P[0] or rng.chance(500) else z,
                     exp_m, good, chain, note="random"))
    return out


def gen_f2_set_hash_trace() -> List[Dict]:
    """The sequence in the set hash is 0 until enforcement, whatever the membership does in the shadow."""
    rng = Rng(0xF2FA)
    chain_id, genesis = 0x1CE00001, rng.bytes(32)
    seats = [(rng.bytes(32), rng.bytes(32)) for _ in range(57)]
    out = []
    base = seats[:53]
    for variant in range(3):
        sets = [base, base[:52] + [seats[53]], base[:51] + [seats[54], seats[53]]]
        steps = [(vd.SHADOW, 0, 0), (vd.SHADOW, 0, 1), (vd.SHADOW, 0, 2), (vd.ENFORCED, 0, 2), (vd.ENFORCED, 1, 0),
                 (vd.ENFORCED, 2, 1)]
        if variant == 1:
            steps = [(vd.PRE_LIFT, 0, 0), (vd.SHADOW, 0, 2), (vd.ENFORCED, 0, 2)]
        if variant == 2:
            steps = [(vd.SHADOW, 3, 1), (vd.ENFORCED, 7, 1)]      # a shadow-period value of the gated count is ignored
        hashes, seqs = [], []
        for phase, gated, si in steps:
            seqs.append(vd.hash_sequence(phase, gated))
            hashes.append(vd.header_set_hash(chain_id, genesis, phase, gated, sets[si]).hex())
        out.append(rec("V-F2", "set_hash_trace",
                       {"chain_id": chain_id, "genesis_hash": genesis.hex(),
                        "steps": [{"phase": ph, "gated_sequence": g, "seats": [[a.hex(), b.hex()] for a, b in sets[si]]}
                                  for ph, g, si in steps]},
                       {"sequences": seqs, "hashes": hashes},
                       "the sequence is 0 until enforcement; the hash of an unchanged set is the same just before and "
                       "just after enforcement"))
    return out


# ---------------------------------------------------------------------------------------------
# V-F3 tallies (and fork choice)
# ---------------------------------------------------------------------------------------------

def _profile(rng: Rng, i: int) -> Dict:
    prof = {"rounds": 2 + rng.below(7)}
    k = i % 10
    if k == 1:
        prof["offline"] = 1 + rng.below(17)
    elif k == 2:
        prof["offline"] = 17
    elif k == 3:
        prof["offline"] = 18 + rng.below(3)
    elif k == 4:
        prof["miss"] = 20 + rng.below(100)
    elif k == 5:
        prof["switch"] = 100 + rng.below(300)
        prof["byz"] = rng.below(8)
    elif k == 6:
        prof["stalls"] = [[1, 1 + 3 + rng.below(3), 18 + rng.below(3)]]
        prof["rounds"] = 8 + rng.below(3)
    elif k == 7:
        prof["byz"] = 1 + rng.below(16)
        prof["miss"] = rng.below(60)
    elif k == 8:
        prof["lowball"] = 50 + rng.below(150)
        prof["byz"] = rng.below(5)
        prof["bad_mhp"] = 30
    elif k == 9:
        prof["stalls"] = [[0, 2, 18], [4, 5, 17]]
        prof["rounds"] = 8
        prof["switch"] = 200
    return prof


def gen_f3(count: int = 500) -> List[Dict]:
    rng = Rng(0xF3F3)
    out = []
    p = ICEROOT
    for i in range(count):
        prof = _profile(rng, i)
        seed = rng.u64()
        headers = chains.gen_headers(Rng(seed), p, prof)
        m = len(headers)
        reverts = []
        for _ in range(3):
            if m > 5:
                at = 5 + rng.below(m - 5)
                reverts.append([at, 1 + rng.below(min(at, 40))])
        dig = set(range(-1, m, 16)) | {m - 1}
        for at, k in reverts:
            dig |= {at, at - k}
        wins = {m - 1, m // 2}
        r = chains.replay(p, headers, digest_at=dig, window_at=wins)
        out.append(rec("V-F3", "tally",
                       {"params": frozen_pdict(p), "anchor": 0, "members": list(range(p.seats)),
                        "profile": prof, "seed": seed,
                        "headers": [[a, b, c] for a, b, c in headers], "reverts": reverts},
                       {"finalized": r["finalized"], "expected": r["expected"],
                        "mhp_invalid": r["mhp_invalid"], "digests": r["digests"],
                        "windows": r["windows"],
                        "revert_digests": chains.revert_run(p, headers, reverts)},
                       "header = [producer, max_height_previously_forged, max_height_prevoted]; "
                       "heights run from anchor+1; each revert plan [at, k] applies headers 0..at, reverts the "
                       "last k, then applies them again: revert_digests lists [at, k, digest after the revert "
                       "(equals digests[at-k]), digest after the reapply (equals digests[at])]"))
    return out


def gen_f3_small(count: int = 60) -> List[Dict]:
    """Small instances that the models also cover: n in 4, 7, 10 with reach 3n-1."""
    rng = Rng(0xF3F4)
    out = []
    for i in range(count):
        n = (4, 7, 10)[i % 3]
        p = scaled(n)
        prof = {"rounds": 3 + rng.below(8), "miss": rng.below(200), "offline": rng.below(n - p.threshold + 1),
                "switch": rng.below(400), "byz": rng.below(3)}
        seed = rng.u64()
        headers = chains.gen_headers(Rng(seed), p, prof)
        r = chains.replay(p, headers, digest_at={-1, len(headers) - 1})
        out.append(rec("V-F3", "tally", {"params": frozen_pdict(p), "anchor": 0, "members": list(range(n)),
                                         "profile": prof, "seed": seed,
                                         "headers": [list(h) for h in headers], "reverts": []},
                       {"finalized": r["finalized"], "expected": r["expected"],
                        "mhp_invalid": r["mhp_invalid"], "digests": r["digests"], "windows": {},
                        "revert_digests": []},
                       "scaled instance: threshold floor(2n/3)+1, reach 3n-1"))
    return out


def gen_f3_best_case() -> List[Dict]:
    out = []
    for n in (4, 7, 10, 53, 101):
        p = scaled(n)
        t = p.threshold
        hdr = [(i % n, 0, 0) for i in range(5 * n)]
        # an honest rotation: each validator forges once per round, mhpf = its previous height
        last, hs = {}, []
        for h in range(1, 5 * n + 1):
            v = (h - 1) % n
            hs.append((v, last.get(v, 0), 0))
            last[v] = h
        r = chains.replay(p, hs)
        first = next(i + 1 for i, f in enumerate(r["finalized"]) if f >= 1)
        out.append(rec("V-F3", "best_case", {"seats": n, "threshold": t},
                       {"first_block_final_at_height": first, "lag": first - 1,
                        "expected_lag": 2 * t - 1},
                       "an honest rotation; block 1 is final 2T-1 blocks later"))
    return out


def gen_f3_forkchoice(count: int = 120) -> List[Dict]:
    rng = Rng(0xF3FC)
    out = []
    for _ in range(count):
        def view():
            return fc.TipView(rng.below(4), rng.below(4), rng.chance(500), not rng.chance(100))
        a, b = view(), view()
        out.append(rec("V-F3", "fork_choice",
                       {"current": a.__dict__, "candidate": b.__dict__},
                       {"verdict": fc.prefer(a, b)}))
    for tip_pair in (True, False):
        for child in (True, False):
            for th_ in (5, 10):
                out.append(rec("V-F3", "demotion", {"tip_is_one_of_pair": tip_pair, "tip_has_child": child,
                                                    "tip_height": 8, "finalized_height": th_},
                               {"action": fc.demotion(tip_pair, child, 8, th_)}))
    return out


def gen_f3_bounds() -> List[Dict]:
    """Boundaries of the tally rules: the own-prevote floor walk, u32 limits, refused headers and the
    demotion at the finalized height."""
    out = []
    walk = [
        ([[90, 80], [100, 90]], 100, 50, 0, "section 6.7 example 2: the walk goes 100, 90, 80"),
        ([[90, 80]], 100, 50, 0, "block 100 is not in the list: the floor is 101"),
        ([[90, 80], [100, 90]], 100, 90, 0, "the walk stops at the finalized height 90"),
        ([[90, 80], [100, 90]], 100, 50, 95, "the walk stops at the reach floor 95"),
        ([[100, 95], [95, 90], [90, 0]], 100, 0, 95, "the walk continues at n equal to the reach floor"),
        ([[100, 95], [95, 90], [90, 0]], 100, 0, 96, "the walk stops one below the reach floor"),
        ([[100, 95], [95, 90]], 100, 95, 0, "the walk stops at n equal to the finalized height"),
        ([[100, 95], [95, 90]], 100, 94, 0, "the walk continues at n one above the finalized height"),
        ([[100, 95], [95, 90], [90, 0]], 100, 89, 0, "the walk reaches the first block of the validator"),
        ([[100, 95]], 0, 0, 0, "MHPF 0: the floor is 1"),
        ([[100, 95]], 40, 50, 0, "MHPF below the finalized height"),
        ([[100, 95]], 40, 0, 60, "MHPF below the reach floor"),
    ]
    for own, mhpf, fin, lo, note in walk:
        out.append(rec("V-F3", "precommit_floor",
                       {"own_blocks": own, "mhpf": mhpf, "finalized": fin, "lo_reach": lo},
                       {"floor": precommit_floor([tuple(b) for b in own], mhpf, fin, lo)}, note))
    sp = scaled(4)
    top = U32_MAX
    cases = [
        (0, [[0, 0]], "one header on a fresh anchor"),
        (0, [[0, 1]], "MHPF equal to the height is refused"),
        (0, [[0, 0], [1, 2]], "second header: MHPF equal to its height is refused"),
        (0, [[0, 0], [1, 1]], "second header: MHPF one below its height is valid"),
        (0, [[0, -1]], "a negative MHPF is refused"),
        (0, [[9, 0]], "an unseated producer is refused"),
        (top - 4, [[0, 0], [1, 0], [2, 0], [3, 0]], "heights up to the u32 maximum are accepted"),
        (top - 4, [[0, 0], [1, 0], [2, 0], [3, 0], [0, 0]], "a height above the u32 maximum is refused"),
        (top - 1, [[0, 0]], "the last height"),
        (top - 1, [[0, 0], [1, 0]], "one past the last height"),
        (top, [[0, 0]], "an anchor at the u32 maximum leaves no height above it"),
        (top + 1, [[0, 0]], "an anchor above the u32 maximum"),
        (top - 3, [[0, top - 4], [1, top - 3]], "MHPF below the anchor, near the maximum, is valid"),
    ]
    for anchor, hs, note in cases:
        applied, result, digest, tip, fin = 0, "ok", None, None, None
        try:
            t = Tally.anchored(sp, anchor, range(4))
            for v, m in hs:
                t.apply(t.tip + 1, v, m)
                applied += 1
            digest, tip, fin = t.digest()[:8].hex(), t.tip, t.finalized
        except TallyOverflow:
            result = "overflow"
        except TallyError:
            result = "refused"
        out.append(rec("V-F3", "apply_bounds",
                       {"params": frozen_pdict(sp), "anchor": anchor, "members": [0, 1, 2, 3], "headers": hs},
                       {"result": result, "applied": applied, "tip": tip, "finalized": fin, "digest": digest}, note))
    for cm in (1,):
        for ch_ in (1, 2, 3):
            for ph in (1, 2, 3):
                for cs in (False, True):
                    for ps in (False, True):
                        a = fc.TipView(cm, ch_, ps, True)
                        b = fc.TipView(cm, ph, cs, True)
                        out.append(rec("V-F3", "fork_choice", {"current": a.__dict__, "candidate": b.__dict__},
                                       {"verdict": fc.prefer(a, b)},
                                       "equal prevoted heights: the greater height wins, the slot flag only decides a full tie"))
    for tip_h in (7, 8, 9):
        for pair, child in ((True, False), (True, True), (False, False)):
            out.append(rec("V-F3", "demotion", {"tip_is_one_of_pair": pair, "tip_has_child": child,
                                                "tip_height": tip_h, "finalized_height": 8},
                           {"action": fc.demotion(pair, child, tip_h, 8)},
                           "tip below, at and above the finalized height 8"))
    return out


# ---------------------------------------------------------------------------------------------
# V-F4 evidence and the forger's rules
# ---------------------------------------------------------------------------------------------

def _pair(rng: Rng, kind: int, set_hash: bool):
    prod = rng.bytes(32)
    base = dict(producer=prod)
    def hdr(**kw):
        d = dict(base)
        d.update(kw)
        return _rand_header(rng, set_hash, **d)
    h = 100 + rng.below(1000)
    if kind == 0:      # double forge, same fields, other payload
        a = hdr(height=h, mhpf=h - 7, mhp=h - 60)
        b = a.with_(payload_root=rng.bytes(32))
    elif kind == 1:    # double forge at one height, other mhpf
        a = hdr(height=h, mhpf=h - 7, mhp=h - 60)
        b = hdr(height=h, mhpf=h - 20, mhp=h - 60)
    elif kind == 2:    # honest sequence
        a = hdr(height=h, mhpf=h - 53, mhp=h - 80)
        b = hdr(height=h + 53, mhpf=h, mhp=h - 80 + rng.below(40))
    elif kind == 3:    # overlapping votes: second claims a previous height below the first's height
        a = hdr(height=h, mhpf=h - 53, mhp=h - 80)
        b = hdr(height=h + 10, mhpf=h - 20, mhp=h - 80)
    elif kind == 4:    # prevoted height decreased
        a = hdr(height=h, mhpf=h - 53, mhp=h - 20)
        b = hdr(height=h + 53, mhpf=h, mhp=h - 40)
    elif kind == 5:    # different producers
        a = hdr(height=h, mhpf=h - 7, mhp=h - 60)
        b = _rand_header(rng, set_hash, height=h, mhpf=h - 7, mhp=h - 60)
    elif kind == 6:    # equal headers, equal ids
        a = hdr(height=h, mhpf=h - 7, mhp=h - 60)
        b = a
    elif kind == 7:    # near miss: next block exactly after, same mhp
        a = hdr(height=h, mhpf=h - 53, mhp=h - 80)
        b = hdr(height=h + 1, mhpf=h, mhp=h - 80)
    elif kind == 8:    # equal mhp, second lower height with larger mhpf
        a = hdr(height=h, mhpf=h - 53, mhp=h - 80)
        b = hdr(height=h - 5, mhpf=h - 40, mhp=h - 80)
    else:              # zero fields on both, different heights (a shadow-period pair)
        a = hdr(height=h, mhpf=0, mhp=0)
        b = hdr(height=h + 1, mhpf=0, mhp=0)
    return a, b


def gen_f4(count: int = 300) -> List[Dict]:
    rng = Rng(0xF4F4)
    out = []
    for i in range(count):
        set_hash = (i % 5 != 4)
        a, b = _pair(rng, i % 10, set_hash)
        kind = ev.contradicting(ev.hv_of(a), ev.hv_of(b))
        out.append(rec("V-F4", "contradicting", {"a": a.encode().hex(), "b": b.encode().hex()},
                       {"kind": kind, "symmetric": ev.contradicting(ev.hv_of(b), ev.hv_of(a)) == kind},
                       "case %d" % (i % 10)))
    # evidence objects: encode, decode, refusals
    for i in range(15):
        set_hash = (i % 5 != 4)
        hl = 249 if set_hash else 217
        a, b = _pair(rng, [0, 1, 3, 4, 2][i % 5], set_hash)
        wa, wb = rng.bytes(WITNESS_LEN), rng.bytes(WITNESS_LEN)
        try:
            body = ev.encode(a.encode(), wa, b.encode(), wb)
        except ev.EvidenceError:
            continue
        chain_id, genesis = 0x1CE00001, bytes([i]) * 32
        try:
            structure = ev.verify_structure(ev.decode(body, hl), 2)
        except ev.EvidenceError as e:
            structure = "refused: " + str(e)
        entry = {"header_len": hl, "bytes": body.hex(), "chain_id": chain_id, "genesis_hash": genesis.hex()}
        out.append(rec("V-F4", "evidence_decode", entry,
                       {"result": "ok", "length": len(body), "id": ev.evidence_id(chain_id, genesis, body).hex(),
                        "structure": structure},
                       "canonical object; signatures are opaque here"))
        first_len = 3 + hl + WITNESS_LEN
        half1, half2 = body[1:first_len], body[first_len:]
        mutants = {"swapped": bytes([1]) + half2 + half1, "trailing": body + b"\x00", "short": body[:-1],
                   "kind": b"\x02" + body[1:], "len_field": body[:1] + (hl + 1).to_bytes(2, "little") + body[3:]}
        for name, m in (mutants.items() if i < 5 else ()):
            try:
                ev.decode(m, hl)
                res = "ok"
            except ev.EvidenceError:
                res = "refused"
            out.append(rec("V-F4", "evidence_decode", {"header_len": hl, "bytes": m.hex(),
                                                       "chain_id": chain_id, "genesis_hash": genesis.hex()},
                           {"result": res}, "mutation " + name))
    # first evidence height refusal
    a, b = _pair(rng, 0, True)
    body = ev.encode(a.encode(), rng.bytes(WITNESS_LEN), b.encode(), rng.bytes(WITNESS_LEN))
    for first in (2, a.height, a.height + 1):
        try:
            res = ev.verify_structure(ev.decode(body), first)
        except ev.EvidenceError as e:
            res = "refused: " + str(e)
        out.append(rec("V-F4", "evidence_structure", {"bytes": body.hex(), "first_evidence_height": first},
                       {"result": res}))
    # the forger's record rule
    for i in range(80):
        prod = rng.bytes(32)
        rec_h = rng.below(2000)
        have = rng.chance(900)
        r_ = rc.SigningRecord(rec_h, max(0, rec_h - 1 - rng.below(60)), rng.below(max(1, rec_h)), rng.bytes(32), prod) if have else None
        own = rng.below(2000)
        height = 1 + max(rec_h, own) + rng.below(5) - rng.below(3)
        height = max(1, height)
        view = rng.below(max(1, height))
        d = rc.forge_decision(r_, own, height, view, prod)
        out.append(rec("V-F4", "forge_decision",
                       {"record": None if r_ is None else {"height": r_.height, "mhpf": r_.mhpf, "mhp": r_.mhp,
                                                           "block_id": r_.block_id.hex()},
                        "own_latest": own, "height": height, "view_mhp": view},
                       {"decision": d[0], "detail": d[1] if d[0] == "skip" else list(d[1])}))
    # Records that a confirmation rewrote: the bound `maxHeightPreviouslyForged` is above the
    # block's height, and `prev` reads it. The rows that follow take no random numbers.
    confirmed = ("a confirmed record: prev reads the bound above the block's height",
                 rc.SigningRecord(10, 40, 5, bytes([0xC0]) * 32, bytes(32)))
    plain = ("an unconfirmed record with the same block and prevoted height",
             rc.SigningRecord(10, 9, 5, bytes([0xC1]) * 32, bytes(32)))
    for note, r_, own, height, view in (
            (confirmed[0], confirmed[1], 12, 13, 4), (confirmed[0], confirmed[1], 12, 13, 5),
            (confirmed[0], confirmed[1], 12, 13, 6), (confirmed[0], confirmed[1], 12, 40, 5),
            (confirmed[0], confirmed[1], 12, 41, 5), (confirmed[0], confirmed[1], 12, 41, 6),
            (confirmed[0], confirmed[1], 60, 100, 7), (confirmed[0], confirmed[1], 90, 91, 5),
            (plain[0], plain[1], 12, 13, 4), (plain[0], plain[1], 12, 13, 5),
            (plain[0], plain[1], 12, 13, 6)):
        d = rc.forge_decision(r_, own, height, view, bytes(32))
        out.append(rec("V-F4", "forge_decision",
                       {"record": {"height": r_.height, "mhpf": r_.mhpf, "mhp": r_.mhp,
                                   "block_id": r_.block_id.hex()},
                        "own_latest": own, "height": height, "view_mhp": view},
                       {"decision": d[0], "detail": d[1] if d[0] == "skip" else list(d[1])}, note))
    return out


# ---------------------------------------------------------------------------------------------
# V-F5 set changes, penalties, stall
# ---------------------------------------------------------------------------------------------

def gen_f5_worlds(count: int = 200) -> List[Dict]:
    rng = Rng(0xF5F5)
    out = []
    for i in range(count):
        cadence = (1, 2, 1, 3)[i % 4]
        p = Params(election_check_rounds=cadence, jail_election_checks=1 + rng.below(3),
                   withheld_rounds=1 + rng.below(5))
        reg = 56 + rng.below(12)
        ranking = rng.shuffle(list(range(reg)))
        rounds = []
        nr = 8 + rng.below(8)
        for r in range(nr):
            ev_ = {}
            if rng.chance(300):
                ev_["ranking"] = rng.shuffle(list(range(reg))) if rng.chance(300) else None
                if ev_["ranking"] is None:
                    # move a few validators
                    rk = list(ranking)
                    for _ in range(1 + rng.below(3)):
                        a, b = rng.below(reg), rng.below(reg)
                        rk[a], rk[b] = rk[b], rk[a]
                    ev_["ranking"] = rk
                ranking = ev_["ranking"]
            if rng.chance(150):
                ev_["jail"] = [ranking[rng.below(53)]]
            if rng.chance(120):
                ev_["resign"] = [ranking[rng.below(53)]]
            if rng.chance(100):
                ev_["revoke"] = [ranking[rng.below(reg)]]
            if rng.chance(400):
                ev_["offline"] = rng.sample(list(range(reg)), rng.below(17))
            rounds.append(ev_)
        init = rng.shuffle(list(range(reg)))
        # rewrite ranking events relative to init (the first event applies from its round)
        res = worlds.run_world(p, init, rounds)
        out.append(rec("V-F5", "set_world",
                       {"params": pdict(p), "initial_ranking": init, "rounds": rounds},
                       {"log": res["log"], "rounds": res["rounds"], "one_seat": res["one_seat"],
                        "final_seated": res["final_seated"], "digest": res["digest"]},
                       "production order: seated ascending, rotated left by round mod seats"))
    return out


def gen_f5_empty_rounds() -> List[Dict]:
    """Worlds with rounds in which nobody produces: no opening block, so no due effect and no check."""
    out = []
    for cadence in (1, 2):
        p = scaled(4, election_check_rounds=cadence, jail_election_checks=2, withheld_rounds=3)
        init = [0, 1, 2, 3, 4, 5]
        base = [{} for _ in range(16)]
        base[0]["ranking"] = [4, 1, 2, 3, 0, 5]
        base[7]["ranking"] = [4, 5, 2, 3, 0, 1]
        plain = worlds.run_world(p, init, base)
        effects = [e[1] for e in plain["log"] if e[0] == "effect"]
        checks = [e[1] for e in plain["log"] if e[0] == "election"]
        # world round 0 is the round the genesis block opens: it has no check, the first check is later
        plans = [("empty first check round", [checks[0]]), ("empty second round", [1]),
                 ("empty first three", [0, 1, 2])]
        if effects:
            plans += [("empty effect round", [effects[0]]),
                      ("empty effect round and the next", [effects[0], effects[0] + 1]),
                      ("empty round before the effect", [effects[0] - 1])]
        if len(checks) > 1:
            plans.append(("empty second check round", [checks[1]]))
        for name, empties in plans:
            rounds = [dict(ev) for ev in base]
            for e in empties:
                rounds[e]["offline"] = list(range(6))
            res = worlds.run_world(p, init, rounds)
            out.append(rec("V-F5", "set_world",
                           {"params": pdict(p), "initial_ranking": init, "rounds": rounds},
                           {"log": res["log"], "rounds": res["rounds"], "one_seat": res["one_seat"],
                            "final_seated": res["final_seated"], "digest": res["digest"]},
                           "%s (cadence %d); production order: seated ascending, rotated left by round mod seats"
                           % (name, cadence)))
    # a stall: nothing finalizes for four rounds, so the gate holds back the second replacement
    p = scaled(4, election_check_rounds=1)
    init = [0, 1, 2, 3, 4, 5]
    rounds = [{"ranking": [4, 5, 2, 3, 0, 1], "offline": [2, 3]}] + [{"offline": [2, 3]} for _ in range(3)]
    rounds += [{} for _ in range(8)]
    res = worlds.run_world(p, init, rounds)
    out.append(rec("V-F5", "set_world", {"params": pdict(p), "initial_ranking": init, "rounds": rounds},
                   {"log": res["log"], "rounds": res["rounds"], "one_seat": res["one_seat"],
                    "final_seated": res["final_seated"], "digest": res["digest"]},
                   "a stall of four rounds: no effect before the election block is final; production order: seated "
                   "ascending, rotated left by round mod seats"))
    return out


def gen_f5_atoms(count: int = 200) -> List[Dict]:
    rng = Rng(0xF5F6)
    out = []
    p = ICEROOT
    for i in range(count):
        k = i % 6
        if k == 0:
            reg = 55 + rng.below(20)
            ranking = rng.shuffle(list(range(reg)))
            seated = rng.sample(list(range(reg)), 53)
            jailed = rng.sample(seated, rng.below(3)) if rng.chance(400) else []
            resigned = rng.sample(list(range(reg)), rng.below(4))
            eligible = [v for v in range(reg) if v not in jailed and v not in resigned]
            pend = None
            rnd = 24 * rng.below(5) + (0 if rng.chance(900) else 1)
            res = sc.election_check(rnd, p, ranking, seated, jailed, eligible, pend)
            out.append(rec("V-F5", "election_check",
                           {"round": rnd, "ranking": ranking, "seated": sorted(seated), "jailed": jailed,
                            "eligible": eligible, "pending": False, "params": pdict(p)},
                           {"change": None if res is None else list(res)}))
        elif k == 1:
            pe = sc.Pending(rng.below(1000), 1, 2)
            fin = rng.below(1100)
            at = rng.chance(500)
            out.append(rec("V-F5", "takes_effect", {"election_height": pe.election_height,
                                                    "finalized_at_parent": fin, "at_round_start": at},
                           {"effect": sc.takes_effect(pe, fin, at)}))
        elif k == 2:
            q = Params(election_check_rounds=(1, 2, 24)[rng.below(3)], jail_election_checks=1 + rng.below(30),
                       withheld_rounds=1 + rng.below(600))
            r = rng.below(2000)
            je, wu = sc.jail_end_round(r, q), sc.withheld_until_round(r, q)
            probe = r + rng.below(1300)
            out.append(rec("V-F5", "penalty_rounds",
                           {"params": pdict(q), "evidence_round": r, "probe_round": probe, "pair_recorded": False},
                           {"jail_end": je, "withheld_until": wu,
                            "admissible": sc.evidence_admissible(probe, je, wu, False)}))
        elif k == 3:
            rs = rng.below(100)
            lvl = st.level(rs, p)
            out.append(rec("V-F5", "stall_level", {"rounds_since_progress": rs, "params": pdict(p)}, {"level": lvl}))
        elif k == 4:
            kinds_all = sorted(st.PAUSE_ALLOWED) + ["transfer", "vote", "asset_create", "name_claim"]
            ks = rng.sample(kinds_all, 1 + rng.below(4))
            rs = (0, 3, 4, 23, 24, 25, 90)[rng.below(7)]
            out.append(rec("V-F5", "pause_filter", {"kinds": ks, "rounds_since_progress": rs, "params": pdict(p)},
                           {"valid": st.block_allowed(ks, rs, p)}))
        else:
            reward = rng.below(10 ** 12)
            dons = []
            left = reward
            for _ in range(rng.below(4)):
                d = rng.below(left // 5 + 1)
                dons.append(d)
                left -= d
            burned, paid = sc.withheld_split(reward, dons)
            out.append(rec("V-F5", "withheld_split", {"reward": str(reward), "donations": [str(d) for d in dons]},
                           {"burned_share": str(burned), "donations_paid": str(paid)}))
    return out


def gen_f5_sc3() -> List[Dict]:
    """The leaving seat when a seated validator is not eligible: a jailed one leaves first (the lowest-ranked of
    them), else the ineligible one that is last in the full ranking, and the lowest-ranked eligible one only
    when none is left."""
    out = []
    p = ICEROOT
    low = list(range(50)) + [53, 54, 55]        # three eligible seated validators far down the ranking
    cases = [
        ("a resigned seated validator with many votes leaves before the lowest-ranked", 24, list(range(56)), low, [], [1], False),
        ("two resigned: the lower of them in the ranking leaves first", 24, list(range(56)), low, [], [3, 7], False),
        ("the other resigned one leaves at the next check", 24, list(range(56)),
         [v for v in low if v != 7] + [50], [], [3, 7], False),
        ("a jailed and a resigned validator, the resigned one lower in the ranking: the jailed one leaves first", 24, list(range(56)), low, [10], [20], False),
        ("a jailed and a resigned validator, the jailed one lower in the ranking: the jailed one leaves first", 24, list(range(56)), low, [30], [20], False),
        ("nobody is ineligible: the lowest-ranked leaves", 24, list(range(56)), low, [], [], False),
        ("nobody is ineligible and nobody is outside the top: no change", 24, list(range(56)), list(range(53)), [], [], False),
        ("a resigned seated validator and nobody eligible to enter: no change", 24, list(range(53)), list(range(53)), [], [4], False),
        ("a resigned seated validator and the only other registered one resigned too: no change", 24,
         list(range(54)), list(range(53)), [], [2, 53], False),
        ("an ineligible seated validator outside the ranking is the last: it leaves", 24, list(range(56)),
         list(range(52)) + [99], [], [], False),
        ("a change is pending: none recorded", 24, list(range(56)), low, [], [1], True),
        ("not a check round: none recorded", 23, list(range(56)), low, [], [1], False),
    ]
    for note, rnd, ranking, seated, jailed, resigned, pending in cases:
        eligible = [v for v in ranking if v not in jailed and v not in resigned]
        res = sc.election_check(rnd, p, ranking, seated, [v for v in jailed if v in seated], eligible,
                                sc.Pending(1, 2, 3) if pending else None)
        out.append(rec("V-F5", "election_check",
                       {"round": rnd, "ranking": ranking, "seated": sorted(seated),
                        "jailed": [v for v in jailed if v in seated], "eligible": eligible, "pending": pending,
                        "params": pdict(p)},
                       {"change": None if res is None else list(res)}, note))
    sp = scaled(4, election_check_rounds=1)
    init = [0, 1, 2, 3, 4, 5]
    worlds_ = [
        ("a seated validator with the most votes resigns while two others sink: it leaves first", [{}] + [
            {"resign": [1], "ranking": [1, 0, 4, 5, 2, 3]}] + [{} for _ in range(8)]),
        ("two seated validators resign: one leaves at each of two checks", [{}] + [
            {"resign": [1, 2], "ranking": [1, 2, 0, 4, 5, 3]}] + [{} for _ in range(12)]),
        ("a resignation, then a revoke before the check that would remove it", [{}] + [
            {"resign": [1], "revoke": [1], "ranking": [1, 0, 4, 5, 2, 3]}] + [{} for _ in range(8)]),
        ("a resigned and a jailed seated validator together", [{}] + [
            {"resign": [0], "jail": [3], "ranking": [0, 4, 5, 1, 2, 3]}] + [{} for _ in range(12)]),
    ]
    for note, rounds in worlds_:
        res = worlds.run_world(sp, init, rounds)
        out.append(rec("V-F5", "set_world", {"params": pdict(sp), "initial_ranking": init, "rounds": rounds},
                       {"log": res["log"], "rounds": res["rounds"], "one_seat": res["one_seat"],
                        "final_seated": res["final_seated"], "digest": res["digest"]},
                       "%s; production order: seated ascending, rotated left by round mod seats" % note))
    return out


def gen_f5_genesis() -> List[Dict]:
    """No election check runs in the round the genesis block opens: world round 0 is round 1 of the block
    format. A change that is due from the start is recorded at the first later round whose number is a
    multiple of the cadence (round 2 at 1 and 2, round 3 at 3, round 24 at 24); evidence in the genesis round
    is evidence in round 1."""
    out = []
    init = [0, 1, 2, 3, 4, 5]
    note = "production order: seated ascending, rotated left by round mod seats"

    def world(p, rounds, text):
        res = worlds.run_world(p, init, rounds)
        out.append(rec("V-F5", "set_world", {"params": pdict(p), "initial_ranking": init, "rounds": rounds},
                       {"log": res["log"], "rounds": res["rounds"], "one_seat": res["one_seat"],
                        "final_seated": res["final_seated"], "digest": res["digest"]},
                       "%s; %s" % (text, note)))

    for cadence, first in ((1, 1), (2, 1), (3, 2)):
        world(scaled(4, election_check_rounds=cadence, jail_election_checks=2, withheld_rounds=3),
              [{"ranking": [4, 1, 2, 3, 0, 5]}] + [{} for _ in range(8)],
              "a change is due from the genesis round; the first check is in world round %d (cadence %d)" % (first, cadence))
    world(scaled(4, election_check_rounds=24, jail_election_checks=2, withheld_rounds=3),
          [{"ranking": [4, 1, 2, 3, 0, 5]}] + [{} for _ in range(30)],
          "a change is due from the genesis round; the first check is in world round 23, round 24 (cadence 24)")
    jr = [{"jail": [1]}] + [{} for _ in range(45)] + [{"jail": [1]}, {"jail": [1]}] + [{} for _ in range(2)]
    world(scaled(4, election_check_rounds=24, jail_election_checks=1, withheld_rounds=3), jr,
          "evidence in the genesis round (round 1) at cadence 24: jail until round 48, so evidence is refused in "
          "world round 46 and accepted in world round 47 (cadence 24)")
    return out


def gen_f5_jailed_first() -> List[Dict]:
    """A jailed seated validator leaves first (the lowest-ranked of them), then a seated validator that is not
    eligible for another reason (the last of them in the ranking), then the lowest-ranked one; a jailed
    validator with nobody to enter records nothing and nobody leaves in its place."""
    out = []
    p = ICEROOT
    low = list(range(50)) + [55, 56, 57]
    cases = [
        ("a jailed seated validator at a high rank leaves before a resigned one at a low rank", list(range(60)), low, [3], [57]),
        ("a jailed seated validator at a low rank leaves before a resigned one at a high rank", list(range(60)), low, [57], [3]),
        ("two jailed seated validators and a resigned one: the lowest-ranked jailed one leaves", list(range(60)), low, [3, 20], [57]),
        ("two jailed seated validators and a resigned one at a middle rank: the lowest-ranked jailed one leaves",
         list(range(60)), low, [3, 20], [30]),
        ("no jailed validator, two resigned: the lower of them leaves", list(range(60)), low, [], [3, 7]),
        ("a jailed seated validator and nobody eligible to enter: no change", list(range(53)), list(range(53)), [4], []),
        ("a jailed and a resigned seated validator and nobody eligible to enter: no change", list(range(53)),
         list(range(53)), [4], [9]),
        ("a jailed seated validator and the only validator outside the set resigned: no change", list(range(54)),
         list(range(53)), [4], [53]),
    ]
    for note, ranking, seated, jailed, resigned in cases:
        eligible = [v for v in ranking if v not in jailed and v not in resigned]
        res = sc.election_check(24, p, ranking, seated, [v for v in jailed if v in seated], eligible, None)
        out.append(rec("V-F5", "election_check",
                       {"round": 24, "ranking": ranking, "seated": sorted(seated),
                        "jailed": [v for v in jailed if v in seated], "eligible": eligible, "pending": False,
                        "params": pdict(p)},
                       {"change": None if res is None else list(res)}, note))
    init = [0, 1, 2, 3, 4, 5]
    worlds_ = [
        ("the evidence and the resignation are listed in the same check round: the check sees the resignation "
         "and not the evidence, so the resigned one leaves at that check and the jailed one at the next",
         scaled(4, election_check_rounds=1, jail_election_checks=30),
         [{}, {"resign": [3], "jail": [0], "ranking": [0, 4, 5, 1, 2, 3]}] + [{} for _ in range(12)]),
        ("two pieces of evidence and a resignation listed in the same check round: the check sees the resignation "
         "only, so the resigned one leaves at that check, the lower-ranked jailed one at the next, and the other "
         "jailed one stays with nobody eligible to enter",
         scaled(4, election_check_rounds=1, jail_election_checks=30),
         [{}, {"resign": [3], "jail": [0, 1], "ranking": [0, 1, 4, 5, 2, 3]}] + [{} for _ in range(16)]),
        ("a jailed seated validator at a high rank (evidence in the genesis round) and a resigned one at a low "
         "rank (resigned in the first check round): the jailed one leaves at the first check, the resigned one "
         "at the next",
         scaled(4, election_check_rounds=1, jail_election_checks=30),
         [{"jail": [0]}, {"resign": [3], "ranking": [0, 4, 5, 1, 2, 3]}] + [{} for _ in range(12)]),
        ("two jailed seated validators (evidence in the genesis round) and a resigned one: the lowest-ranked "
         "jailed one leaves first, then the other, and the resigned one stays with nobody eligible to enter",
         scaled(4, election_check_rounds=1, jail_election_checks=30),
         [{"jail": [0, 1]}, {"resign": [3], "ranking": [0, 1, 4, 5, 2, 3]}] + [{} for _ in range(16)]),
    ]
    for note, sp, rounds in worlds_:
        res = worlds.run_world(sp, init, rounds)
        out.append(rec("V-F5", "set_world", {"params": pdict(sp), "initial_ranking": init, "rounds": rounds},
                       {"log": res["log"], "rounds": res["rounds"], "one_seat": res["one_seat"],
                        "final_seated": res["final_seated"], "digest": res["digest"]},
                       "%s; production order: seated ascending, rotated left by round mod seats" % note))
    return out


def gen_f5_evidence_timing() -> List[Dict]:
    """Evidence recorded in a block of round r is first seen by the check after round r's: the check that
    opens round r reads the completed state of the parent block. The accused is not eligible for exactly J
    checks whether or not round r is a check round. In every world the validator 4 (the only one outside the
    set that can enter) is resigned from the genesis round and revoked at a chosen check round, and evidence
    against the seated validator 3 is listed in round 2 * cadence (the second round that is a check round of
    the cadence)."""
    out = []
    init = [0, 1, 2, 3, 4]
    for k, j in ((1, 2), (3, 2)):
        m = 2                               # the evidence is listed in round m * k, a check round
        for c, what in ((m, "in the evidence round itself: the check of that round does not see the evidence "
                            "and nothing changes there; the accused leaves at the next check"),
                        (m + j, "at the last of the J checks of the jail: the accused leaves there"),
                        (m + j + 1, "at the first check after the jail: the accused is eligible again and stays")):
            sp = scaled(4, election_check_rounds=k, jail_election_checks=j)
            rounds = [{} for _ in range((m + j + 4) * k)]
            rounds[0]["resign"] = [4]
            rounds[c * k - 1]["revoke"] = [4]
            rounds[m * k - 1]["jail"] = [3]
            res = worlds.run_world(sp, init, rounds)
            out.append(rec("V-F5", "set_world", {"params": pdict(sp), "initial_ranking": init, "rounds": rounds},
                           {"log": res["log"], "rounds": res["rounds"], "one_seat": res["one_seat"],
                            "final_seated": res["final_seated"], "digest": res["digest"]},
                           "evidence in round %d (a check round, cadence %d), jail of %d checks; the entrant is "
                           "free %s" % (m * k, k, j, what)))
    sp = scaled(4, election_check_rounds=3, jail_election_checks=2)
    rounds = [{"resign": [4]}] + [{} for _ in range(2)] + [{"jail": [3], "revoke": [4]}] + [{} for _ in range(5)]
    res = worlds.run_world(sp, init, rounds)
    out.append(rec("V-F5", "set_world", {"params": pdict(sp), "initial_ranking": init, "rounds": rounds},
                   {"log": res["log"], "rounds": res["rounds"], "one_seat": res["one_seat"],
                    "final_seated": res["final_seated"], "digest": res["digest"]},
                   "evidence in round 4, which is not a check round (cadence 3): the check of round 6 sees it"))
    sp = scaled(4, election_check_rounds=1, jail_election_checks=2)
    rounds = [{"resign": [3]}, {"jail": [4]}] + [{} for _ in range(8)]
    res = worlds.run_world(sp, init, rounds)
    out.append(rec("V-F5", "set_world", {"params": pdict(sp), "initial_ranking": init, "rounds": rounds},
                   {"log": res["log"], "rounds": res["rounds"], "one_seat": res["one_seat"],
                    "final_seated": res["final_seated"], "digest": res["digest"]},
                   "evidence against the validator that the check of the same round elects: the check does not "
                   "see the evidence, the entrant enters and is then jailed while seated"))
    return out


def gen_f5_bounds() -> List[Dict]:
    """Boundaries of the set-change rules: the effect gate, the withheld period, the one-seat bound and
    the u32 limits of the penalty rounds and the set sequence."""
    out = []
    for fin, at in ((9, True), (10, True), (11, True), (10, False), (9, False)):
        out.append(rec("V-F5", "takes_effect", {"election_height": 10, "finalized_at_parent": fin, "at_round_start": at},
                       {"effect": sc.takes_effect(sc.Pending(10, 1, 2), fin, at)},
                       "the change takes effect when the finalized height equals the election height"))
    for h in (99, 100, 101):
        for rnd in (49, 50, 51):
            out.append(rec("V-F5", "block_withheld",
                           {"withheld_until": 50, "evidence_height": 100, "height": h, "round": rnd},
                           {"withheld": sc.block_withheld(50, 100, h, rnd)},
                           "withheld above the evidence height and below the bound; both limits excluded"))
    for old, new, k in (([1, 2, 3], [1, 2, 3], 1), ([1, 2, 3], [1, 2, 4], 1), ([1, 2, 3], [1, 4, 5], 1),
                        ([1, 2, 3], [1, 4, 5], 2), ([1, 2, 3], [4, 5, 6], 2), ([1, 2, 3], [4, 5, 6], 3),
                        ([1, 2, 3], [1, 2], 1), ([1, 2], [1, 2, 3], 1)):
        out.append(rec("V-F5", "one_seat", {"old": old, "new": new, "seats_per_change": k},
                       {"ok": sc.one_seat_ok(old, new, k)}, "seats entering compared with the bound"))
    cases = [
        (Params(election_check_rounds=1, jail_election_checks=24, withheld_rounds=1), U32_MAX - 25),
        (Params(election_check_rounds=1, jail_election_checks=24, withheld_rounds=1), U32_MAX - 24),
        (Params(election_check_rounds=1, jail_election_checks=1, withheld_rounds=128), U32_MAX - 128),
        (Params(election_check_rounds=1, jail_election_checks=1, withheld_rounds=128), U32_MAX - 127),
        (Params(election_check_rounds=24, jail_election_checks=8, withheld_rounds=128), U32_MAX - 100),
        (Params(election_check_rounds=24, jail_election_checks=8, withheld_rounds=128), 1000),
        (Params(election_check_rounds=24, jail_election_checks=8, withheld_rounds=128), U32_MAX + 1),
    ]
    for q, r in cases:
        try:
            res = {"result": "ok", "jail_end": sc.jail_end_round(r, q), "withheld_until": sc.withheld_until_round(r, q)}
        except Overflow:
            res = {"result": "overflow"}
        out.append(rec("V-F5", "penalty_overflow", {"params": pdict(q), "evidence_round": r}, res,
                       "a penalty round that does not fit in a u32 refuses the evidence"))
    # the probe round at and around each bound, with and without a recorded pair
    q = Params(election_check_rounds=24, jail_election_checks=8, withheld_rounds=128)
    r = 30
    je, wu = sc.jail_end_round(r, q), sc.withheld_until_round(r, q)
    for probe in (wu - 1, wu, wu + 1, je - 1, je, je + 1):
        for recorded in (False, True):
            out.append(rec("V-F5", "penalty_rounds",
                           {"params": pdict(q), "evidence_round": r, "probe_round": probe, "pair_recorded": recorded},
                           {"jail_end": je, "withheld_until": wu,
                            "admissible": sc.evidence_admissible(probe, je, wu, recorded)},
                           "evidence is admissible from the later of the two bounds, never for a recorded pair"))
    # the pause filter: every allowed kind alone, other kinds alone, at the threshold and one below it
    q = ICEROOT
    for kinds in ([k] for k in sorted(st.PAUSE_ALLOWED)):
        for rs in (23, 24):
            out.append(rec("V-F5", "pause_filter", {"kinds": kinds, "rounds_since_progress": rs, "params": pdict(q)},
                           {"valid": st.block_allowed(kinds, rs, q)}, "an allowed kind alone, one round below and at the pause"))
    for kinds in (["transfer"], ["vote"], [], sorted(st.PAUSE_ALLOWED) + ["transfer"]):
        for rs in (23, 24):
            out.append(rec("V-F5", "pause_filter", {"kinds": kinds, "rounds_since_progress": rs, "params": pdict(q)},
                           {"valid": st.block_allowed(kinds, rs, q)}, "other kinds, an empty block and a mixed list"))
    for s_ in (0, 5, U32_MAX - 1, U32_MAX):
        try:
            res = {"result": "ok", "next": sc.next_sequence(s_)}
        except Overflow:
            res = {"result": "overflow"}
        out.append(rec("V-F5", "sequence_next", {"sequence": s_}, res, "the set sequence after one gated change"))
    return out


def gen_f5_already_penalized() -> List[Dict]:
    """The round of the accused's last penalty (rule EVR-10, docs/spec/operations.md 7.14): appended after every
    other V-F5 record, which stay byte for byte as they were (V-F5 freezes at the third gate). Each record gives
    the rounds of the two headers, the round of the block that recorded the last EVIDENCE against the accused (null
    when none was recorded) and whether the EVIDENCE is refused with `evidence_already_penalized`. The records with
    a probe round also say whether both periods (jail and withheld) have ended at that round: the round of the
    last penalty is kept after they end, so a refusal is shown with the periods over.

    The records give the predicate of EVR-10 alone, not the verdict of an EVIDENCE transaction: where the other rules
    of the order (the periods, the headers' rounds) refuse first, the transaction is refused with their code."""
    out = []
    note_rule = ("refused unless some header's round is above the round of the last penalty; with none recorded no bound "
                 "(this rule alone: the transaction's verdict can be an earlier rule's)")
    for q in (Params(election_check_rounds=24, jail_election_checks=8, withheld_rounds=128),
              Params(election_check_rounds=1, jail_election_checks=1, withheld_rounds=3),
              Params(election_check_rounds=2, jail_election_checks=2, withheld_rounds=5)):
        r = 30
        je, wu = sc.jail_end_round(r, q), sc.withheld_until_round(r, q)
        for rounds in ((r - 1, r - 1), (r, r), (r - 1, r), (r, r + 1), (r + 1, r + 1), (r - 1, r + 1), (1, 1)):
            for probe in (r, max(je, wu) - 1, max(je, wu), max(je, wu) + 5):
                if probe < max(rounds):
                    continue          # a header's round is at or below the carrying block's round (EVR-2)
                out.append(rec("V-F5", "already_penalized",
                               {"params": pdict(q), "header_rounds": list(rounds), "last_penalty_round": r,
                                "probe_round": probe},
                               {"already_penalized": sc.evidence_already_penalized(rounds, r),
                                "periods_ended": probe >= max(je, wu)}, note_rule))
    for rounds in ((1, 1), (1, 2), (30, 30), (U32_MAX, U32_MAX)):
        out.append(rec("V-F5", "already_penalized",
                       {"header_rounds": list(rounds), "last_penalty_round": None},
                       {"already_penalized": sc.evidence_already_penalized(rounds, None)},
                       "no EVIDENCE recorded against the accused: no bound"))
    for rounds, last in (((U32_MAX, U32_MAX), U32_MAX), ((U32_MAX, 1), U32_MAX - 1), ((U32_MAX - 1, 1), U32_MAX),
                         ((1, 1), 1), ((1, 2), 1), ((2, 2), 1)):
        out.append(rec("V-F5", "already_penalized",
                       {"header_rounds": list(rounds), "last_penalty_round": last},
                       {"already_penalized": sc.evidence_already_penalized(rounds, last)},
                       "the limits of a u32 round and the first rounds: " + note_rule))
    return out


def gen_f5_first_election() -> List[Dict]:
    """The first election after the genesis block, from a resignation listed in the genesis round (world round 0,
    round 1 of the block format): the check does not run in that round, so the change is recorded at the first later
    round whose number is a multiple of the cadence. Appended after every other record of V-F5, which stay byte for
    byte as they were. At cadence 1: the election in world round 1 (round 2), its effect once the election block is
    final, and the next check (with two resignations it records the second change). At cadence 53: the election in
    world round 52 (round 53) and its effect."""
    out = []
    init = [0, 1, 2, 3, 4, 5]
    cases = [
        (1, [1], 8, "one resignation listed in the genesis round (round 1) at cadence 1: no check in the genesis "
                    "round; the first check, in world round 1 (round 2), elects 4 in place of 1; the change takes "
                    "effect in world round 3 (round 4), once the election block is final, and the later checks "
                    "record no change"),
        (1, [1, 2], 10, "two resignations listed in the genesis round (round 1) at cadence 1: no check in the genesis "
                        "round; the first check, in world round 1 (round 2), elects 4 in place of 2, the lower of the "
                        "two in the ranking; the change takes effect in world round 3 (round 4), once the election "
                        "block is final, and the check of that round elects 5 in place of 1"),
        (53, [1], 56, "one resignation listed in the genesis round (round 1) at cadence 53: the first check is in "
                      "world round 52 (round 53), the first multiple of the cadence above the genesis round, and "
                      "elects 4 in place of 1; the change takes effect in world round 54 (round 55), once the "
                      "election block is final"),
    ]
    for cadence, resign, length, text in cases:
        p = scaled(4, election_check_rounds=cadence)
        rounds = [{"resign": list(resign)}] + [{} for _ in range(length - 1)]
        res = worlds.run_world(p, init, rounds)
        out.append(rec("V-F5", "set_world", {"params": pdict(p), "initial_ranking": init, "rounds": rounds},
                       {"log": res["log"], "rounds": res["rounds"], "one_seat": res["one_seat"],
                        "final_seated": res["final_seated"], "digest": res["digest"]},
                       "%s; production order: seated ascending, rotated left by round mod seats" % text))
    return out


# ---------------------------------------------------------------------------------------------
# V-F7 recovery and checkpoint
# ---------------------------------------------------------------------------------------------

def gen_f7(count: int = 120) -> List[Dict]:
    rng = Rng(0xF7F7)
    out = []
    p = ICEROOT
    chain_id, genesis = 0x1CE00001, rng.bytes(32)
    for i in range(count):
        k = i % 5
        vals = sorted(rng.bytes(32) for _ in range(53))
        r_ = rc.RecoveryRecord(round=100 + rng.below(1000), set_id=1 + rng.below(20),
                               anchor_height=1000 + rng.below(100000), anchor_id=rng.bytes(32), validators=tuple(vals))
        if k == 0:
            out.append(rec("V-F7", "recovery_hash",
                           {"chain_id": chain_id, "genesis_hash": genesis.hex(), "round": r_.round, "set_id": r_.set_id,
                            "anchor_height": r_.anchor_height, "anchor_id": r_.anchor_id.hex(),
                            "validators": [v.hex() for v in vals]},
                           {"hash": rc.recovery_hash(chain_id, genesis, r_.round, r_.set_id, r_.anchor_height,
                                                      r_.anchor_id, vals).hex(), "shape_ok": rc.shape_ok(r_, p)}))
        elif k == 1:
            bad = list(vals)
            m = rng.below(4)
            if m == 0:
                bad[5] = bad[4]
            elif m == 1:
                bad = bad[:52]
            elif m == 2:
                bad[0], bad[1] = bad[1], bad[0]
            else:
                bad[3] = bad[3][:31]
            rr = rc.RecoveryRecord(r_.round, r_.set_id, r_.anchor_height, r_.anchor_id, tuple(bad))
            out.append(rec("V-F7", "recovery_shape", {"validators": [v.hex() for v in bad]},
                           {"shape_ok": rc.shape_ok(rr, p)}, ["duplicate", "short", "unsorted", "bad length"][m]))
        elif k == 2:
            kw = dict(synced=rng.chance(800), current_sequence=r_.set_id - 1 + rng.below(3) - (1 if rng.chance(300) else 0),
                      finalized_round=r_.round - 5 + rng.below(12), release_finalized_height=r_.anchor_height - 3 + rng.below(7),
                      local_finalized_height=r_.anchor_height - 3 + rng.below(7),
                      anchor_id_at_height=None if rng.chance(200) else (r_.anchor_id if rng.chance(700) else rng.bytes(32)),
                      conflicting_finalized=rng.chance(100), release_round=r_.round - 3 + rng.below(8))
            out.append(rec("V-F7", "install_refusals",
                           {"round": r_.round, "set_id": r_.set_id, "anchor_height": r_.anchor_height,
                            "anchor_id": r_.anchor_id.hex(), "validators": [v.hex() for v in vals],
                            **{kk: (vv.hex() if isinstance(vv, bytes) else vv) for kk, vv in kw.items()}},
                           {"refusals": rc.install_refusals(r_, p, **kw)}))
        elif k == 3:
            recs = [rc.RecoveryRecord(50 + 10 * j + rng.below(5), j + 1, 100, b"\x00" * 32, ()) for j in range(1 + rng.below(3))]
            applied = {(recs[0].round, recs[0].set_id)} if rng.chance(300) else set()
            br = 40 + rng.below(100)
            due = rc.due_records(recs, br, applied)
            out.append(rec("V-F7", "due_records",
                           {"records": [[x.round, x.set_id] for x in recs], "applied": sorted(applied), "block_round": br},
                           {"due": [[x.round, x.set_id] for x in due]},
                           "a record is due at the first block whose round is at or past its own"))
        else:
            cp_id = rng.bytes(32)
            chain_id_at = None if rng.chance(200) else (cp_id if rng.chance(600) else rng.bytes(32))
            out.append(rec("V-F7", "checkpoint", {"height": 1000, "block_id": cp_id.hex(),
                                                  "chain_block_id": None if chain_id_at is None else chain_id_at.hex()},
                           {"result": rc.checkpoint_ok(1000, cp_id, chain_id_at)}))
    for _ in range(20):
        own, tip, exp = rng.below(2000), rng.below(2000), rng.below(2000)
        oh = rng.below(2500) if rng.chance(500) else None
        om = rng.below(2500) if rng.chance(500) else None
        h, m = rc.confirm_record_values(own, tip, exp, oh, om)
        out.append(rec("V-F7", "confirm_record", {"own_latest": own, "tip": tip, "expected_mhp": exp,
                                                  "operator_height": oh, "operator_mhp": om},
                       {"height": h, "mhp": m}))
    for _ in range(20):
        a = rng.below(5000)
        ms = [rng.below(5000) for _ in range(1 + rng.below(5))]
        out.append(rec("V-F7", "anchor_bound", {"anchor_height": a, "survivor_mhps": ms},
                       {"ok": rc.anchor_bound_ok(a, ms)}))
    for _ in range(30):
        r_ = rc.RecoveryRecord(round=100, set_id=2 + rng.below(4), anchor_height=900 + rng.below(200),
                               anchor_id=b"\x00" * 32, validators=())
        kw = dict(parent_finalized=900 + rng.below(200), parent_sequence=1 + rng.below(5),
                  anchor_is_ancestor=rng.chance(900))
        out.append(rec("V-F7", "application_decision",
                       {"set_id": r_.set_id, "anchor_height": r_.anchor_height, **kw},
                       {"decision": rc.application_decision(r_, **kw)},
                       "apply, void (finality overtook the anchor) or reject (the applying block is invalid)"))
    return out


def gen_f7_bounds() -> List[Dict]:
    """Boundaries of the recovery rules: which record is void, rejected or applied, when a record is
    due and what a re-anchor refuses."""
    out = []
    for anchor in (999, 1000, 1001):
        for seq in (1, 2, 3):
            for anc in (True, False):
                r_ = rc.RecoveryRecord(round=100, set_id=2, anchor_height=anchor, anchor_id=b"\x00" * 32, validators=())
                kw = dict(parent_finalized=1000, parent_sequence=seq, anchor_is_ancestor=anc)
                out.append(rec("V-F7", "application_decision",
                               {"set_id": r_.set_id, "anchor_height": anchor, **kw},
                               {"decision": rc.application_decision(r_, **kw)},
                               "finalized height 1000, record set_id 2: an anchor below it is void whatever the "
                               "sequence and the ancestry"))
    for anchor, fin, seq, sid in ((1001, 1075, 3, 3), (1001, 1075, 5, 3), (1001, 1075, 0, 3), (1000, 1001, 2, 1)):
        r_ = rc.RecoveryRecord(round=100, set_id=sid, anchor_height=anchor, anchor_id=b"\x00" * 32, validators=())
        kw = dict(parent_finalized=fin, parent_sequence=seq, anchor_is_ancestor=True)
        out.append(rec("V-F7", "application_decision", {"set_id": sid, "anchor_height": anchor, **kw},
                       {"decision": rc.application_decision(r_, **kw)},
                       "finality went on without the record and ordinary set changes raised the sequence: void"))
    recs = [[50, 1], [60, 2]]
    for br in (49, 50, 51, 59, 60, 61):
        for applied in ([], [[50, 1]]):
            rr = [rc.RecoveryRecord(a, b, 100, b"\x00" * 32, ()) for a, b in recs]
            due = rc.due_records(rr, br, {tuple(x) for x in applied})
            out.append(rec("V-F7", "due_records", {"records": recs, "applied": applied, "block_round": br},
                           {"due": [[x.round, x.set_id] for x in due]},
                           "a record is due at the first block whose round is at or past its own"))
    for a, ms in ((100, [99, 100]), (100, [100, 101]), (100, [100]), (100, [0]), (100, []), (0, [0])):
        out.append(rec("V-F7", "anchor_bound", {"anchor_height": a, "survivor_mhps": ms},
                       {"ok": rc.anchor_bound_ok(a, ms)}, "the anchor may equal the highest signing-record MHP"))
    members = [0, 1, 2, 3]
    sp = scaled(4)
    for fin, tip, anchor in ((10, 20, 9), (10, 20, 10), (10, 20, 11), (10, 20, 20), (10, 20, 21), (10, 10, 10)):
        old = Tally.anchored(sp, fin, members, tip=tip)
        rr = rc.RecoveryRecord(5, 2, anchor, b"\x00" * 32, ())
        try:
            nt = rc.reanchor(old, rr, [1, 2, 3, 4])
            res = {"result": "ok", "finalized": nt.finalized, "expected": nt.expected, "tip": nt.tip,
                   "digest": nt.digest()[:8].hex()}
        except ValueError:
            res = {"result": "refused"}
        out.append(rec("V-F7", "reanchor",
                       {"params": frozen_pdict(sp), "old_finalized": fin, "old_tip": tip, "members": members,
                        "anchor_height": anchor, "new_members": [1, 2, 3, 4]}, res,
                       "an anchor below the finalized height or above the tip is refused; the tip never moves"))
    return out


GENERATORS: Dict[str, Callable[..., List[Dict]]] = {
    "V-F1": lambda: gen_f1() + vx.gen_f1_reliability() + vx.gen_f1_bounds(),
    "V-F2": lambda: gen_f2() + gen_f2_validity() + gen_f2_set_hash_trace(),
    # the state records (vectors_state) and the re-selection records (vectors_reselect) come after the earlier
    # records, the fork choice records with a mode member after those, and the records of the finality-rules
    # section (vectors_rules) after those, and the tally part of form 2 of the recovery record (vectors_recovery)
    # last; the earlier ones stay byte for byte as they were
    "V-F3": lambda: gen_f3() + gen_f3_small() + gen_f3_best_case() + gen_f3_forkchoice() + gen_f3_bounds()
    + vs.gen_all() + vr.gen_f3_reselect() + vm.gen_f3_modes(rec) + vrl.gen_all() + vrec.gen_f3_recovery(),
    "V-F4": gen_f4,
    "V-F5": lambda: gen_f5_worlds() + gen_f5_atoms() + gen_f5_empty_rounds() + gen_f5_bounds() + gen_f5_sc3()
    + gen_f5_genesis() + gen_f5_jailed_first() + gen_f5_evidence_timing() + gen_f5_already_penalized()
    + gen_f5_first_election(),
    "V-F6": lambda edited=None: vx.gen_f6(edited) + vx.gen_f6_sizes() + vf4.gen_f6_fin4(edited),
    # the records of the recovery record's round start, chains and start checks (vectors_recovery) come after
    # the earlier records, which stay byte for byte as they were
    "V-F7": lambda: gen_f7() + gen_f7_bounds() + vx.gen_f7_records() + vrec.gen_f7_recovery(),
}


# PROVISIONAL (ID format): the vector files, or parts of them, that depend on a block format that is not
# frozen, with the specification file each part follows.
PROVISIONAL = {
    "vf1.jsonl": "the number of a fresh network's first round (origin_round, docs/spec/blocks.md); the "
                 "empty-slot rule of the reliability cases (docs/spec/indexer.md); the in-place transition rows "
                 "(block_round, opens_round and the reliability_across_a1 cases that cross from rounds by height), "
                 "which Rust does not run, until the in-place path is decided",
    "vf2.jsonl": "header offsets and field names and the validity rules "
                 "(docs/spec/blocks.md, genesis.md, README.md tag registry; config.md is named by the draft and not written yet)",
    "vf3.jsonl": "the state records only (tally_section, csd2_height, tally_undo, tally_undo_bound, finality_written): the finality section of CSD-2 and the tally part of the undo record (docs/spec/state.md, csd2-layout and tally-undo-layout; the tag heartwood/finality-tally/v1 of the README registry); and the records of the finality-rules section (rules_section, csd2_height_rules, rules_chain_part, rules_undo, rules_undo_bound, rules_written): the tenth section of CSD-2 and the rules parts of the undo record and the chain record (docs/spec/state.md; the tag heartwood/finality-rules/v1 of the README registry); the tally records are final",
    "vf4.jsonl": "the codec records only: evidence layout and witness framing "
                 "(docs/spec/operations.md, transactions.md, blocks.md); the predicate records are final",
    "vf6.jsonl": "header and event field names, the block identifier and previous-block fields (the hash "
                 "of the header, abstract here), the key and set-hash byte encodings and the byte figures "
                 "(docs/spec/blocks.md, operations.md, primitives.md); the rules are final",
    "vf7.jsonl": "the chain binding and key id of the record file and the recovery hash bytes "
                 "(docs/spec/genesis.md, primitives.md; config.md is named by the draft and not written yet); the decision rules are final",
}


def dumps(records: List[Dict]) -> bytes:
    return b"".join(json.dumps(r, sort_keys=True, separators=(",", ":")).encode() + b"\n" for r in records)


def build_all(edited: Optional[bool] = None) -> Dict[str, bytes]:
    """Every vector file and the manifest. `edited` is passed to the V-F6 writer (see vx.gen_f6): None
    leaves it to FINALITY_VECTORS_NO_EDITED."""
    files = {}
    for cls, gen in GENERATORS.items():
        recs = gen(edited) if cls == "V-F6" else gen()
        files["%s.jsonl" % cls.lower().replace("-", "")] = dumps(recs)
    manifest = {"format": FORMAT, "provisional": PROVISIONAL, "files": {k: {"sha256": hashlib.sha256(v).hexdigest(), "bytes": len(v),
                                                   "records": v.count(b"\n")} for k, v in sorted(files.items())}}
    files["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    return files


def write(outdir: str) -> Dict[str, bytes]:
    os.makedirs(outdir, exist_ok=True)
    files = build_all()                      # FINALITY_VECTORS_NO_EDITED=1 applies here and only here
    for k, v in files.items():
        with open(os.path.join(outdir, k), "wb") as f:
            f.write(v)
    return files


def check(outdir: str, edited: bool = True) -> List[str]:
    """Regenerate in memory and compare with the files on disk; return the list of mismatches. The
    comparison is with the full set (edited-proof records included) whatever FINALITY_VECTORS_NO_EDITED
    says, so that the byte-exact test and the mutation score never pass on a smaller set; pass
    `edited=False` to compare with a directory written with the variable set."""
    bad = []
    for k, v in build_all(edited).items():
        path = os.path.join(outdir, k)
        if not os.path.exists(path):
            bad.append(k)
            continue
        with open(path, "rb") as f:
            if f.read() != v:
                bad.append(k)
    return bad
