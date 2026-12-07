"""Abstract chains with key rotations and gated elections, honest proofs over them, and the
data-level edits that break a proof.

The chain generator is a small node: it keeps the seated table, the pending changes and the real
tally (`Tally`), and writes the header records that `proofchain.verify` reads. The proof builder
chooses the segments from what it knows of the whole chain, which the verifier does not. The edits
change records only (a missing header, another hash, a flag); no signature, key material or wire
byte is involved. Forged signatures belong to the Rust side and to the separate list of security tests.

Every header carries `prev` (the identifier of the block before it; the stand-in `genesis_id` before
height 1), `salt` (the header fields the model leaves out) and `id` (the hash of all the rest).
Edits that stand for "a header with other content that the same keys signed" give the edited header
a new identifier and re-link the rest of its segment; the edits of the link itself do not.

PROVISIONAL (ID format): field and event names follow the block format draft.
"""
import copy
from typing import Dict, List, Optional, Tuple

from .params import Params
from .proofchain import UNBOUND, addr_key, genesis_id, header_id, table_hash
from .rng import Rng
from .setchange import is_check_round
from .tally import Tally

BINDING = {"chain_id": 7, "genesis": "11" * 32}


def key0(a: int) -> str:
    return "a%d.0" % a


def rec_key(k: str) -> Dict:
    return {"form": 1, "keys": [k]}


def rec_two(k: str, second: str) -> Dict:
    return {"form": 2, "keys": [k, second]}


def rec_multi(threshold: int, members) -> Dict:
    return {"form": 3, "threshold": threshold, "keys": list(members)}


def honest_signers(a: int, rec) -> List[str]:
    """The keys that sign an event of account `a` honestly under its record (the first `threshold` members of a multisig)."""
    if rec is None:
        return [addr_key(a)]
    return list(rec["keys"][:rec["threshold"]]) if rec["form"] == 3 else list(rec["keys"])


def default_records(n: int) -> Dict[int, Dict]:
    return {a: rec_key(addr_key(a)) for a in range(n)}


def gen_chain(rng: Rng, p: Params, rounds: int, *, registered: int = 0, offline=(), miss: int = 0,
              rotations=None, rotations_last=None, elections=None, stall=None,
              binding: Optional[Dict] = None, records: bool = False, initial_records=None,
              txs=None, txs_last=None) -> Dict:
    """Run `rounds` rounds of the seated set (accounts 0..seats-1 first; `registered` more accounts
    exist that may be elected).

    rotations: {round: [(account, new key)]}; the event sits in the round's first block and takes
    effect at round + 1. rotations_last: the same in the round's last block, which takes effect at round + 2 (as does any
    event in a round's only block). elections: {round: (leaving, entering)}; recorded in the round's first block
    if the round is a check round and none is pending, otherwise skipped (listed in `skipped`).
    stall: {round: [accounts offline in that round]}. Returns the headers, the tally's finalized
    height after each, and the final table.

    records=True models the account records (proofchain.record_ok): every seat has one (`initial_records` {account:
    record}, default the account's address key), an entrant is "unbound" once seated (the verifier holds no record of it
    that the chain binds), and the changes carry the verdicts of their inclusion and possession and the keys that signed
    them (`honest_signers` under the account's record on the chain, which the generator keeps for every account). `txs`
    and `txs_last` are {round: [("rotate", account, key) | ("record", account, record)]}, the transaction events of the
    round's first and last block in block order, after the election of the round (the election comes first in a block); a
    rotation of the pending election's entrant is allowed and is held until the entrant is seated; a record change of an
    account that holds no seat changes its record on the chain and is not shown.

    With records, `vfin` is the finalized height after each header as the verifier counts it: a header of a seat whose key
    update of an unbound account is in force and not yet final there adds no votes (`Tally.pass_over`, the silent seat of
    proofchain), and nor does a header of an entrant until the header that seats it is final. Without records it equals
    `fin`.
    """
    binding = binding or BINDING
    rotations, rotations_last = rotations or {}, rotations_last or {}
    elections, stall = elections or {}, stall or {}
    n = p.seats
    table = {a: key0(a) for a in range(n)}
    seq, pend_keys, election, election_ev = 0, [], None, None
    tally = Tally.anchored(p, 0, list(table))
    vt = Tally.anchored(p, 0, list(table))                          # the verifier's count (the silent seat)
    vheld: Dict[int, int] = {}                                     # unbound accounts' updates not yet in force
    vsilent: Dict[int, int] = {}                                   # ... and in force: account -> height of the block
    vfin: List[int] = []
    last_own: Dict[int, int] = {}
    headers, fin, skipped, effects, tables = [], [], [], [], []
    txs, txs_last = txs or {}, txs_last or {}
    recs: Optional[Dict[int, Optional[Dict]]] = None               # the verifier's view: seats only
    chain_recs: Dict[int, Optional[Dict]] = {}                     # every account's record on the chain
    recs_log: List[Dict] = []
    if records:
        recs = dict(initial_records) if initial_records is not None else default_records(n)
        chain_recs = dict(recs)
    prev_id = genesis_id(binding)
    for r in range(1, rounds + 1):
        down = set(offline) | set(stall.get(r, ()))
        # the table at the round start, on copies: a round without a producer has no opening block and
        # takes no effect
        tbl = dict(table)
        ent = election["entering"] if election is not None else None      # its held rotations wait for the seat
        pk = [x for x in pend_keys if x[0] <= r and x[1] != ent]
        hl, sl = dict(vheld), dict(vsilent)
        for x in pk:
            if x[1] in tbl:
                tbl[x[1]] = x[2]
            if x[1] in hl:
                sl[x[1]] = max(sl.get(x[1], -1), hl.pop(x[1]))
        keep_pk = [x for x in pend_keys if x[0] > r or x[1] == ent]
        eff = election is not None and tally.finalized >= election["height"]
        if eff:
            del tbl[election["leaving"]]
            # the election names the key the entrant holds in the key table of the effect round: the last of its updates that
            # is in force by then. The election was recorded earlier, so the name is filled in now (the events are outside the
            # identifier of a header), in the pending election the tables of the heights since keep and in the event itself.
            held = sorted(x for x in pend_keys if x[1] == ent and x[0] <= r)
            named = held[-1][2] if held else election["key"]
            tbl[election["entering"]] = named
            # a held update that is in force by the effect round is dropped (the election names it); a later one stays pending
            # against the seated entrant; an update of the seat that leaves never reaches a table
            keep_pk = [x for x in keep_pk if x not in held and x[1] != election["leaving"]]
            if not any(x[1] == ent for x in keep_pk):
                hl.pop(ent, None)
            hl.pop(election["leaving"], None)
            sl.pop(election["leaving"], None)
        producers = [v for v in rng.shuffle(sorted(tbl)) if not (v in down or rng.chance(miss))]
        if not producers:
            continue
        table, pend_keys = tbl, keep_pk
        vheld, vsilent = hl, sl
        if eff:
            election["key"] = election_ev["key"] = named      # a round without a producer takes no effect and names nothing
            seq += 1
            tally.seat_change(election["leaving"], election["entering"], tally.tip + 1)
            vt.seat_change(election["leaving"], election["entering"], vt.tip + 1)
            effects.append((r, tally.tip + 1, election["leaving"], election["entering"]))
            if recs is not None:
                recs.pop(election["leaving"], None)
                recs[election["entering"]] = UNBOUND      # no record the chain binds
                # the entrant adds no votes for the verifier until the header that seats it (the effect's) is final
                vsilent[election["entering"]] = vt.tip + 1
            election = None
        first_events, last_events = [], []
        taken = {x[1] for x in pend_keys if x[0] > r}      # an update that is in force already (held for the entrant) is no change pending
        recs_first = recs_end = None
        if recs is None:
            for a, k in rotations.get(r, ()):
                if a in table and a not in taken:
                    taken.add(a)
                    first_events.append({"t": "rotate", "account": a, "key": k, "auth": True})
            for a, k in rotations_last.get(r, ()):
                if a in table and a not in taken:
                    taken.add(a)
                    last_events.append({"t": "rotate", "account": a, "key": k, "auth": True})
        if r in elections:
            lv, en = elections[r]
            if is_check_round(r, p) and election is None and lv in table and en not in table:
                election = {"height": tally.tip + 1, "leaving": lv, "entering": en, "key": key0(en)}
                election_ev = {"t": "elect", "leaving": lv, "entering": en, "key": key0(en), "auth": True}
                first_events.append(election_ev)
            else:
                skipped.append(r)
        if recs is not None:
            def tx_events(items, out):
                for kind, a, x in items:
                    seated_or_entrant = a in table or (election is not None and election["entering"] == a)
                    if kind == "rotate" and seated_or_entrant and a not in taken:
                        taken.add(a)
                        out.append({"t": "rotate", "account": a, "key": x, "inclusion": True, "possession": True,
                                    "signers": honest_signers(a, chain_recs.get(a))})
                    elif kind == "record" and a in table:
                        out.append({"t": "record", "account": a, "record": x, "inclusion": True, "possession": True,
                                    "signers": honest_signers(a, chain_recs.get(a))})
                        chain_recs[a] = x
                        if recs.get(a) != UNBOUND:
                            recs[a] = x
                    elif kind == "record":
                        chain_recs[a] = x               # a change of an account without a seat: not shown
            tx_events([("rotate", a, k) for a, k in rotations.get(r, ())] + list(txs.get(r, ())), first_events)
            recs_first = dict(recs)
            tx_events([("rotate", a, k) for a, k in rotations_last.get(r, ())] + list(txs_last.get(r, ())), last_events)
            recs_end = dict(recs)
        for idx, v in enumerate(producers):
            events = (first_events if idx == 0 else []) + (last_events if idx == len(producers) - 1 else [])
            h = tally.tip + 1
            for ev in events:
                if ev["t"] == "rotate":      # in force from the next round, or the one after for the last block
                    pend_keys.append((r + (2 if idx == len(producers) - 1 else 1), ev["account"], ev["key"]))
                    a = ev["account"]
                    if recs is not None and (recs.get(a) == UNBOUND if a in table
                                             else election is not None and election["entering"] == a):
                        vheld[a] = h
            mhpf = last_own.get(v, 0)
            hd = {"height": h, "round": r, "producer": v, "key": table[v], "mhpf": mhpf,
                  "set_hash": table_hash(binding, seq, table), "events": events, "prev": prev_id, "salt": 0}
            hd["id"] = prev_id = header_id(hd)
            headers.append(hd)
            tally.apply(h, v, mhpf)
            if vsilent.get(v, -1) > vt.finalized:
                vt.pass_over(h, v, mhpf)
            else:
                vt.apply(h, v, mhpf)
            vfin.append(vt.finalized)
            last_own[v] = h
            fin.append(tally.finalized)
            tables.append((dict(table), seq, list(pend_keys), election))
            if recs is not None:
                recs_log.append(recs_end if idx == len(producers) - 1 else recs_first)
    return {"headers": headers, "fin": fin, "vfin": vfin, "table": dict(table), "seq": seq, "skipped": skipped,
            "effects": effects, "binding": binding, "tables": tables, "records": recs_log if recs is not None else None}


def initial_trust(p: Params, binding: Optional[Dict] = None, records=None) -> Dict:
    """The trusted point before the first block. `records` (None, or True for the default, or {account: record}) makes
    it a point that carries the account records, last taken from a trusted source at the start (`records_from` 0)."""
    t = {"id": genesis_id(binding or BINDING), "height": 0, "round": 0, "table": [[a, key0(a)] for a in range(p.seats)], "seq": 0,
         "pending_keys": [], "election": None}
    if records:
        recs = default_records(p.seats) if records is True else records
        t["records"] = [[a, recs[a]] for a in sorted(recs)]
        t["records_from"] = 0
    return t


def trust_at(chain: Dict, height: int, records_from: int = 0) -> Dict:
    """A trusted point at the final block `height`: the table, the sequence and the changes pending
    after that header, with the finalizing height of a pending election as the trusted source knows it."""
    if height == 0:
        raise ValueError("use initial_trust for the start")
    table, seq, pend, election = chain["tables"][height - 1]
    h = chain["headers"][height - 1]
    e = None
    if election is not None:
        fh = final_height_of(chain, election["height"])
        if fh is None:
            raise ValueError("pending election never becomes final")
        e = {"height": election["height"], "leaving": election["leaving"], "entering": election["entering"],
             "key": election["key"], "fin_height": fh, "fin_round": chain["headers"][fh - 1]["round"]}
    t = {"id": h["id"], "height": height, "round": h["round"], "table": [[a, k] for a, k in sorted(table.items())],
         "seq": seq, "pending_keys": [[r, a, k] for r, a, k in pend], "election": e}
    if chain.get("records") is not None:
        t["records"] = [[a, r_] for a, r_ in sorted(chain["records"][height - 1].items())]
        t["records_from"] = records_from
    return t


def final_height_of(chain: Dict, height: int) -> Optional[int]:
    """Height of the first header after which the finalized height is at least `height`, as the verifier counts it."""
    for h, f in zip(chain["headers"], chain.get("vfin", chain["fin"])):
        if f >= height:
            return h["height"]
    return None


def build_proof(chain: Dict, trust: Dict, target: int, successor: bool = False, need: Optional[int] = None) -> Dict:
    """The honest proof of `target`. With `successor` the last segment runs on past the header at which the target became
    final, F, until the opener R* of the round max(round(F) + 1, round(target) + 2) is final, so that the verifier can hand
    back the state at the target (every change at or below the target is then in force at a final shown header). `need`
    names the round whose opener the extension reaches, instead of that round (a proof extended too little)."""
    hs = chain["headers"]
    ivs: List[Tuple[int, int]] = []
    for h in hs:
        if h["height"] <= trust["height"] or h["height"] >= target or not h["events"]:
            continue
        f = final_height_of(chain, h["height"])
        if f is None:
            continue
        start = h["height"] - (1 if any(e["t"] == "elect" for e in h["events"]) else 0)
        ivs.append((max(start, trust["height"] + 1), f))
    # an effect below the target is shown too, up to the header at which it is final: the entrant adds no votes until the header
    # that seats it is final, which a segment that starts after that header would count from its own first header
    for _, h, _, _ in chain["effects"] if chain.get("records") is not None else ():
        f = final_height_of(chain, h)
        if trust["height"] < h < target and f is not None:
            ivs.append((max(h - 1, trust["height"] + 1), f))
    ft = final_height_of(chain, target)
    if ft is None:
        raise ValueError("target never becomes final")
    if successor:
        need = need if need is not None else max(hs[ft - 1]["round"] + 1, hs[target - 1]["round"] + 2)
        opener = next((h["height"] for h in hs if h["round"] >= need), None)
        fo = None if opener is None else final_height_of(chain, opener)
        if fo is None:
            raise ValueError("the opener of the round after is never final")
        ft = max(ft, fo)
    tb = hs[target - 1]
    ivs.append((max(target - (1 if any(e["t"] == "elect" for e in tb["events"]) else 0), trust["height"] + 1), ft))
    ivs.sort()
    merged: List[List[int]] = []
    for s, e in ivs:
        if merged and s <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    segs = [[copy.deepcopy(hs[i - 1]) for i in range(s, e + 1)] for s, e in merged]
    proof = {"binding": chain["binding"], "trust": copy.deepcopy(trust), "target": target,
             "target_id": tb["id"], "segments": segs}
    if successor:
        proof["successor"] = True
    return proof


# ---- data-level edits that must make a proof fail --------------------------------------------

def _events(proof, kind=None):
    for si, seg in enumerate(proof["segments"]):
        for hi, h in enumerate(seg):
            for ei, e in enumerate(h["events"]):
                if kind is None or e["t"] == kind:
                    yield si, hi, ei


def relink(q: Dict) -> None:
    """After an edit of header content: give every header its new identifier and make each header name
    the one before it in its segment. The first header of a segment keeps its `prev`. The proof names
    the block it was asked about, so `target_id` follows the identifier of the target header."""
    for seg in q["segments"]:
        for i, h in enumerate(seg):
            if i:
                h["prev"] = seg[i - 1]["id"]
            h["id"] = header_id(h)
            if h["height"] == q["target"]:
                q["target_id"] = h["id"]


def broken_variants(proof: Dict, p: Params, chain: Dict) -> List[Tuple[str, Dict, str]]:
    """(name, edited proof, reason the verifier must give) for every edit that applies to this proof."""
    out: List[Tuple[str, Dict, str]] = []

    def add(name, fn, reason, links=True):
        q = copy.deepcopy(proof)
        if fn(q) is not False:
            if links:
                relink(q)
            out.append((name, q, reason))

    segs = proof["segments"]
    last = len(segs) - 1

    def drop_header(q):
        s = q["segments"][last]
        if len(s) < 4:
            return False
        del s[len(s) // 2]
    add("drop_a_header", drop_header, "not_contiguous")

    def swap_hash(q):
        s = q["segments"][last]
        s[1]["set_hash"] = s[0]["set_hash"][::-1]
    add("another_set_hash", swap_hash, "set_hash_mismatch")

    def other_chain(q):
        q["binding"] = {"chain_id": 8, "genesis": proof["binding"]["genesis"]}
    add("other_chain_binding", other_chain, "binding")

    def other_genesis(q):
        q["binding"] = {"chain_id": proof["binding"]["chain_id"], "genesis": "22" * 32}
    add("other_genesis_binding", other_genesis, "binding")

    def foreign_key(q):
        s = q["segments"][last]
        s[len(s) // 2]["key"] = "intruder"
    add("key_not_in_the_table", foreign_key, "key_mismatch")

    def unseated(q):
        s = q["segments"][last]
        s[len(s) // 2]["producer"] = 9999
    add("producer_not_seated", unseated, "unknown_producer")

    def truncate(q):
        # drop the finalizing header and everything after it: the target is then not final
        s_ = q["segments"][last]
        t = q["target"]
        ft = final_height_of(chain, t)
        idx = [i for i, h in enumerate(s_) if h["height"] == ft]
        if not idx or s_[0]["height"] > t or s_[idx[0]]["height"] <= t or idx[0] < 1:
            return False
        del s_[idx[0]:]
    add("suffix_cut_short", truncate, "target_not_final")

    def target_beyond(q):
        q["target"] = segs[last][-1]["height"] + 5
    add("target_beyond_the_proof", target_beyond, "target_missing")

    def target_before_trust(q):
        q["target"] = q["trust"]["height"]
    add("target_not_above_trust", target_before_trust, "target_missing")

    def no_authority(q):
        for si, hi, ei in _events(q):
            ev = q["segments"][si][hi]["events"][ei]
            ev["inclusion" if "inclusion" in ev else "auth"] = False
            return None
        return False
    add("event_without_authorization", no_authority, "event_unauthorized")

    def second_rotation(q):
        for si, hi, ei in _events(q, "rotate"):
            h = q["segments"][si][hi]
            if "records" in q["trust"]:      # right after the first: the record it is judged under has not changed since
                h["events"].insert(ei + 1, dict(h["events"][ei], key="again"))
            else:
                h["events"].append(dict(h["events"][ei], key="again"))
            return None
        return False
    add("second_rotation_while_one_is_pending", second_rotation, "rotation_pending")

    def effect_ahead(q):
        # the post-election hash on the first header of a later segment that lies in the round in which the
        # election block became final: ahead of the gate, because no round has started since. A trust that carries records
        # reads such an effect (the entrant is silent until the header that seats it is final), so the edit applies to the
        # model's old form only.
        if chain.get("records") is not None:
            return False
        for si in range(1, len(q["segments"])):
            h0 = q["segments"][si][0]
            for sj in range(si):
                for h in q["segments"][sj]:
                    for ev in h["events"]:
                        if ev["t"] != "elect":
                            continue
                        f = final_height_of(chain, h["height"])
                        if f is None or h0["height"] <= f or chain["headers"][f - 1]["round"] != h0["round"]:
                            continue
                        if not any(e[1] > h0["height"] for e in chain["effects"] if e[2] == ev["leaving"]):
                            continue
                        tbl, sq = chain["tables"][h0["height"] - 1][:2]
                        if ev["entering"] in tbl:
                            continue
                        post = dict(tbl)
                        post.pop(ev["leaving"], None)
                        post[ev["entering"]] = ev["key"]
                        h0["set_hash"] = table_hash(proof["binding"], sq + 1, post)
                        return None
        return False
    add("effect_in_the_round_that_made_the_block_final", effect_ahead, "set_hash_mismatch")

    def seated_entrant(q):
        for si, hi, ei in _events(q, "elect"):
            e = q["segments"][si][hi]["events"][ei]
            tbl = chain["tables"][q["segments"][si][hi]["height"] - 1][0]
            other = [a for a in sorted(tbl) if a != e["leaving"]]
            if not other:
                return False
            e["entering"] = other[0]
            return None
        return False
    add("election_names_a_seated_entrant", seated_entrant, "election_membership")

    def unseated_leaving(q):
        for si, hi, ei in _events(q, "elect"):
            q["segments"][si][hi]["events"][ei]["leaving"] = 9999
            return None
        return False
    add("election_names_an_unseated_leaver", unseated_leaving, "election_membership")

    def off_cadence(q):
        # an election on a header that opens a round that is not a check round
        for si, seg in enumerate(q["segments"]):
            for hi in range(1, len(seg)):
                if seg[hi]["round"] > seg[hi - 1]["round"] and not is_check_round(seg[hi]["round"], p):
                    seg[hi]["events"].append({"t": "elect", "leaving": 0, "entering": 9999, "key": "k", "auth": True})
                    return None
        return False
    add("election_in_a_round_that_is_not_a_check_round", off_cadence, "election_not_check_round")

    def touching(q):
        if len(q["segments"]) < 2:
            return False
        q["segments"][1].insert(0, copy.deepcopy(q["segments"][0][-1]))
    add("segments_that_overlap_by_one_header", touching, "segment_order")

    def second_election(q):
        for si, hi, ei in _events(q, "elect"):
            e = q["segments"][si][hi]["events"][ei]
            e_h = q["segments"][si][hi]["height"]
            eff = [x[1] for x in chain["effects"] if x[2] == e["leaving"] and x[1] > e_h]
            if not eff:
                continue
            seg = q["segments"][si]
            for j in range(hi + 1, len(seg)):
                if seg[j]["height"] >= eff[0]:
                    break
                if seg[j]["round"] > seg[j - 1]["round"] and is_check_round(seg[j]["round"], p):
                    tbl = chain["tables"][seg[j]["height"] - 1][0]
                    lv = [a for a in sorted(tbl) if a != e["leaving"]][0]
                    seg[j]["events"].append({"t": "elect", "leaving": lv, "entering": 9999, "key": "k", "auth": True})
                    return None
        return False
    add("second_election_while_one_is_pending", second_election, "election_pending")

    def odd_event(q):
        q["segments"][last][0]["events"].append({"t": "burn", "auth": True})
    add("unknown_event_kind", odd_event, "event_shape")

    def unseated_rotation(q):
        ev = {"t": "rotate", "account": 9999, "key": "x", "auth": True}
        if "records" in q["trust"]:
            ev = {"t": "rotate", "account": 9999, "key": "x", "inclusion": True, "possession": True, "signers": []}
        q["segments"][last][0]["events"].append(ev)
    add("rotation_of_an_unseated_account", unseated_rotation, "rotation_not_seated")

    def out_of_order(q):
        if len(q["segments"]) < 2:
            return False
        q["segments"][0], q["segments"][1] = q["segments"][1], q["segments"][0]
    add("segments_out_of_order", out_of_order, "segment_order")

    def visible(q, si):
        """True if some change in segment `si` shows in a later header of the proof: a rotated key
        that a later header's table holds, or an entrant that a later table seats."""
        later = [h["height"] for sj in range(si + 1, len(q["segments"])) for h in q["segments"][sj]]
        for h in q["segments"][si]:
            for ev in h["events"]:
                for y in later:
                    tbl = chain["tables"][y - 1][0]
                    if (ev["t"] == "rotate" and tbl.get(ev["account"]) == ev["key"]) \
                            or (ev["t"] == "elect" and ev["entering"] in tbl):
                        return True
        return False

    def missing_authority(q):
        for si in range(len(q["segments"]) - 1):
            if visible(q, si):
                del q["segments"][si]
                return None
        return False
    add("authority_segment_left_out", missing_authority, "set_hash_mismatch")

    def two_seats(q):
        for si, hi, ei in _events(q, "elect"):
            e = q["segments"][si][hi]["events"][ei]
            e["entering"] = [e["entering"], e["entering"] + 1]
            return None
        return False
    add("election_of_two_seats", two_seats, "event_shape")

    def early_effect(q):
        # the post-election hash on a header between the election block and its finalizing header
        for si, hi, ei in _events(q, "elect"):
            seg = q["segments"][si]
            e = seg[hi]["events"][ei]
            if hi + 1 >= len(seg):
                return False
            cur, sq = chain["tables"][seg[hi]["height"] - 1][:2]
            cur = dict(cur)
            cur.pop(e["leaving"], None)
            cur[e["entering"]] = e["key"]
            seg[hi + 1]["set_hash"] = table_hash(proof["binding"], sq + 1, cur)
            return None
        return False
    add("effect_before_the_election_block_is_final", early_effect, "set_hash_mismatch")

    def move_election(q):
        # an election on a header that does not open a round
        for si, hi, ei in _events(q, "elect"):
            seg = q["segments"][si]
            for j in range(hi + 1, len(seg)):
                if seg[j]["round"] == seg[j - 1]["round"]:
                    seg[j]["events"].append(seg[hi]["events"][ei])
                    return None
            return False
        return False
    add("election_not_on_a_round_start", move_election, "election_not_round_start")

    def after_target_noise(q):
        s = q["segments"][last]
        s[-1]["mhpf"] = s[-1]["height"]
    add("previous_forged_height_not_below_height", after_target_noise, "tally")

    def old_key(q):
        # a header after a rotation took effect, signed with the key that was replaced
        for si, hi, ei in _events(q, "rotate"):
            ev = q["segments"][si][hi]["events"][ei]
            evh = q["segments"][si][hi]["height"]
            before = chain["tables"][evh - 1][0].get(ev["account"])
            for sj in range(si, len(q["segments"])):
                for h in q["segments"][sj]:
                    if h["height"] > evh and h["producer"] == ev["account"] \
                            and chain["tables"][h["height"] - 1][0].get(ev["account"]) == ev["key"] and before:
                        h["key"] = before
                        return None
        return False
    add("old_key_after_the_rotation", old_key, "key_mismatch")
    # ---- edits of the link between headers (not re-linked) ----

    def fork_header(q):
        # a header of the same height and round with other content, correctly identified and pointing to
        # the real previous header, in the middle of the last segment: the next header names the original
        s = q["segments"][last]
        cand = [i for i in range(1, len(s) - 1) if s[i]["height"] != q["target"]]
        if not cand:
            return False
        i = cand[len(cand) // 2]
        s[i]["salt"] = 1
        s[i]["id"] = header_id(s[i])
    add("header_from_another_fork", fork_header, "link", links=False)

    def wrong_prev(q):
        s = q["segments"][last]
        cand = [i for i in range(1, len(s)) if s[i]["height"] != q["target"]]
        if not cand:
            return False
        i = cand[len(cand) // 2]
        s[i]["prev"] = "00" * 32
        s[i]["id"] = header_id(s[i])
    add("previous_block_id_not_the_previous_header", wrong_prev, "link", links=False)

    def stale_id(q):
        s = q["segments"][last]
        cand = [i for i in range(len(s)) if s[i]["height"] != q["target"]]
        if not cand:
            return False
        s[cand[len(cand) // 2]]["salt"] = 1        # content changed, identifier left as it was
    add("identifier_not_the_hash_of_the_header", stale_id, "header_id", links=False)

    def other_target_id(q):
        s = q["segments"][last]
        t = q["target"]
        for h in s:
            if h["height"] != t:
                q["target_id"] = h["id"]
                return None
        return False
    add("target_named_by_the_id_of_another_block", other_target_id, "target_id", links=False)

    def first_off_the_trusted_point(q):
        s = q["segments"][0]
        if s[0]["height"] != q["trust"]["height"] + 1:
            return False
        s[0]["prev"] = "00" * 32
        s[0]["id"] = header_id(s[0])
        relink(q)
    add("first_header_not_on_the_trusted_block", first_off_the_trusted_point, "link", links=False)

    def other_trusted_id(q):
        s = q["segments"][0]
        if s[0]["height"] != q["trust"]["height"] + 1:
            return False
        q["trust"]["id"] = "ff" * 32
    add("trusted_block_id_differs", other_trusted_id, "link", links=False)
    return out


def proof_sizes(proof: Dict) -> Dict:
    """Byte figures of a proof: signed headers (header + 3,312-byte ML-DSA-65 witness) at the 249-byte
    header with the set hash, at the 217-byte header without, and at the 161-byte header of the PQ line
    for comparison, plus the distinct public keys the headers name (1,952 bytes each). Events, inclusion
    proofs and authorizations are not counted: their encoding is not frozen."""
    hdrs = sum(len(s) for s in proof["segments"])
    keys = {h["key"] for s in proof["segments"] for h in s} | {k for _, k in proof["trust"]["table"]}
    w, kb = 3312, 1952
    return {"headers": hdrs, "segments": len(proof["segments"]), "distinct_keys": len(keys),
            "bytes_249": hdrs * (249 + w) + len(keys) * kb, "bytes_217": hdrs * (217 + w) + len(keys) * kb,
            "bytes_161_pq_line": hdrs * (161 + w) + len(keys) * kb}
