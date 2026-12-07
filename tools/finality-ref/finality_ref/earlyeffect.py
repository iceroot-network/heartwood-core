"""The effect of an election read before the election block is final, and the entrant that no one binds (specification
section 15): the reference's own chains and branches for both.

The verifier reads an election's effect from the set hash of a header that opens a round, whether or not it holds the election
block final yet; the entrant adds no votes until the header that seats it is final in the segment. Two things follow, and both are
built here from the reference's own encoder (plain values, no edit after the headers are identified):

* `gate_chain`: the chains on which the silent seat of a key update holds an election's finality a round behind the chain's effect,
  so that the chain's honest effect header names the table after the election before the verifier's count holds the election block
  final (four and five seats, two elections, an entrant's key update near the second).
* `forged_elections`: branches in which a prover puts an election of its own choice on a real, final round-opening block (the event
  is bound by nothing) and shows the effect with its own headers above the finalized height. The forged entrant is seated and adds
  no votes: nothing is final earlier than the prover's own seat alone makes it (`control`, the same branch with no election).
"""
import copy
from typing import Dict, Iterator, Optional, Tuple

from . import authchain as ac, proofchain as pc
from .params import Params, scaled
from .proofchain import header_id, table_hash
from .rng import Rng
from .setchange import is_check_round


def gate_chain(n: int, seed: int) -> Optional[Tuple[Params, Dict]]:
    """The chain of `n` (4 or 5) seats and `seed` with two elections and an entrant's key update near the second, or None when the
    seed gives fewer than two effects."""
    p = scaled(n, election_check_rounds=1)
    rng = Rng(seed * 13 + n)
    er = 4 + rng.below(4)
    rr = er - 1 - rng.below(2)
    stall = {}
    for r in range(er - 1, er + 3):
        if rng.below(3) == 0:
            stall[r] = [rng.below(n)]
    kw = {"txs_last" if rng.below(2) else "txs": {rr: [("rotate", 5, "a5.1")]}}
    try:
        ch = ac.gen_chain(Rng(seed), p, 14, records=True, elections={2: (0, 5), er: (1, 6)}, stall=stall,
                          miss=rng.below(20) / 100, **kw)
    except Exception:
        return None
    return (p, ch) if len(ch["effects"]) >= 2 else None


def early_effects(chain: Dict) -> int:
    """How many of the chain's effects the verifier reads before it holds the election block final: the effect header names the
    table after the election while the verifier's count (`vfin`) has not yet reached the election's height."""
    n = 0
    for _, h, lv, en in chain["effects"]:
        height = next((x["height"] for x in chain["headers"] if any(e["t"] == "elect" and e["entering"] == en for e in x["events"])), None)
        fin = ac.final_height_of(chain, height) if height is not None else None
        if fin is None or h <= fin:
            n += h <= (fin or 0)
    return n


def forged_elections(chain: Dict, p: Params, entering: int = 9, key: str = "k9", headers: int = 14) -> Iterator[Dict]:
    """Every fork of the chain in which the prover's seat 1 puts a forged election (seat 2 leaves, `entering` enters under `key`)
    on a real round-opening block that is final before the fork, and shows the effect from the fork on with its own headers and
    the entrant's. Yields {target, honest, election, fork, proof, control}: the proof of `target` (`honest` its finalizing height on
    the chain) and the same fork with the prover's seat alone and no election."""
    hs = chain["headers"]
    trust = ac.initial_trust(p, records=True)
    for target in range(4, 30):
        F = ac.final_height_of(chain, target)
        if F is None:
            continue
        for E in range(2, target):
            h = hs[E - 1]
            if h["round"] <= hs[E - 2]["round"] or not is_check_round(h["round"], p) or h["events"]:
                continue
            fin = ac.final_height_of(chain, E)
            if fin is None or fin >= F:
                continue
            x = next((hh["height"] for hh in hs if hh["round"] > hs[fin - 1]["round"]), None)
            if x is None or x > F:
                continue
            table, seq, pend, el = chain["tables"][x - 2]
            if pend or el is not None or 2 not in table:
                continue
            seg = [copy.deepcopy(hh) for hh in hs[:x - 1]]
            seg[E - 1]["events"] = [{"t": "elect", "leaving": 2, "entering": entering, "key": key, "auth": True}]
            after = dict(table)
            del after[2]
            after[entering] = key
            own: Dict[int, int] = {}
            for hh in hs[:x - 1]:
                own[hh["producer"]] = hh["height"]
            prev, rnd = seg[-1]["id"], hs[x - 1]["round"]
            for i in range(headers):
                prod = 1 if i % 2 == 0 else entering
                hd = {"height": x + i, "round": rnd + i // 2, "producer": prod, "key": after[prod], "mhpf": own.get(prod, 0),
                      "set_hash": table_hash(chain["binding"], seq + 1, after), "events": [], "prev": prev, "salt": 9}
                hd["id"] = prev = header_id(hd)
                own[prod] = x + i
                seg.append(hd)
            q = {"binding": chain["binding"], "trust": copy.deepcopy(trust), "target": target, "target_id": hs[target - 1]["id"],
                 "segments": [seg]}
            seg2 = [copy.deepcopy(hh) for hh in hs[:x - 1]]
            own2: Dict[int, int] = {}
            for hh in hs[:x - 1]:
                own2[hh["producer"]] = hh["height"]
            prev2 = seg2[-1]["id"]
            for i in range(headers):
                hd = {"height": x + i, "round": rnd + i // 2, "producer": 1, "key": table[1], "mhpf": own2.get(1, 0),
                      "set_hash": table_hash(chain["binding"], seq, table), "events": [], "prev": prev2, "salt": 9}
                hd["id"] = prev2 = header_id(hd)
                own2[1] = x + i
                seg2.append(hd)
            yield {"target": target, "honest": F, "election": E, "fork": x, "proof": q,
                   "control": dict(q, segments=[seg2])}
