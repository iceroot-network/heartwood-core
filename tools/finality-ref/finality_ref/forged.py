"""Branches that an attacker with some of the trusted table's keys can show a verifier (specification section 15, "What the
verifier takes from the proof"; FIN-PLAN 3.11 and 6.1).

An attacker holds `k` seats' consensus keys, at most `N - T` of them (the faulty bound of finality's safety). It starts a
branch from a final block of the honest chain and shows a proof that a block of that branch is final. What it can write is
what a header says (a set hash, events) and what it can sign (blocks of its own keys). Everything here is plain data in the
form of the honest proofs: the headers are identified and linked as an honest header is, the keys are the table's, and the only
departures from an honest chain are the claims: a table hash of seats that never changed, events the chain never recorded.
No signature or byte is edited: a signature is a flag of the model (section 15: the verdicts of the signature, the inclusion
and the possession are the Rust side's), so the forged forms with real signatures are built by the Rust tests where the
rules allow them.
"""
import contextlib
from typing import Dict, List, Optional

from . import proofchain as pc
from .params import Params
from .proofchain import header_id, table_hash
from .setchange import is_check_round
from .tally import Tally


class Branch:
    """Headers of a branch that starts at a trusted point. `claimed` is the table whose hash the next header names; the keys
    that sign are the claimed table's."""

    def __init__(self, p: Params, binding: Dict, trust: Dict):
        self.p, self.binding, self.trust = p, binding, trust
        self.headers: List[Dict] = []
        self.claimed: Dict[int, str] = {int(a): str(k) for a, k in trust["table"]}
        self.seq = int(trust["seq"])
        self.prev = str(trust["id"])
        self.height = int(trust["height"])
        self.own: Dict[int, int] = {}

    def add(self, rnd: int, producer: int, events=(), claimed: Optional[Dict[int, str]] = None, seq: Optional[int] = None,
            key: Optional[str] = None) -> Dict:
        if claimed is not None:
            self.claimed = dict(claimed)
        if seq is not None:
            self.seq = seq
        self.height += 1
        hd = {"height": self.height, "round": rnd, "producer": producer, "key": key if key is not None else self.claimed[producer],
              "mhpf": self.own.get(producer, 0), "set_hash": table_hash(self.binding, self.seq, self.claimed),
              "events": list(events), "prev": self.prev, "salt": 0}
        hd["id"] = self.prev = header_id(hd)
        self.own[producer] = self.height
        self.headers.append(hd)
        return hd

    def finalizing_height(self, target: int) -> Optional[int]:
        """The height of the header at which the branch's own tally makes `target` final, or None."""
        first = self.headers[0]["height"]
        t = Tally.anchored(self.p, first - 1, list(self.trust_table()))
        for h in self.headers:
            t.apply(h["height"], h["producer"], h["mhpf"])
            if t.finalized >= target:
                return h["height"]
        return None

    def trust_table(self):
        return [int(a) for a, _ in self.trust["table"]]

    def proof(self, target: int, cuts=()) -> Dict:
        """The proof the attacker shows for `target`: the whole branch as one segment, or cut into segments after the
        header heights in `cuts`."""
        segs, cur = [], []
        for h in self.headers:
            cur.append(h)
            if h["height"] in cuts:
                segs.append(cur)
                cur = []
        if cur:
            segs.append(cur)
        tid = next(h["id"] for h in self.headers if h["height"] == target)
        return {"binding": self.binding, "trust": self.trust, "target": target, "target_id": tid, "segments": segs}


def fast_change_branch(p: Params, binding: Dict, trust: Dict, attackers: List[int], rounds: int, mode: str,
                       first_round: Optional[int] = None) -> Branch:
    """`attackers` (at most N - T seats) produce, each once per round, for `rounds` rounds from the round after the trusted
    point's, and the first block of every round records an election, as the fast-change attack of FIN-PLAN 6.1 would:
    mode "effect_ahead": every election's seat change is shown in the table hash of the next round at once (ahead of the gate);
    mode "honest_hash": the table hash is the honest one throughout; mode "single": one election, at the first round, honest hash;
    mode "check_rounds": an election at the first block of every check round only, honest hash."""
    b = Branch(p, binding, trust)
    table = dict(b.claimed)
    r0 = first_round if first_round is not None else int(trust["round"]) + 1
    seats = sorted(table)
    fresh = max(seats) + 1
    for i in range(rounds):
        rnd = r0 + i
        for j, a in enumerate(attackers):
            events = []
            if j == 0 and (mode in ("effect_ahead", "honest_hash") or (mode == "single" and i == 0)
                           or (mode == "check_rounds" and is_check_round(rnd, p))):
                leaving = [x for x in seats if x not in attackers][i]
                events = [{"t": "elect", "leaving": leaving, "entering": fresh + i, "key": "a%d.0" % (fresh + i), "auth": True}]
            if j == 0 and mode == "effect_ahead" and i:
                # the seat change of the election of the round before, shown at once
                prev_leaving = [x for x in seats if x not in attackers][i - 1]
                table.pop(prev_leaving, None)
                table[fresh + i - 1] = "a%d.0" % (fresh + i - 1)
                b.add(rnd, a, events, claimed=table, seq=b.seq + 1)
            else:
                b.add(rnd, a, events)
    return b


@contextlib.contextmanager
def authorization_dropped():
    """The reference with its authorization verdict removed (the mutation of FIN-PLAN 3.11: what the tally alone would
    accept). Used to show that the authorization carries the refusal of a forged proof and nothing else does."""
    saved = pc.judge
    pc.judge = lambda account, rec, signers: None
    try:
        yield
    finally:
        pc.judge = saved


def progressive_replacement(p: Params, binding: Dict, trust: Dict, attackers: List[int], victims: List[int], rounds: int,
                            first_round: Optional[int] = None) -> Branch:
    """The attackers' first block carries one key update for each victim (an honest account whose record the attackers do not
    hold; the update's signers are the attackers' key, not the victim's record). From the next round the victims' seats hold
    the attackers' new keys, which the branch shows in its table hash and signs with: attackers and victims together are a
    threshold of keys of the verifier's table, and the branch's tally finalizes its first block."""
    b = Branch(p, binding, trust)
    r0 = first_round if first_round is not None else int(trust["round"]) + 1
    stolen = {v: "atk.%d" % v for v in victims}
    updates = [{"t": "rotate", "account": v, "key": stolen[v], "inclusion": True, "possession": True, "signers": ["atk.signer"]}
               for v in victims]
    for j, a in enumerate(attackers):
        b.add(r0, a, updates if j == 0 else [])
    taken = dict(b.claimed)
    taken.update(stolen)
    for i in range(1, rounds):
        for a in list(attackers) + list(victims):
            b.add(r0 + i, a, claimed=taken)
    return b
