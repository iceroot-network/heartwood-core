"""The silent seat (specification section 15): branches in which a prover forges a key update of an unbound seat above the
finalized height, built by the reference's own encoder.

A seat that entered by election is unbound: the verifier holds no record of it that the chain binds, so it judges the seat's
updates on their inclusion and possession only, and the seat's headers add no votes while such an update is in force and its
block is not yet final. A prover that holds the keys of some seats (`byz`) can then put, in a block of its own above the
finalized height, a consensus-key update of an unbound seat to a key it holds, signed by any key (`signers`: a key of its
choice, or the record of another account). The block's inclusion and possession verdicts are true: the forged transaction is
in the forger's own block and the forger holds the new key. Every header after the fork is the prover's: its own seats and,
once the update is in force, the unbound seat under the forged key. Honest validators never sign that branch.

What the branch must give: the target's finalizing height unchanged (the fork lies above it),
or `target_not_final`, and never a height below the honest one. `option_one` gives the same branch with the forged key carried
as the seat's record (a verifier that carried a record for the seat): there the forged key counts, and the finalizing height can fall below the
honest one, which shows what the rule prevents.

Plain values only: the headers are identified and linked as an honest header is; no signature or byte is edited (a signature is
a flag of the model, the byte forms are the Rust test encoder's).
"""
import copy
from typing import Dict, List

from .proofchain import header_id, table_hash


def forged_branch(chain: Dict, proof: Dict, x: int, byz: int, seat: int, key: str, signers: List[str],
                  headers: int = 12) -> Dict:
    """The honest `proof` up to height `x - 1`, then the prover's branch from `x`: a header of `byz` that carries the forged
    update of `seat` to `key` (signed by `signers`), a second header of `byz` in the same round (so that the update is in force
    from the next round), then `headers` more that alternate the unbound seat under `key` and `byz`, two to a round."""
    q = copy.deepcopy(proof)
    last = q["segments"][-1]
    keep = [h for h in last if h["height"] < x]
    if not keep or keep[-1]["height"] != x - 1:
        raise ValueError("the fork must lie inside the last segment")
    q["segments"][-1] = keep
    table, seq = dict(chain["tables"][x - 2][0]), chain["tables"][x - 2][1]
    if chain["tables"][x - 2][2]:
        raise ValueError("a fork with key updates pending is not modelled")
    own: Dict[int, int] = {}
    for h in chain["headers"][:x - 1]:
        own[h["producer"]] = h["height"]
    prev, rnd = keep[-1]["id"], chain["headers"][x - 1]["round"]
    binding = chain["binding"]

    def add(producer, rnd, events, signing):
        nonlocal prev
        height = keep[-1]["height"] + 1 if not added else added[-1]["height"] + 1
        hd = {"height": height, "round": rnd, "producer": producer, "key": signing, "mhpf": own.get(producer, 0),
              "set_hash": table_hash(binding, seq, table), "events": events, "prev": prev, "salt": 7}
        hd["id"] = prev = header_id(hd)
        own[producer] = height
        added.append(hd)

    added: List[Dict] = []
    ev = {"t": "rotate", "account": seat, "key": key, "inclusion": True, "possession": True, "signers": list(signers)}
    add(byz, rnd, [ev], table[byz])
    add(byz, rnd, [], table[byz])
    table[seat] = key
    for i in range(headers):
        r = rnd + 1 + i // 2
        producer = seat if i % 2 == 0 else byz
        add(producer, r, [], table[producer])
    q["segments"][-1] = keep + added
    return q


def option_one(proof: Dict, seat: int, signers: List[str]) -> Dict:
    """The same proof with the forged update's signers carried as the seat's record (a verifier that carried a record for the seat)."""
    q = copy.deepcopy(proof)
    rec = {"form": 1, "keys": list(signers)} if len(signers) == 1 else {"form": 2, "keys": list(signers)}
    q["trust"]["records"] = [[a, rec if a == seat else r] for a, r in q["trust"]["records"]]
    return q

