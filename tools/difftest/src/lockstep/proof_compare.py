"""The reference's side of `difftest finality compare proof --count N --seed S`.

For each of N worlds drawn from the seed the reference draws a chain (a seated set of 4 to 7 validators, rotations and
elections, stalls, missed slots), builds honest proofs of some of its blocks from the start and from a trusted point in
its middle (some asked with the successor extension), and the edits of `authchain.broken_variants` that apply to each
honest proof, and judges every proof with `proofchain.verify`. One JSON record per proof goes to standard output, in the
shape of a `verify_proof` record of V-F6 (`input` with the parameters, the binding and the proof; `output` with the
verdict and the finalizing height of the full replay):

    python3 -I -B proof_compare.py SEED COUNT [FIRST]

The Rust side reads the records and judges each through the plain core of the proof rules; reason, cause, finalizing
height and successor point must be the reference's. Plain values only: no key, no signature and no wire byte is involved,
the edits change the records' fields (the forms that need a signature are the Rust test lists').
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "..", "finality-ref")))

from finality_ref import authchain as ac, proofchain as pc          # noqa: E402
from finality_ref.params import scaled                              # noqa: E402
from finality_ref.rng import Rng                                    # noqa: E402

TARGETS = 3             # the targets of one world
EDITS = 8               # the edits of one honest proof


def world(seed, index):
    """The chain of a world and the generator that drew it."""
    word = hashlib.sha256(("%s:%d" % (seed, index)).encode()).digest()
    rng = Rng(int.from_bytes(word[:8], "big"))
    n = 4 + rng.below(4)
    p = scaled(n, election_check_rounds=1 + rng.below(3))
    rounds = 8 + rng.below(12)
    rot, el, st = {}, {}, {}
    for r in range(1, rounds):
        if rng.chance(250):
            a = rng.below(n)
            rot[r] = [(a, "a%d.%d" % (a, r))]
        if rng.chance(300):
            el[r] = (rng.below(n), n + rng.below(3))
        if rng.chance(120):
            st[r] = rng.sample(list(range(n)), rng.below(n // 3 + 2))
    return p, ac.gen_chain(rng, p, rounds, rotations=rot, elections=el, stall=st, miss=rng.below(100)), rng


def pdict(p):
    return {"seats": p.seats, "reach": p.reach, "round_slots": p.round_slots,
            "election_check_rounds": p.election_check_rounds}


def record(name, p, ch, proof, verdict, full):
    return {"name": name, "input": {"params": pdict(p), "binding": ch["binding"], "proof": proof},
            "output": dict(verdict, full_replay_height=full)}


def records(seed, index):
    p, ch, rng = world(seed, index)
    top = len(ch["headers"])
    trusts = [ac.initial_trust(p)]
    if ch["fin"][-1] > 4:
        try:
            trusts.append(ac.trust_at(ch, 1 + rng.below(ch["fin"][-1])))
        except ValueError:
            pass
    out = []
    for ti, trust in enumerate(trusts):
        first = trust["height"] + 1
        targets = [t for t in range(first, top + 1) if ac.final_height_of(ch, t) is not None]
        if not targets:
            continue
        for _ in range(TARGETS):
            t = targets[rng.below(len(targets))]
            for successor in (False, True) if rng.chance(300) else (False,):
                try:
                    proof = ac.build_proof(ch, trust, t, successor=successor)
                except ValueError:
                    continue
                v = pc.verify(proof, p, ch["binding"])
                full = ac.final_height_of(ch, t)
                if not v["ok"] or v["finalizing_height"] != full:
                    raise SystemExit("the reference refuses its own honest proof: world %s:%d target %d: %s" % (seed, index, t, v))
                name = "world %s:%d trust %d target %d%s" % (seed, index, trust["height"], t, " successor" if successor else "")
                out.append(record(name + ", honest", p, ch, proof, v, full))
                variants = ac.broken_variants(proof, p, ch)
                for _ in range(min(EDITS, len(variants))):
                    vname, q, reason = variants.pop(rng.below(len(variants)))
                    w = pc.verify(q, p, ch["binding"])
                    if w["ok"] or w["reason"] != reason:
                        raise SystemExit("the reference gives another verdict for its own edit: %s %s: %s" % (name, vname, w))
                    out.append(record("%s, edited: %s" % (name, vname), p, ch, q, w, full))
    return out


def main(argv):
    seed, count = argv[0], int(argv[1])
    first = int(argv[2]) if len(argv) > 2 else 0
    for index in range(first, first + count):
        for r in records(seed, index):
            sys.stdout.write(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
