"""Command line: `python3 -m finality_ref <command>`.

    vectors write DIR     write every vector class and the manifest
    vectors check DIR     regenerate in memory and compare byte for byte (exit 1 on a difference)
    best-case             print the best-case finality lag for IceRoot's and Lisk's parameters
    proof-size [RUNS]     size of the signed-header suffix of a finality proof over random chains
    proof-check [SEEDS]   honest proofs against the full replay and every data edit, over random chains
    cold-start [SEEDS]    check that a tally started cold at any header gives the full replay's finalizing header above it
    pq-sizes              signed-header and suffix sizes with the PQ signature
    proofchain-size       bytes of proofs with authenticated history on 53 seats, by number of authority events
    calibrate [RUNS]      mean finality lag at 101 validators (threshold 68) and at 53 (threshold 36)
    mutation-score [N]    run the vector check against small mutations of the reference, N at a time
    real-answer           judge a node's answers of /finality/proof, one JSON input per line on standard input
                          (realanswer.py), one verdict per line on standard output
"""
import os
import sys

from . import chains, vectors
from .params import ICEROOT, LISK, scaled


def best_case(p):
    n = p.seats
    last, hs = {}, []
    for h in range(1, 4 * n + 1):
        v = (h - 1) % n
        hs.append((v, last.get(v, 0), 0))
        last[v] = h
    r = chains.replay(p, hs)
    first = next(i + 1 for i, f in enumerate(r["finalized"]) if f >= 1)
    return first - 1


def main(argv):
    if len(argv) >= 3 and argv[0] == "vectors" and argv[1] in ("write", "check"):
        d = argv[2]
        if argv[1] == "write":
            files = vectors.write(d)
            for k, v in sorted(files.items()):
                print("%-16s %9d bytes" % (k, len(v)))
            return 0
        bad = vectors.check(d)
        print("vectors match" if not bad else "MISMATCH: " + ", ".join(bad))
        return 1 if bad else 0
    if argv and argv[0] == "best-case":
        for name, p in (("iceroot", ICEROOT), ("lisk", LISK)):
            print("%s seats=%d threshold=%d best-case lag=%d" % (name, p.seats, p.threshold, best_case(p)))
        return 0
    if argv and argv[0] == "calibrate":
        return calibrate(int(argv[1]) if len(argv) > 1 else 60)
    if argv and argv[0] == "mutation-score":
        from . import mutation
        return mutation.main(argv[1:])
    if argv and argv[0] == "proof-check":
        return proof_check(int(argv[1]) if len(argv) > 1 else 300)
    if argv and argv[0] == "cold-start":
        return cold_start(int(argv[1]) if len(argv) > 1 else 400)
    if argv and argv[0] == "pq-sizes":
        return pq_sizes()
    if argv and argv[0] == "proofchain-size":
        return proofchain_size()
    if argv and argv[0] == "real-answer":
        from . import realanswer
        return realanswer.main(sys.stdin, sys.stdout)
    if argv and argv[0] == "proof-size":
        return proof_size(int(argv[1]) if len(argv) > 1 else 100)
    print(__doc__)
    return 2


def proof_size(runs):
    """For every block of rounds 4 to 9 of random chains, the number of headers from the block to
    the one that finalizes it, and the bytes of that suffix (signed headers only, then with a
    complete table of 53 raw keys). Authenticated history, key framing and set records are not
    in these figures."""
    from . import proof
    from .rng import Rng
    profiles = {"all online": {}, "5 offline": {"offline": 5}, "17 offline": {"offline": 17},
                "10 percent missed": {"miss": 100}}
    for name, prof in profiles.items():
        prof = dict(prof, rounds=12)
        lags = []
        for seed in range(runs):
            hs = chains.gen_headers(Rng(1000 + seed), ICEROOT, prof)
            fin = chains.replay(ICEROOT, hs)["finalized"]
            first = {}
            for i, f in enumerate(fin):
                first.setdefault(f, i + 1)
            for h in range(3 * 53, min(9 * 53, len(hs))):
                for f in range(h, len(fin) + 1):
                    if f in first:
                        lags.append(first[f] - h)
                        break
        if not lags:
            print("%-18s no block became final" % name)
            continue
        lags.sort()
        pick = lambda q: lags[min(len(lags) - 1, int(q * len(lags)))]
        row = [pick(0.5), pick(0.99), lags[-1]]
        print("%-18s blocks=%d lag (blocks) median=%d p99=%d max=%d | suffix bytes with set hash: median=%d p99=%d max=%d | "
              "without: median=%d max=%d | plus 53 raw keys (max): %d" % (
                  (name, len(lags)) + tuple(row)
                  + tuple(proof.suffix_bytes(x) for x in row)
                  + (proof.suffix_bytes(row[0], False), proof.suffix_bytes(row[2], False),
                     proof.suffix_bytes(row[2]) + proof.key_table_bytes())))
    return 0


def calibrate(runs):
    """Mean lag, in blocks, between a block and the block that finalizes it, with a fresh random
    order every round and no missed slots: best case 2T-1; the original protocol reports 135 for
    the best case and about 155 in expectation at 101 validators."""
    from .rng import Rng
    for name, p, n_runs in (("101 validators, threshold 68", LISK, runs), ("53 validators, threshold 36", ICEROOT, 3 * runs)):
        n, rounds = p.seats, 10
        first_lags, all_lags = [], []
        for seed in range(n_runs):
            hs = chains.gen_headers(Rng(7000 + seed), p, {"rounds": rounds})
            fin = chains.replay(p, hs)["finalized"]
            first = {}
            for i, f in enumerate(fin):
                first.setdefault(f, i + 1)

            def lag(h):
                for f in range(h, len(fin) + 1):
                    if f in first:
                        return first[f] - h
                return None
            for r in range(3, rounds - 3):
                x = lag(r * n + 1)
                if x is not None:
                    first_lags.append(x)
            for h in range(3 * n, 7 * n):
                x = lag(h)
                if x is not None:
                    all_lags.append(x)
        print("%s: best case %d, mean lag of the first block of a round %.1f, mean over all blocks %.1f (%d runs)" % (
            name, best_case(p), sum(first_lags) / len(first_lags), sum(all_lags) / len(all_lags), n_runs))
    return 0


def pq_sizes():
    from . import proof
    f = proof.pq_figures()
    print("signed header: " + ", ".join("%s %d" % kv for kv in f["signed_header"].items()))
    print("key table of 53 ML-DSA-65 keys: %d bytes" % f["key_table_bytes"])
    for r in f["suffix"]:
        print("lag %3d (%3d headers): PQ line %7d | no set hash %7d | set hash %7d bytes" % (
            r["lag"], r["headers"], r["pq_line_161"], r["no_set_hash_217"], r["set_hash_249"]))
    return 0


def proofchain_size():
    """53 seats, rotations of 1 account per round and an election every second round, a target near the
    end of the chain, trust at the start: the suffix, the authority segments and the keys, in bytes. The
    event encodings (inclusion proofs, authorizations) are not counted."""
    from . import authchain as ac, proofchain as pc
    from .params import Params
    from .rng import Rng
    p = Params(election_check_rounds=2)
    print("authority events before the target | headers | segments | distinct keys | bytes (249 / 217 / 161)")
    for rot, el in ((0, 0), (1, 0), (4, 0), (0, 1), (0, 3), (8, 3)):
        rounds = 16
        rotations = {2 + 2 * i: [(i, "a%d.1" % i)] for i in range(rot)}
        elections = {2 + 4 * i: (i, 53 + i) for i in range(el)}
        ch = ac.gen_chain(Rng(5), p, rounds, rotations=rotations, elections=elections)
        top = ch["fin"][-1]
        proof = ac.build_proof(ch, ac.initial_trust(p), top - 5)
        assert pc.verify(proof, p, ch["binding"])["ok"]
        z = ac.proof_sizes(proof)
        print("%2d rotations, %d elections | %5d | %d | %3d | %d / %d / %d" % (
            rot, el, z["headers"], z["segments"], z["distinct_keys"], z["bytes_249"], z["bytes_217"], z["bytes_161_pq_line"]))
    return 0


def cold_start(seeds):
    """For random chains (offline validators, missed slots, branch switches, Byzantine producers, stalls)
    and several start heights s, compare the header at which each height j >= s becomes final in the full
    replay with the same in a tally started cold at s (anchor s - 1, nothing known before)."""
    from .rng import Rng
    from .params import scaled
    from .tally import Tally
    cases = diffs = 0
    for seed in range(seeds):
        rng = Rng(seed * 7 + 3)
        n = 4 + rng.below(6)
        p = scaled(n)
        prof = {"rounds": 6 + rng.below(8), "offline": rng.below(n // 3 + 1), "miss": rng.below(200),
                "switch": rng.below(300), "byz": rng.below(n // 3 + 1),
                "stalls": [[1, 3, rng.below(n // 3 + 1)]] if rng.chance(300) else []}
        hs = chains.gen_headers(rng, p, prof)
        full = Tally.anchored(p, 0, range(n))
        fin_full = []
        for i, (v, m, _) in enumerate(hs):
            full.apply(i + 1, v, m)
            fin_full.append(full.finalized)

        def first_at(fins, j):
            return next((i + 1 for i, f in enumerate(fins) if f >= j), None)
        for s in range(1, len(hs) + 1, max(1, len(hs) // 9)):
            cold = Tally.anchored(p, s - 1, range(n))
            fc = []
            for i in range(s - 1, len(hs)):
                cold.apply(i + 1, hs[i][0], hs[i][1])
                fc.append(cold.finalized)
            for j in range(s, len(hs) + 1, 3):
                cases += 1
                if first_at(fin_full, j) != first_at(fin_full[:s - 1] + fc, j):
                    diffs += 1
    print("%d start and height pairs over %d chains: %d differences" % (cases, seeds, diffs))
    return 1 if diffs else 0


def proof_check(seeds):
    """Random chains of 4 to 7 seats with rotations (first and last block of a round), elections, stalls and
    missed slots. For the start of the chain and two trusted points in the middle, and about ten targets
    each: build the honest proof, verify it against the full replay, then apply every data edit and require
    the stated refusal."""
    import collections
    from . import authchain as ac, proofchain as pc
    from .params import scaled
    from .rng import Rng
    honest = edits = 0
    bad = collections.Counter()
    kinds = collections.Counter()
    for seed in range(seeds):
        rng = Rng(seed)
        n = 4 + rng.below(4)
        p = scaled(n, election_check_rounds=1 + rng.below(3))
        rounds = 8 + rng.below(14)
        rot, rlast, el, st = {}, {}, {}, {}
        for r in range(1, rounds):
            if rng.chance(250):
                a = rng.below(n)
                rot[r] = [(a, "a%d.%d" % (a, r))]
            if rng.chance(300):
                el[r] = (rng.below(n), n + rng.below(3))
            if rng.chance(120):
                st[r] = rng.sample(list(range(n)), rng.below(n // 3 + 2))
        for r in range(1, rounds):
            if rng.chance(200):
                a = rng.below(n)
                rlast[r] = [(a, "b%d.%d" % (a, r))]
        ch = ac.gen_chain(rng, p, rounds, rotations=rot, rotations_last=rlast, elections=el, stall=st,
                          miss=rng.below(100))
        trusts = [ac.initial_trust(p)]
        top_final = ch["fin"][-1]
        if top_final > 4:
            for t0 in (rng.below(top_final) + 1, rng.below(top_final) + 1):
                try:
                    trusts.append(ac.trust_at(ch, t0))
                except ValueError:
                    pass
        top = len(ch["headers"])
        for tr in trusts:
            for t in range(tr["height"] + 1, top + 1, max(1, top // 10)):
                if ac.final_height_of(ch, t) is None:
                    continue
                proof = ac.build_proof(ch, tr, t)
                v = pc.verify(proof, p, ch["binding"])
                if not v["ok"] or v["finalizing_height"] != ac.final_height_of(ch, t):
                    bad[("honest", v["reason"])] += 1
                    continue
                honest += 1
                for name, q, reason in ac.broken_variants(proof, p, ch):
                    w = pc.verify(q, p, ch["binding"])
                    edits += 1
                    kinds[name] += 1
                    if w["ok"] or w["reason"] != reason:
                        bad[(name, reason, w["reason"])] += 1
    print("%d honest proofs equal to the full replay, %d edited proofs (%d kinds), %d wrong verdicts" % (
        honest, edits, len(kinds), sum(bad.values())))
    for k, c in sorted(bad.items(), key=str):
        print("  ", k, c)
    return 1 if bad else 0
