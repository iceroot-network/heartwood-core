"""The closed form of the election outcomes used by m2.qnt against setchange.election_check.

For every set of N seated validators among R registered, every set of validators that are not eligible,
every split of that set into jailed and resigned validators and every ranking, the result of
`election_check` (no pending change, a check round) must lie in the closed form of the order of the specification, and
every element of the closed form must be produced by some ranking.

The order is that of docs/finality.md section 11, "One seat": a jailed seated validator leaves first (the
lowest-ranked of them, so over all rankings any of them), the best-ranked eligible validator outside the
set enters, and nothing is recorded when there is none; only without a jailed seated validator does a seated
validator that is not eligible for another reason (resigned) leave, the last of them in the ranking;
only without one does the lowest-ranked seated validator outside the top eligible ones leave.

m2.qnt keeps one flag per validator (its `jail` variable) for "not eligible", and its closed form is the
one of this check for the splits in which every ineligible validator is of one kind (all jailed, or all
resigned); its text is not changed. Over all rankings the set of results of such a split is the same
whichever of the two kinds the validators are. The splits that mix the two kinds (the first member
jailed and the rest resigned, and the other way round) are the ones the order of the specification refines: there the
closed form has the jailed seated validators only as leavers. The check fails against the rule that pools
the jailed with the others (`--pooled` runs that rule in place of the reference's, to show it).

    python3 -I conform_election.py [--n 4 --r 6] [--pooled]
"""
import argparse
import itertools
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "finality-ref"))
from finality_ref.params import Params  # noqa: E402
from finality_ref.setchange import election_check  # noqa: E402


def closed_form(seated, jailed, resigned, reg):
    """The set of results over all rankings, written from the text: the leavers are the jailed seated
    validators if there are any, else the other seated validators that are not eligible; the entrant is any
    eligible validator outside the set; with no entrant nothing is recorded. With no validator that is not
    eligible in the set, any seated validator may leave for any eligible one outside the set."""
    inel = set(jailed) | set(resigned)
    pool = [v for v in reg if v not in seated and v not in inel]
    js = [v for v in seated if v in jailed]
    others = [v for v in seated if v in inel]
    leavers = js or others
    if leavers:
        return {None} if not pool else {(l, e) for l in leavers for e in pool}
    return {None} | {(l, e) for l in seated for e in pool}


def pooled(rnd, p, ranking, seated, jailed, eligible, pending):
    """The rule that pools them: every seated validator that is not eligible in one pool."""
    pos = {v: i for i, v in enumerate(ranking)}
    elig = [v for v in ranking if v in set(eligible)]
    pool = [v for v in elig if v not in seated]
    bad = [v for v in seated if v not in set(eligible)]
    if bad:
        return (max(bad, key=lambda v: pos[v]), pool[0]) if pool else None
    return election_check(rnd, p, ranking, seated, jailed, eligible, pending)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=4)
    ap.add_argument("--r", type=int, default=6)
    ap.add_argument("--pooled", action="store_true", help="run the pooled rule in place of election_check")
    a = ap.parse_args(argv)
    rule = pooled if a.pooled else election_check
    p = Params(seats=a.n, election_check_rounds=1)
    reg = list(range(a.r))
    rankings = list(itertools.permutations(reg))
    cases = mixed = 0
    for seated in itertools.combinations(reg, a.n):
        for k in range(a.r + 1):
            for bad in itertools.combinations(reg, k):
                inel = set(bad)
                splits = [(inel, set())]
                if inel:
                    first = {min(inel)}
                    splits += [(set(), inel), (first, inel - first), (inel - first, first)]
                    # one jailed seated validator and the rest resigned, wherever the seat is
                    splits += [({v}, inel - {v}) for v in sorted(inel)]
                seen = []
                for jailed, resigned in splits:
                    if (jailed, resigned) in seen:
                        continue
                    seen.append((jailed, resigned))
                    want = closed_form(set(seated), jailed, resigned, reg)
                    got = set()
                    for rk in rankings:
                        got.add(rule(0, p, rk, list(seated), sorted(jailed & set(seated)),
                                     [v for v in rk if v not in inel], None))
                    cases += 1
                    mixed += bool(jailed & set(seated)) and bool((inel - jailed) & set(seated))
                    if got != want:
                        print("DIFFERENT", seated, sorted(jailed), sorted(resigned), "python only:",
                              sorted(map(str, got - want)), "closed form only:", sorted(map(str, want - got)))
                        return 1
    print("closed form equals the rule over all rankings: %d (seated, jailed, resigned) cases, %d of them with a seated "
          "jailed and another seated validator that is not eligible, N=%d R=%d" % (cases, mixed, a.n, a.r))
    return 0


if __name__ == "__main__":
    sys.exit(main())
