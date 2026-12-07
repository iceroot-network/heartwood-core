"""Writes vote_weights.txt: random accounts with votes and balances, and the weights the reference
model (tools/idref) computes at a snapshot. Run from anywhere:
    python3 -B gen_vote_weights.py [SEED [COUNT]] > vote_weights.txt

The first line that is not a comment is "universe <name> ...". A case is one line:

    nv=<n> status=<digits>   the first n names are registered validators, holder byte i + 1, with
                             the status digit of the same position (0 active, 1 resigned
                             temporarily, 2 resigned permanently)
    issued=<u128> burned=<u128>   ROOT's counters (the supply S is their difference)
    voters=<byte>:<balance>:<vote>;...  accounts that are not validators, with a ROOT balance and a
                             vote "<name index>=<basis points>,..." or "-"; a validator account is
                             named by its holder byte with the same fields
    weights=<name index>:<weight>,...   the model's weights by validator name, or "-"
    shares=<balance>:<bp>,... -> <share>,...   the split of the first voter's balance (the model's)

Votes need not be whole votes of the rules (20 to 53 entries): the weight function does not
read the count; every vote's basis points sum to 10,000.
"""
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "..", "..", "tools", "idref")))

from idref.model import (Account, ChainModel, Config, NameRec, ROOT, State, Validator,  # noqa: E402
                         split_shares)


def addr(byte):
    return bytes([byte]) * 32


def random_name(rng):
    if rng.random() < 0.5:
        return "".join(rng.choice("abc") for _ in range(rng.randint(1, 5)))
    return "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(rng.randint(1, 20)))


def random_vote(rng, nv):
    """A vote on validators 0..nv-1 (indices): bp summing to 10,000."""
    k = rng.choice([1, 2, 3, 5, 8, 13, 20, 53])
    k = min(k, nv)
    picks = sorted(rng.sample(range(nv), k))
    cuts = sorted(rng.sample(range(1, 10_000), k - 1)) if k > 1 else []
    bps = [b - a for a, b in zip([0] + cuts, cuts + [10_000])]
    return list(zip(picks, bps))


def random_balance(rng, supply):
    r = rng.random()
    if r < 0.1:
        return 0
    if r < 0.4:
        return rng.randint(1, 10_000)
    if r < 0.75:
        return rng.randint(1, supply // 40 or 1)
    # around the 5 % threshold
    threshold = supply * 500 // 10_000
    return max(0, threshold + rng.randint(-3, 3))


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 7
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 300
    rng = random.Random(seed)
    model = ChainModel(Config())
    universe = []
    seen = set()
    while len(universe) < 70:
        name = random_name(rng)
        if name not in seen:
            seen.add(name)
            universe.append(name)
    print(f"# vote weights of tools/idref, seed {seed}, {count} cases")
    print("universe " + " ".join(universe))
    for _ in range(count):
        nv = rng.randint(1, 60)
        st = State()
        statuses = []
        for i in range(nv):
            holder = addr(i + 1)
            status = rng.choices([0, 1, 2], [75, 12, 13])[0]
            statuses.append(status)
            name = universe[i].encode()
            st.names[name] = NameRec(holder=holder, registered=1)
            st.validators[holder] = Validator(account=holder, name=name, consensus=(b"", 0),
                                              node=(b"", 0), status=status)
        supply = rng.choice([10**26, rng.randint(10**5, 10**9), rng.randint(10**20, 10**27), 2**128 - 1])
        burned = min(rng.choice([0, 0, rng.randint(0, supply // 3)]), 2**128 - 1 - supply)
        issued = supply + burned
        st.supply[ROOT]["issued"] = issued
        st.supply[ROOT]["burned"] = burned
        fields = []
        used = set()
        first = None
        for v in range(rng.randint(0, 9)):
            if rng.random() < 0.12:
                byte = rng.randint(1, nv)  # a validator account (it may hold a vote only if resigned
                # permanently, but the model must give it no weight if it does, so we test that too)
            else:
                byte = 100 + v
            if byte in used:
                continue
            used.add(byte)
            balance = random_balance(rng, supply)
            vote = random_vote(rng, nv) if rng.random() < 0.85 else None
            acct = st.accounts.setdefault(addr(byte), Account())
            if balance:
                acct.balances[ROOT] = balance
            if vote:
                acct.vote = [(universe[i].encode(), bp) for i, bp in vote]
            text = ",".join(f"{i}={bp}" for i, bp in vote) if vote else "-"
            fields.append(f"{byte:02x}:{balance}:{text}")
            if first is None and vote:
                first = (balance, vote)
        weights = model.vote_weights(st)
        by_index = {universe.index(st.validators[a].name.decode()): w for a, w in weights.items() if w}
        wtext = ",".join(f"{i}:{w}" for i, w in sorted(by_index.items())) or "-"
        if first is None:
            shares_text = "-"
        else:
            balance, vote = first
            shares = split_shares(balance, [bp for _, bp in vote])
            shares_text = f"{balance}:" + ",".join(str(bp) for _, bp in vote) + " -> " + ",".join(map(str, shares))
        print(f"nv={nv} status={''.join(map(str, statuses))} issued={issued} burned={burned} "
              f"voters={';'.join(fields) or '-'} weights={wtext} shares={shares_text}")


if __name__ == "__main__":
    main()
