"""The scripted chains of the measurement corpus (see `measurechain.py` for the script format).

Every chain is a plain list of valid operations in chain time.  Three validators hold the seats (labels v0 to v2,
names validatoraa to validatorac) unless a chain says otherwise; voters are a to e, payout addresses p0 and p1.
Each function returns one script; `ALL` lists them in corpus order.  The text of `about` says what the chain shows.
"""

from __future__ import annotations

from typing import Dict, List, Optional

R = 10**18
H = 3_600
D = 86_400
W = 7 * D

VOTERS = ["a", "b", "c", "d", "e"]
BASE = {"a": 1_000_000 * R, "b": 2_000_000 * R, "c": 3_000_000 * R, "d": 1_500_000 * R, "e": 500_000 * R,
        "p0": 400 * R, "p1": 400 * R, "q": 400 * R, "v0": 400 * R, "v1": 400 * R, "v2": 400 * R}


def script(name: str, about: str, end: int, events: List[dict], accounts: Optional[Dict[str, int]] = None, seats: int = 3,
           block_time: int = H, down: Optional[List[dict]] = None, asof: Optional[List[int]] = None,
           donations: Optional[list] = None, report: Optional[List[str]] = None) -> dict:
    s = {"name": name, "about": about, "seats": seats, "block_time": block_time,
         "accounts": dict(BASE if accounts is None else accounts), "events": events, "end": end,
         "asof": asof or [end], "down": down or []}
    if donations:
        s["donations"] = donations
    if report:
        s["report"] = report
    return s


def vote(at: int, who: str, *entries) -> dict:
    return {"at": at, "kind": "vote", "who": who, "entries": [[v, bp] for v, bp in entries]}


def declare(at: int, v: str, bp: int, days: int, payout: str, memo: str = "") -> dict:
    return {"at": at, "kind": "declare", "validator": v, "bp": bp, "days": days, "payout": payout, "memo": memo}


def pay(at: int, frm: str, v: str, start: int, voter: str, pct: int) -> dict:
    return {"at": at, "kind": "pay", "from": frm, "validator": v, "interval_start": start, "voter": voter, "pct": pct}


def transfer(at: int, frm: str, outputs: list, memo: str = "") -> dict:
    return {"at": at, "kind": "transfer", "from": frm, "outputs": outputs, "memo": memo}


def memo(at: int, v: str, text: str) -> dict:
    return {"at": at, "kind": "memo", "validator": v, "memo": text}


def votes_for(v: str, voters: List[str], at: int = H) -> List[dict]:
    return [vote(at, who, (v, 10_000)) for who in voters]


# ---- the chains ---------------------------------------------------------------------------------------------------------


def daily_basic() -> dict:
    ev = votes_for("v0", ["a", "b", "c"]) + [declare(3 * H, "v0", 2000, 1, "p0")]
    for s in range(2 * D, 7 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, who, 105) for who in "abc"]
    return script("daily-basic", "daily terms of 20 percent; three voters; every interval but the last is paid in full "
                  "inside its grace window; the as-of blocks show settling and closed intervals", 9 * D, ev,
                  asof=[4 * D + 12 * H, 9 * D])


def weekly_basic() -> dict:
    ev = votes_for("v0", ["a", "b", "c"]) + [declare(3 * H, "v0", 1000, 7, "p0")]
    ev += [pay(2 * W + 2 * H, "p0", "v0", W, who, 110) for who in "abc"]
    ev += [pay(3 * W + 2 * H, "p0", "v0", 2 * W, who, 105) for who in "ab"]
    ev += [pay(4 * W + 2 * H, "p0", "v0", 3 * W, who, 50) for who in "abc"]
    return script("weekly-basic", "weekly terms of 10 percent; week 1 paid in full, week 2 paid to two of three "
                  "voters, week 3 paid at half, week 4 not paid", 36 * D, ev, asof=[25 * D, 36 * D])


def terms_change_daily() -> dict:
    ev = votes_for("v0", ["a", "b", "c"]) + [declare(3 * H, "v0", 1000, 1, "p0"),
                                             declare(4 * D + 5 * H, "v0", 4000, 1, "p1")]
    for s in range(2 * D, 6 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, who, 105) for who in "abc"]
    for s in range(6 * D, 10 * D, D):
        ev += [pay(s + D + 2 * H, "p1", "v0", s, who, 50) for who in "abc"]
    return script("terms-change-daily", "a second daily declaration made inside an interval takes effect at the next "
                  "interval grid point 24 hours later, with another share and payout address", 13 * D, ev,
                  asof=[7 * D, 13 * D])


def daily_to_weekly() -> dict:
    ev = votes_for("v0", ["a", "b", "c"]) + [declare(3 * H, "v0", 2000, 1, "p0"),
                                             declare(3 * D + 5 * H, "v0", 2000, 7, "p0")]
    for s in range(2 * D, 7 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, who, 105) for who in "abc"]
    ev += [pay(2 * W + 2 * H, "p0", "v0", W, who, 105) for who in "abc"]
    return script("daily-to-weekly", "daily terms, then a weekly declaration: five daily intervals, then weeks from "
                  "day 7 (the worked timeline of the specification)", 24 * D, ev, asof=[10 * D, 24 * D])


def weekly_to_daily() -> dict:
    ev = votes_for("v0", ["a", "b", "c"]) + [declare(3 * H, "v0", 1500, 7, "p0"),
                                             declare(9 * D + 2 * H, "v0", 1500, 1, "p0")]
    ev += [pay(2 * W + 2 * H, "p0", "v0", W, who, 105) for who in "abc"]
    for s in range(2 * W, 2 * W + 3 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, who, 105) for who in "abc"]
    return script("weekly-to-daily", "weekly terms, then a daily declaration that is effective inside a weekly "
                  "interval and so applies from the next one", 20 * D, ev, asof=[16 * D, 20 * D])


def superseded_weekly() -> dict:
    ev = votes_for("v0", ["a", "b", "c"]) + [declare(D + 3 * H, "v0", 3000, 7, "p1"),
                                             declare(D + 9 * H, "v0", 1000, 1, "p0")]
    for s in range(3 * D, 8 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, who, 105) for who in "ab"]
    return script("superseded-weekly", "a weekly declaration whose first interval start is later than that of a "
                  "later daily declaration is never in force: the latest declaration in block order that is "
                  "effective wins", 11 * D, ev, asof=[11 * D])


def payout_switch() -> dict:
    ev = votes_for("v0", ["a", "b", "c"]) + [declare(3 * H, "v0", 2000, 1, "p0"),
                                             declare(4 * D + H, "v0", 2000, 1, "p1")]
    ev += [pay(4 * D + 2 * H, "p0", "v0", 3 * D, who, 105) for who in "abc"]
    ev += [pay(6 * D + 2 * H, "p0", "v0", 5 * D, who, 105) for who in "ab"]     # p0 still pays the last p0 interval
    ev += [pay(7 * D + 2 * H, "p1", "v0", 6 * D, who, 105) for who in "abc"]
    ev += [pay(7 * D + 5 * H, "p0", "v0", 6 * D, "c", 105)]                     # p0 is not the payout address of day 6
    return script("payout-switch", "the payout address changes with the terms: a payment counts only for intervals "
                  "of the address that sent it", 10 * D, ev, asof=[6 * D + 12 * H, 10 * D])


def never_paid() -> dict:
    ev = votes_for("v0", ["a", "b", "c", "d"]) + [declare(3 * H, "v0", 2500, 1, "p0")]
    return script("never-paid", "terms of 25 percent and no payment at all: every closed interval shows a shortfall",
                  8 * D, ev, asof=[5 * D, 8 * D])


def no_voters() -> dict:
    ev = [declare(3 * H, "v0", 2500, 1, "p0"), transfer(2 * D + 3 * H, "p0", [["a", R]])]
    return script("no-voters", "terms and forged blocks but no vote for the validator: owed is above zero, every "
                  "expected share is zero, the ratio is one and a payment to a non-voter credits nothing", 6 * D, ev,
                  asof=[6 * D])


def partial_payouts() -> dict:
    ev = votes_for("v0", VOTERS) + [declare(3 * H, "v0", 2000, 1, "p0")]
    for s in range(2 * D, 7 * D, D):
        ev += [pay(s + D + H, "p0", "v0", s, "a", 105), pay(s + D + H, "p0", "v0", s, "b", 40),
               pay(s + 2 * D + H, "p0", "v0", s, "d", 105)]       # c is never paid; d is paid after the window
        if s >= 4 * D:
            ev.append(pay(s + D + 3 * H, "p0", "v0", s, "e", 105))
    return script("partial-payouts", "full payments, a payment of 40 percent, a voter never paid, a voter paid only "
                  "after the grace window and a voter paid from the third interval on", 10 * D, ev,
                  asof=[7 * D + 6 * H, 10 * D])


def window_edges() -> dict:
    ev = votes_for("v0", VOTERS) + [declare(3 * H, "v0", 2000, 1, "p0")]
    for s in range(2 * D, 6 * D, D):
        ev += [pay(s + 2 * H, "p0", "v0", s, "a", 105),               # a payment inside the interval itself counts
               pay(s + D, "p0", "v0", s, "b", 105),                   # the first instant of the grace period
               pay(s + 2 * D - H, "p0", "v0", s, "c", 105),           # the last slot of the receipt window
               pay(s + 2 * D, "p0", "v0", s, "d", 105)]               # the end of the window: not part of it
    return script("window-edges", "payments at the instants around the receipt window [start, start + 2 length): "
                  "inside the interval, at its end, in the last slot and at the closing instant", 9 * D, ev,
                  asof=[9 * D])


def overlap_spill() -> dict:
    ev = votes_for("v0", ["a", "b", "c"]) + [declare(3 * H, "v0", 2000, 1, "p0")]
    for s in range(2 * D, 6 * D, D):
        ev += [pay(s + D + H, "p0", "v0", s, "a", 300)]               # three times the share, inside two windows
        ev += [pay(s + D + 5 * H, "p0", "v0", s, "b", 100)]
    ev += [pay(7 * D + H, "p0", "v0", 6 * D, "c", 250)]
    return script("overlap-spill", "a payment that is larger than one interval's share is credited to the oldest "
                  "interval whose window holds it and what is left to the next one; what is left after the last "
                  "such interval credits nobody", 9 * D, ev, asof=[7 * D + 12 * H, 9 * D])


def non_voters() -> dict:
    ev = votes_for("v0", ["a", "b"]) + [vote(H, "c", ("v1", 10_000))] + [declare(3 * H, "v0", 2000, 1, "p0"),
                                                                      declare(3 * H, "v1", 1000, 1, "p1")]
    for s in range(2 * D, 5 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, "a", 60)]
        ev += [transfer(s + D + 3 * H, "p0", [["c", 3 * R], ["d", R], ["p0", R]])]    # voters of another validator, non-voters, itself
        ev += [pay(s + D + 4 * H, "p0", "v0", s, "b", 105)]
        ev += [transfer(s + D + 5 * H, "q", [["a", 5 * R], ["b", 5 * R]])]            # another sender: not the payout address
    return script("non-voters", "payments to a voter of another validator, to a non-voter and to the payout address "
                  "itself, and payments by an address that is not the declared payout address, next to ordinary "
                  "payments", 8 * D, ev, asof=[8 * D])


def own_wallets() -> dict:
    accounts = dict(BASE, v0=3_000_000 * R, v1=1_000_000 * R)
    ev = [vote(H, "a", ("v0", 10_000)),
          transfer(H, "v0", [["w1", 400_000 * R], ["w2", 200_000 * R]]),
          transfer(H, "v1", [["w3", 300_000 * R]]),
          declare(3 * H, "v0", 3000, 1, "p0"),
          vote(5 * H, "w1", ("v0", 10_000)), vote(5 * H, "w2", ("v0", 5000), ("v1", 5000)), vote(5 * H, "w3", ("v1", 10_000))]
    for s in range(2 * D, 6 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, who, 105) for who in ("a", "w1", "w2")]
    return script("own-wallets", "the validator's own funded wallets vote for it: the self-funded vote share of "
                  "each validator, and payments to the wallets as to any voter", 9 * D, ev, accounts=accounts,
                  asof=[3 * D, 9 * D])


def funding_timing() -> dict:
    ev = [vote(H, "a", ("v0", 10_000)), vote(H, "b", ("v0", 10_000)), vote(2 * H, "c", ("v0", 10_000)),
          declare(3 * H, "v0", 2000, 1, "p0"),
          transfer(2 * D + 4 * H, "v1", [["b", R]]),                    # another validator funds b: not a funding of v0
          transfer(3 * D + 4 * H, "v0", [["a", R]]),                    # funded after the vote
          transfer(5 * D + 4 * H, "v0", [["c", 2 * R], ["d", R]])]      # d does not vote
    return script("funding-timing", "an address counts as funded once the validator has sent it ROOT in a block "
                  "at or before the snapshot; funding by another validator or of a non-voter does not count", 7 * D, ev,
                  asof=[2 * D, 3 * D + 2 * H, 3 * D + 5 * H, 5 * D + 4 * H, 7 * D])


def two_validators() -> dict:
    ev = [vote(H, "a", ("v0", 5000), ("v1", 5000)), vote(H, "b", ("v0", 3333), ("v1", 6667)),
          vote(H, "c", ("v0", 10_000)), vote(H, "d", ("v1", 10_000)), vote(H, "e", ("v0", 1), ("v1", 9999)),
          declare(3 * H, "v0", 2000, 1, "p0"), declare(3 * H, "v1", 1000, 7, "p1")]
    for s in range(2 * D, 5 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, who, 100) for who in "abce"]
        ev += [pay(s + D + 3 * H, "p0", "v0", s, "c", 20)]
    ev += [pay(2 * W + 2 * H, "p1", "v1", W, who, 105) for who in "abde"]
    ev += [pay(3 * W + 2 * H, "p1", "v1", 2 * W, who, 30) for who in "abde"]
    return script("two-validators", "two validators with different terms and voters split over both with odd basis "
                  "points, so that leftover units fall to the first names", 24 * D, ev, asof=[12 * D, 24 * D])


def weights_move() -> dict:
    ev = [vote(H, "a", ("v0", 10_000)), vote(H, "b", ("v0", 10_000)), vote(H, "c", ("v0", 5000), ("v1", 5000)),
          vote(H, "d", ("v1", 10_000)), declare(3 * H, "v0", 2000, 1, "p0"),
          vote(3 * D + 7 * H, "a", ("v1", 10_000)),                     # a leaves v0 in the middle of day 3
          vote(4 * D + 11 * H, "b"),                                     # b withdraws its vote
          transfer(5 * D + 5 * H, "c", [["d", 2_500_000 * R]]),          # c hands most of its balance to d
          vote(6 * D + 13 * H, "e", ("v0", 10_000))]                     # e joins late
    for s in range(2 * D, 8 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, who, 100) for who in "abce"]
    return script("weights-move", "voters change their votes and balances inside intervals: expected shares follow "
                  "the time-weighted weight sampled at each round snapshot", 11 * D, ev, asof=[7 * D + 6 * H, 11 * D])


def threshold_whale() -> dict:
    accounts = dict(BASE, big=4_900_000 * R)
    ev = [vote(H, "big", ("v0", 10_000)), vote(H, "a", ("v0", 10_000)), vote(H, "b", ("v0", 10_000)),
          declare(3 * H, "v0", 2000, 1, "p0"),
          transfer(3 * D + 5 * H, "treasury", [["big", 300_000 * R]]),   # above 5 percent of the supply: no weight
          transfer(5 * D + 5 * H, "big", [["c", 400_000 * R]])]         # back below the threshold
    for s in range(2 * D, 7 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, who, 100) for who in ("a", "b", "big")]
    return script("threshold-whale", "a voter whose balance passes the supply threshold carries no weight until it "
                  "is back below it", 9 * D, ev, accounts=accounts, asof=[5 * D, 9 * D])


def validator_down() -> dict:
    ev = votes_for("v0", ["a", "b"]) + votes_for("v1", ["c", "d"]) + [
        declare(3 * H, "v0", 2000, 1, "p0"), declare(3 * H, "v1", 2000, 1, "p1")]
    for s in range(2 * D, 9 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, who, 105) for who in "ab"]
        ev += [pay(s + D + 2 * H, "p1", "v1", s, who, 100) for who in "cd"]
    down = [{"validator": "v1", "from": 3 * D, "to": 5 * D}, {"validator": "v2", "from": 6 * D + 7 * H, "to": 6 * D + 12 * H},
            {"validator": "v0", "from": 8 * D, "to": 8 * D + 6 * H}]
    return script("validator-down", "validators that stop forging: missed slots, a smaller pool in the intervals "
                  "of the outage, and the reliability figure once seven days of seated history exist", 12 * D, ev,
                  down=down, asof=[6 * D, 9 * D, 12 * D])


def reliability_windows() -> dict:
    ev = votes_for("v0", ["a", "b"]) + [declare(3 * H, "v0", 2000, 7, "p0")]
    down = [{"validator": "v1", "from": 10 * D, "to": 12 * D}, {"validator": "v0", "from": 50 * D, "to": 50 * D + 12 * H},
            {"validator": "v2", "from": 100 * D, "to": 101 * D}, {"validator": "v1", "from": 104 * D, "to": 104 * D + 6 * H}]
    return script("reliability-windows", "one long chain with outages at days 10, 50, 100 and 104: the 30, 90 and 365 "
                  "day figures differ by what their windows hold", 120 * D, ev, down=down,
                  asof=[8 * D, 35 * D, 60 * D, 110 * D, 120 * D], report=["v0", "v1", "v2"])


def late_joiner() -> dict:
    accounts = dict(BASE, v3=400 * R)
    ev = [vote(H, "c", ("v0", 10_000)), vote(H, "b", ("v1", 10_000)), vote(H, "a", ("v2", 10_000)),
          declare(3 * H, "v0", 2000, 1, "p0"),
          {"at": 2 * D, "kind": "register", "validator": "v3"},
          vote(2 * D + 2 * H, "d", ("v3", 10_000)),                      # v3 outranks v2 and takes its seat
          vote(10 * D + 5 * H, "d", ("v2", 10_000)),                     # v2 takes the seat back
          vote(10 * D + 5 * H, "e", ("v2", 10_000))]
    return script("late-joiner", "a validator registered on day 2 takes a seat from another; the other regains it "
                  "on day 10: seat periods that do not touch, and a figure that appears only after seven days "
                  "seated", 18 * D, ev, accounts=accounts, asof=[6 * D, 9 * D + 12 * H, 12 * D, 18 * D])


def short_history() -> dict:
    ev = votes_for("v0", ["a", "b"]) + [declare(3 * H, "v0", 2000, 1, "p0")]
    return script("short-history", "seven days of seated history to the second: just below and exactly at the "
                  "minimum, with one slot missed", 9 * D, ev,
                  down=[{"validator": "v1", "from": 4 * D, "to": 4 * D + 3 * H}],
                  asof=[W - H, W, W + H, 9 * D])


def declarations_memos() -> dict:
    ok = "iceroot:decl:v1 operator=Example%20Operator host=Example%20Hosting country=DE"
    ev = votes_for("v0", ["a", "b"]) + [
        {"at": D, "kind": "declare", "validator": "v0", "bp": 1000, "days": 1, "payout": "p0", "memo": ok},
        memo(2 * D, "v0", "iceroot:decl:v1 country=de"),                           # unparsed: does not apply
        memo(3 * D, "v1", "iceroot:decl:v1 operator=A operator=B"),                # unparsed (repeated field)
        memo(3 * D + H, "v1", "iceroot:decl:v1 host=a.example.org"),              # parsed, not complete
        memo(4 * D, "v1", "iceroot:decl:v1"),                                      # parsed, declares nothing
        memo(5 * D, "v0", "iceroot:decl:v1 country=FR"),                           # replaces the old one entirely
        memo(5 * D + H, "v0", "hello"),                                            # not a declaration
        memo(6 * D, "v2", "iceroot:decl:v1 operator=A%20B host=C%20D country=US"),
        memo(7 * D, "v2", "iceroot:decl:v2 operator=A"),                           # another version: unparsed
        transfer(7 * D, "a", [["b", R]], memo="iceroot:decl:v1 country=NL"),      # not a validator's memo
        transfer(8 * D, "v2", [["a", R]], memo="iceroot:decl:v1 operator=%E2%82%AC")]   # a transfer carries it
    return script("declarations-memos", "identity declarations of three validators: the newest parsed memo applies "
                  "and replaces the older one entirely; unparsed memos are listed and do not apply; a memo of a "
                  "non-validator is not a declaration", 10 * D, ev, asof=[2 * D + H, 4 * D + 12 * H, 10 * D])


def resigned_validators() -> dict:
    accounts = dict(BASE, v3=400 * R)
    ev = [vote(H, "a", ("v0", 10_000)), vote(H, "b", ("v1", 10_000)), vote(H, "c", ("v0", 10_000)),
          {"at": H, "kind": "register", "validator": "v3"},
          vote(2 * H, "d", ("v3", 5000), ("v2", 5000)),
          declare(3 * H, "v0", 2000, 1, "p0"),
          {"at": 3 * D, "kind": "resign", "validator": "v0", "resign_kind": 0},          # temporary: not ranked
          {"at": 6 * D, "kind": "resign", "validator": "v0", "resign_kind": 2},          # revoked: ranked again
          memo(8 * D, "v1", "iceroot:decl:v1 operator=Before"),
          {"at": 8 * D, "kind": "resign", "validator": "v1", "resign_kind": 1},          # permanent, memo before it counts
          memo(8 * D + H, "v1", "iceroot:decl:v1 operator=After"),                        # after it: not a declaration
          memo(9 * D, "v1", "iceroot:decl:v1 country=NO")]
    for s in range(2 * D, 8 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, who, 105) for who in "ac"]
    return script("resigned-validators", "a validator resigns temporarily (no weight, no expected shares while not "
                  "ranked) and revokes the resignation; another resigns permanently, and only memos up to and "
                  "including that block are declarations", 12 * D, ev, accounts=accounts, asof=[4 * D, 7 * D, 12 * D])


def sparse_snapshots() -> dict:
    accounts = {k: v for k, v in BASE.items() if k in VOTERS + ["p0"]}
    accounts["v0"] = 400 * R
    ev = votes_for("v0", ["a", "b", "c"]) + [declare(3 * H, "v0", 2000, 1, "p0")]
    for s in range(2 * D, 8 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, who, 100) for who in "abc"]
    return script("sparse-snapshots", "53 seats and hourly slots: a round lasts more than two days, so a daily "
                  "interval holds zero or one snapshot and the validator forges once in 53 slots; an interval "
                  "without a snapshot has no expected share", 20 * D, ev, accounts=accounts, seats=53,
                  asof=[7 * D, 20 * D], report=["v0", "v1", "v52"])


def donations_chain() -> dict:
    ev = votes_for("v0", ["a", "b", "c"]) + [declare(3 * H, "v0", 2500, 1, "p0")]
    for s in range(2 * D, 6 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, who, 105) for who in "abc"]
    return script("donations", "two donation recipients of 5 percent each: the pool is the forger payout after "
                  "donations", 8 * D, ev, donations=[["0d" * 32, 500], ["0e" * 32, 500]], asof=[8 * D])


def busy_blocks() -> dict:
    ev = votes_for("v0", ["a", "b", "c"]) + [declare(3 * H, "v0", 2000, 1, "p0")]
    t = 2 * H
    while t < 8 * D:
        for frm, to in (("a", "b"), ("b", "c"), ("c", "a")):
            ev.append(transfer(t, frm, [[to, 1_000 + t // H]]))
        t += H
    for s in range(2 * D, 6 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, who, 105) for who in "abc"]
    return script("busy-blocks", "blocks that carry transactions: the producer's share of the fees is part of the "
                  "pool", 9 * D, ev, asof=[9 * D])


def window_thirty_days() -> dict:
    ev = votes_for("v0", ["a", "b", "c"]) + [declare(3 * H, "v0", 1500, 1, "p0")]
    for s in range(2 * D, 42 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, who, 105) for who in "abc"]
    return script("window-thirty-days", "daily intervals for eighty days, paid in full for the first forty only: "
                  "the 30, 90 and 365 day summaries and the payouts record of the vote library", 80 * D, ev,
                  asof=[45 * D, 80 * D], report=["v0"])


def weekly_overlap() -> dict:
    ev = votes_for("v0", ["a", "b"]) + [declare(3 * H, "v0", 2000, 7, "p0")]
    ev += [pay(W + 2 * H, "p0", "v0", W, "a", 70), pay(2 * W + 2 * H, "p0", "v0", W, "a", 300),
           pay(2 * W + 4 * H, "p0", "v0", 2 * W, "b", 100), pay(3 * W + 2 * H, "p0", "v0", 2 * W, "a", 100)]
    return script("weekly-overlap", "weekly windows overlap by a whole interval: a large payment covers its own "
                  "week and the next", 30 * D, ev, asof=[24 * D, 30 * D])


def shared_payout() -> dict:
    ev = [vote(H, "a", ("v0", 10_000)), vote(H, "b", ("v1", 10_000)), vote(H, "c", ("v0", 5000), ("v1", 5000)),
          declare(3 * H, "v0", 2000, 1, "p0"), declare(3 * H, "v1", 2000, 1, "p0")]
    for s in range(2 * D, 6 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, "a", 105), pay(s + D + 2 * H, "p0", "v1", s, "b", 105),
               pay(s + D + 3 * H, "p0", "v0", s, "c", 105)]       # one payment to c, a voter of both validators
    return script("shared-payout", "two validators declare the same payout address: a payment from it is credited "
                  "to the intervals of each validator the payee votes for, once for each, and a voter of both is "
                  "paid once and shown as paid by both", 9 * D, ev, asof=[6 * D, 9 * D])


def one_unit_voter() -> dict:
    # t holds exactly the fee of a vote with two entries and one base unit more: after the vote it holds 1 unit,
    # which the split gives to the first entry and nothing to the second
    accounts = dict(BASE, t=39_968_750_000_000_001)
    ev = [vote(H, "a", ("v0", 10_000)), vote(H, "b", ("v1", 10_000)), vote(2 * H, "t", ("v0", 5000), ("v1", 5000)),
          declare(3 * H, "v0", 2000, 1, "p0"), declare(3 * H, "v1", 2000, 1, "p1")]
    for s in range(2 * D, 5 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, who, 100) for who in "at"]
        ev += [pay(s + D + 2 * H, "p1", "v1", s, "b", 100)]
    return script("one-unit-voter", "a voter with one base unit splits 50/50 over two validators: the unit goes to "
                  "the first entry, the second validator has no weight from it and does not count it as a voter",
                  8 * D, ev, accounts=accounts, asof=[6 * D, 8 * D])


def late_declaration() -> dict:
    ev = [vote(H, "a", ("v0", 10_000)), vote(H, "b", ("v0", 10_000)), vote(H, "c", ("v1", 10_000)),
          vote(2 * D + 5 * H, "c", ("v0", 10_000)), vote(3 * D + 7 * H, "a", ("v1", 10_000)),
          transfer(4 * D + 3 * H, "b", [["d", 500_000 * R]]), vote(4 * D + 4 * H, "d", ("v0", 10_000)),
          declare(5 * D + H, "v0", 2000, 1, "p0")]
    for s in range(7 * D, 11 * D, D):
        ev += [pay(s + D + 2 * H, "p0", "v0", s, who, 100) for who in "bcd"]
    return script("late-declaration", "the first declaration comes on day 5, after voters moved: weights from before "
                  "it are known at the first interval, which starts a day after the declaration", 13 * D, ev,
                  asof=[8 * D, 13 * D])


ALL = [daily_basic, weekly_basic, terms_change_daily, daily_to_weekly, weekly_to_daily, superseded_weekly, payout_switch,
       never_paid, no_voters, partial_payouts, window_edges, overlap_spill, non_voters, own_wallets, funding_timing,
       two_validators, weights_move, threshold_whale, validator_down, reliability_windows, late_joiner, short_history,
       declarations_memos, resigned_validators, sparse_snapshots, donations_chain, busy_blocks, window_thirty_days,
       weekly_overlap, shared_payout, one_unit_voter, late_declaration]
