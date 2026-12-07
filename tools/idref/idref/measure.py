"""The reference of the indexer's measurements (docs/spec/indexer.md sections 5 to 8), written from the text alone.

Given the facts of a chain (blocks, round snapshots, transfers, declarations, memos) this module answers what
the validators portal and the vote library read: the declarations that apply (section 5), the terms timeline
and the payout intervals (6.1, 6.2), the pool, the owed amount and every voter's expected share (6.3, 6.4),
the receipts, credit and shortfall (6.5), the window figures (6.7), the self-funded vote share (7) and the
reliability figure (8).  It reads no Rust and no other module of this package: the facts are plain values
(`Chain` and what it holds), so a chain can come from the rules model (`measurechain.py`) or be written by hand
in a test.  All amounts are integers of the base unit; exact rational arithmetic (`Fraction`) is used until a
stated floor; time is chain time in seconds since the network epoch.

Where the specification is silent the choice made here is written beside the code as `SPEC POINT n` and listed
in `SPEC_POINTS`.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

DAY = 86_400
SEVEN_DAYS = 7 * DAY
PPM = 1_000_000
RELIABILITY_DAYS = (30, 90, 365)
GRACE_WINDOW_FACTOR = 2   # the receipt window of an interval is [start, start + 2 x length)

SPEC_POINTS = {
    1: "a transaction with an empty memo is not a candidate declaration; a non-empty memo that does not parse is "
       "recorded as unparsed (the text says 'every candidate memo' and the memo vectors judge the empty text unparsed)",
    2: "paid_total counts every ROOT output of a TRANSFER from the payout address to any other address in the "
       "receipt window, voter or not; an output to the payout address itself is not counted (6.5 says it is not a "
       "payment)",
    3: "funded_voters counts the directly funded addresses that carry weight (a share above 0) toward the "
       "validator at the snapshot",
    4: "a validator that is not ranked at a snapshot (resigned) has vote weight 0 at it, so its self-funded share "
       "there is 0 and it has no expected shares for the snapshot (6.4 says so; the provisional sentence of section 7 "
       "(funding-edges) carries it to the funding route)",
    5: "an account carries weight for a validator at a snapshot when its share toward the validator is above 0; "
       "the voters of a validator are those accounts",
}


# ---- the declaration memo (section 5) --------------------------------------------------------------------------

MEMO_PREFIX = "iceroot:decl:v1"
_MEMO = re.compile(r"iceroot:decl:v1(?: (?:operator|host|country)=(?:[A-Za-z0-9\-._~]|%[0-9A-Fa-f]{2})+)*")
_BAD_CATEGORIES = ("Cc", "Cf", "Zl", "Zp", "Zs")
MEMO_MAX_BYTES = 255


def _decode_value(raw: str) -> bytes:
    out = bytearray()
    i = 0
    while i < len(raw):
        if raw[i] == "%":
            out.append(int(raw[i + 1:i + 3], 16))
            i += 3
        else:
            out.append(ord(raw[i]))
            i += 1
    return bytes(out)


def _value_text(raw: str, name: str) -> Optional[str]:
    data = _decode_value(raw)
    if not 1 <= len(data) <= 64:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    for ch in text:
        if ch != " " and unicodedata.category(ch) in _BAD_CATEGORIES:
            return None
    if text[0] == " " or text[-1] == " ":
        return None
    if name == "country" and re.fullmatch(r"[A-Z]{2}", text) is None:
        return None
    return text


def parse_memo(text: str) -> dict:
    """{verdict: parsed|unparsed, fields, complete} of one memo (section 5)."""
    unparsed = {"verdict": "unparsed", "fields": {}, "complete": False}
    if not text.isascii() or len(text.encode("ascii")) > MEMO_MAX_BYTES or _MEMO.fullmatch(text) is None:
        return unparsed
    fields: Dict[str, str] = {}
    for part in text[len(MEMO_PREFIX):].split(" ")[1:]:
        name, raw = part.split("=", 1)
        if name in fields:
            return unparsed
        value = _value_text(raw, name)
        if value is None:
            return unparsed
        fields[name] = value
    return {"verdict": "parsed", "fields": fields, "complete": len(fields) == 3}


# ---- the facts of a chain ----------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Decl:
    """One SHARE_DECLARE of a validator, in block order (`index`)."""

    index: int          # the place in the validator's declarations, in block order (informational)
    height: int
    time: int
    share_bp: int
    days: int
    payout: str


@dataclass(frozen=True)
class BlockFact:
    height: int
    time: int
    producer: str       # the validator account
    payout: int         # the forger payout after donations and burned fees


@dataclass(frozen=True)
class Transfer:
    """A TRANSFER of ROOT: its outputs in order."""

    height: int
    time: int
    position: int
    sender: str
    outputs: Tuple[Tuple[str, int], ...]


@dataclass(frozen=True)
class MemoFact:
    height: int
    time: int
    position: int
    sender: str
    memo: str


@dataclass
class Snap:
    """The ranking of one round (votes.md section 4), as the measurements read it.

    `weights[v][voter]` is the share toward validator `v` of every voter that carries weight; only ranked
    validators (active ones) have an entry.  `rank` and `seated` are those of the ranked validators."""

    round: int
    height: int          # the block after which the snapshot was taken
    time: int            # the timestamp of that block
    weights: Dict[str, Dict[str, int]] = field(default_factory=dict)
    rank: Dict[str, int] = field(default_factory=dict)
    seated: Dict[str, bool] = field(default_factory=dict)

    def total(self, v: str) -> int:
        return sum(self.weights.get(v, {}).values())


@dataclass
class ValInfo:
    name: str
    registered: int = 1
    permanent_resignation: Optional[int] = None   # the height of the block of a permanent resignation
    statuses: List[Tuple[int, str]] = field(default_factory=lambda: [(1, "active")])   # (height, status) changes

    def status_at(self, height: int) -> str:
        """active, resigned_temporary or resigned_permanent after the block `height`."""
        known = [s for h, s in self.statuses if h <= height]
        return known[-1] if known else "unregistered"


@dataclass
class Chain:
    seats: int
    block_time: int
    validators: Dict[str, ValInfo]
    blocks: List[BlockFact]                  # heights 2 and up, in order
    snaps: List[Snap]                        # round 1 first
    transfers: List[Transfer] = field(default_factory=list)
    decls: Dict[str, List[Decl]] = field(default_factory=dict)
    memos: List[MemoFact] = field(default_factory=list)
    orders: Dict[int, List[str]] = field(default_factory=dict)   # round -> validator accounts in forging order
    genesis_time: int = 0

    def tip_height(self) -> int:
        return self.blocks[-1].height if self.blocks else 1

    def time_of(self, height: int) -> int:
        return self.genesis_time if height == 1 else self.blocks[height - 2].time

    def round_of(self, height: int) -> int:
        return (height - 1) // self.seats + 1


# ---- the snapshot of a state (votes.md sections 2 to 4) -------------------------------------------------------------


@dataclass
class SnapState:
    """What a snapshot reads from the state: the supply, the accounts' balances and votes, the validators."""

    supply: int
    threshold_bp: int
    seats: int
    balances: Dict[str, int]                              # account -> ROOT balance
    votes: Dict[str, List[Tuple[str, int]]]               # account -> [(validator name, basis points)] in body order
    validators: Dict[str, Tuple[str, int, bytes]]         # validator account -> (name, status 0|1|2, address bytes)
    names: Dict[str, str]                                 # validator name -> holder account


def _split(balance: int, bps: Sequence[int]) -> List[int]:
    shares = [balance * bp // 10_000 for bp in bps]
    for i in range(balance - sum(shares)):
        shares[i] += 1
    return shares


def snapshot_of(state: SnapState, round_no: int, height: int, time: int) -> Snap:
    threshold = state.supply * state.threshold_bp // 10_000
    weights: Dict[str, Dict[str, int]] = {v: {} for v, (_, status, _a) in state.validators.items() if status == 0}
    for voter, entries in state.votes.items():
        if not entries:
            continue
        info = state.validators.get(voter)
        if info is not None and info[1] != 2:
            continue                                    # a validator account carries no weight
        balance = state.balances.get(voter, 0)
        if balance > threshold:
            continue
        for (name, _bp), share in zip(entries, _split(balance, [bp for _, bp in entries])):
            holder = state.names.get(name)
            if holder is None or holder not in state.validators or share == 0:
                continue                                # SPEC POINT 5
            if holder in weights:                       # a validator that is not ranked carries no weight
                weights[holder][voter] = weights[holder].get(voter, 0) + share
    totals = {v: sum(w.values()) for v, w in weights.items()}
    ranked = sorted(weights, key=lambda v: (-totals[v], state.validators[v][2]))
    snap = Snap(round_no, height, time, weights)
    for index, v in enumerate(ranked):
        snap.rank[v] = index + 1
        snap.seated[v] = index < state.seats
    return snap


# ---- declarations (section 5) -------------------------------------------------------------------------------------


def declarations(chain: Chain, validator: str, height: int) -> dict:
    """Every candidate memo of the validator up to `height`, newest first, and the one that applies.

    A memo counts when its transaction's sender is the validator, in a block from the validator's registration
    to its permanent resignation (that block included)."""
    info = chain.validators[validator]
    last = info.permanent_resignation if info.permanent_resignation is not None else 2**32
    rows = []
    for m in chain.memos:
        if m.sender != validator or m.height > height or not info.registered <= m.height <= last:
            continue
        if m.memo == "":
            continue                                    # SPEC POINT 1
        verdict = parse_memo(m.memo)
        row = {"height": m.height, "time_seconds": m.time, "position": m.position, "memo": m.memo,
               "parsed": verdict["verdict"] == "parsed"}
        if row["parsed"]:
            row.update(verdict["fields"])
            row["complete"] = verdict["complete"]
        rows.append(row)
    rows.sort(key=lambda r: (r["height"], r["position"]), reverse=True)
    current = next((r for r in rows if r["parsed"]), None)
    return {"current": current, "all": rows}


# ---- the terms timeline and the intervals (6.1, 6.2) ----------------------------------------------------------------


def effective_from(time: int, days: int) -> int:
    """e_i = ceil((tau_i + 86,400) / D_i) x D_i."""
    d = days * DAY
    return -(-(time + DAY) // d) * d


def timeline(chain: Chain, validator: str, height: int) -> List[dict]:
    out = []
    for d in chain.decls.get(validator, []):
        if d.height > height:
            continue
        out.append({"height": d.height, "time_seconds": d.time, "share_basis_points": d.share_bp,
                    "interval_days": d.days, "payout_address": d.payout,
                    "effective_from_seconds": effective_from(d.time, d.days)})
    return out


def in_force(entries: Sequence[dict], t: int) -> Optional[dict]:
    """The latest declaration in block order whose effective time is at or before t."""
    found = None
    for e in entries:
        if e["effective_from_seconds"] <= t:
            found = e
    return found


def produce_intervals(entries: Sequence[dict], as_of: int) -> List[dict]:
    """The intervals ended by the as-of time `as_of`, in order (6.2)."""
    out = []
    c = 0
    while True:
        terms = in_force(entries, c)
        if terms is None:
            later = [e["effective_from_seconds"] for e in entries if e["effective_from_seconds"] > c]
            if not later:
                break
            c = min(later)
            continue
        length = terms["interval_days"] * DAY
        if c + length > as_of:
            break
        out.append({"start": c, "end": c + length, "length": length, "terms": terms})
        c += length
    return out


# ---- the measurement of one validator (6.3 to 6.5) ------------------------------------------------------------------


def _snaps_upto(chain: Chain, height: int) -> List[Snap]:
    return [s for s in chain.snaps if s.height <= height]


def _snaps_in(snaps: Sequence[Snap], start: int, end: int) -> List[Snap]:
    """The snapshots whose time lies in [start, end): the samples of one interval (6.4)."""
    return [sn for sn in snaps if start <= sn.time < end]


def _payments(chain: Chain, payer: str, height: int) -> List[Tuple[int, str, int]]:
    """(time, recipient, amount) of every output the payer sent to another address, in payment order."""
    out = []
    for t in sorted((t for t in chain.transfers if t.sender == payer and t.height <= height),
                    key=lambda t: (t.height, t.position)):
        for recipient, amount in t.outputs:
            if recipient != payer:                      # SPEC POINT 2: a payment to itself is none
                out.append((t.time, recipient, amount))
    return out


def measure(chain: Chain, validator: str, height: int) -> List[dict]:
    """The intervals of the validator ended by the as-of block `height`, oldest first, with every voter's line.

    Each interval: start_seconds, end_seconds, state (settling|closed), terms, pool, owed, expected, credited,
    shortfall, paid_total, ratio_ppm, shows_shortfall (closed only), snapshots, voters {voter: {expected,
    credited, shortfall}} for every voter with an expected share or a credit."""
    as_of = chain.time_of(height)
    entries = timeline(chain, validator, height)
    ivs = produce_intervals(entries, as_of)
    snaps = _snaps_upto(chain, height)
    blocks = [b for b in chain.blocks if b.height <= height and b.producer == validator]
    out = []
    for iv in ivs:
        s, e, length, terms = iv["start"], iv["end"], iv["length"], iv["terms"]
        pool = sum(b.payout for b in blocks if s <= b.time < e)
        owed = pool * terms["share_basis_points"] // 10_000
        inside = _snaps_in(snaps, s, e)
        r = len(inside)
        expected: Dict[str, int] = {}
        if r > 0:
            ratio: Dict[str, Fraction] = {}
            for sn in inside:
                total = sn.total(validator)
                if total == 0:
                    continue
                for voter, w in sn.weights.get(validator, {}).items():
                    ratio[voter] = ratio.get(voter, Fraction(0)) + Fraction(w, total)
            for voter, x in ratio.items():
                share = (owed * x / r)
                share_floor = share.numerator // share.denominator
                if share_floor > 0:
                    expected[voter] = share_floor
        state = "closed" if as_of >= s + GRACE_WINDOW_FACTOR * length else "settling"
        out.append({"start_seconds": s, "end_seconds": e, "state": state, "length": length,
                    "terms": {"share_basis_points": terms["share_basis_points"], "interval_days": terms["interval_days"],
                              "payout_address": terms["payout_address"]},
                    "pool": pool, "owed": owed, "snapshots": r, "_expected": expected, "_credit": {}})
    # receipts: a payment is credited once, to the oldest interval of its payout address whose window holds it
    paid_by = {payer: _payments(chain, payer, height) for payer in sorted({iv["terms"]["payout_address"] for iv in out})}
    for payer, payments in paid_by.items():
        mine = [iv for iv in out if iv["terms"]["payout_address"] == payer]
        for time, recipient, amount in payments:
            left = amount
            for iv in mine:
                if left == 0:
                    break
                if not iv["start_seconds"] <= time < iv["start_seconds"] + GRACE_WINDOW_FACTOR * iv["length"]:
                    continue
                want = iv["_expected"].get(recipient, 0) - iv["_credit"].get(recipient, 0)
                got = min(left, want)
                if got > 0:
                    iv["_credit"][recipient] = iv["_credit"].get(recipient, 0) + got
                    left -= got
    for iv in out:
        payer = iv["terms"]["payout_address"]
        window_end = iv["start_seconds"] + GRACE_WINDOW_FACTOR * iv["length"]
        iv["paid_total"] = sum(a for t, _r, a in paid_by[payer] if iv["start_seconds"] <= t < window_end)
        expected = sum(iv["_expected"].values())
        credited = sum(iv["_credit"].values())
        iv["expected"], iv["credited"], iv["shortfall"] = expected, credited, expected - credited
        iv["ratio_ppm"] = PPM if expected == 0 else PPM * credited // expected
        if iv["state"] == "closed":
            iv["shows_shortfall"] = iv["shortfall"] > 0
        voters = {}
        for voter in sorted(set(iv["_expected"]) | set(iv["_credit"])):
            x, c = iv["_expected"].get(voter, 0), iv["_credit"].get(voter, 0)
            voters[voter] = {"expected": x, "credited": c, "shortfall": x - c}
        iv["voters"] = voters
        del iv["_expected"], iv["_credit"]
    return out


def summary(intervals: Iterable[dict]) -> dict:
    """The summary of /validator/sharing over the closed intervals among `intervals`."""
    closed = [iv for iv in intervals if iv["state"] == "closed"]
    expected = sum(iv["expected"] for iv in closed)
    credited = sum(iv["credited"] for iv in closed)
    return {"closed_intervals": len(closed),
            "intervals_with_shortfall": sum(1 for iv in closed if iv["shows_shortfall"]),
            "expected": expected, "credited": credited, "shortfall": expected - credited,
            "ratio_ppm": PPM if expected == 0 else PPM * credited // expected}


def window_intervals(intervals: Sequence[dict], as_of: int, days: int) -> List[dict]:
    """The intervals that ended at or after T - L x 86,400 (6.7)."""
    return [iv for iv in intervals if iv["end_seconds"] >= as_of - days * DAY]


def payouts(chain: Chain, validator: str, height: int, intervals: Sequence[dict], days: int = 30) -> Optional[dict]:
    """The `payouts` record of /validator/snapshot (6.7), None when no interval closed in the window."""
    as_of = chain.time_of(height)
    closed = [iv for iv in window_intervals(intervals, as_of, days) if iv["state"] == "closed"]
    if not closed:
        return None
    snaps = _snaps_upto(chain, height)
    weight_days = Fraction(0)
    for iv in closed:
        inside = _snaps_in(snaps, iv["start_seconds"], iv["end_seconds"])
        if inside:
            weight_days += Fraction(sum(sn.total(validator) for sn in inside), len(inside)) * iv["terms"]["interval_days"]
    wd = weight_days.numerator // weight_days.denominator
    expected = sum(iv["expected"] for iv in closed)
    credited = sum(iv["credited"] for iv in closed)
    out = {"intervals": len(closed), "expected": expected, "credited": credited, "weight_days": wd}
    rate = per_weight_ppb(credited, wd)
    if rate is not None:
        out["per_weight_ppb"] = rate
    return out


MAX_SAFE_INTEGER = 9_007_199_254_740_991     # the largest integer a JSON reader keeps whole (2^53 - 1)


def per_weight_ppb(credited: int, weight_days: int) -> Optional[int]:
    """What each base unit of vote weight earned in one day, in parts per billion (6.7): absent when there is no
    weight, and absent above 2^53 - 1 (PROVISIONAL, per-weight-range)."""
    if weight_days <= 0:
        return None
    rate = 10**9 * credited // weight_days
    return rate if rate <= MAX_SAFE_INTEGER else None


# ---- self-funded vote share (section 7) -----------------------------------------------------------------------------


def funding(chain: Chain, validator: str, height: int) -> dict:
    """The latest snapshot at or before the as-of block: its round, the weight and the self-funded weight."""
    snaps = _snaps_upto(chain, height)
    sn = snaps[-1]
    weights = sn.weights.get(validator, {})                      # SPEC POINT 4: empty when not ranked
    funded = {recipient for t in chain.transfers if t.sender == validator and t.height <= sn.height
              for recipient, _a in t.outputs}
    own = {voter: w for voter, w in weights.items() if voter in funded}   # SPEC POINT 3
    total = sum(weights.values())
    mine = sum(own.values())
    return {"snapshot_round": sn.round, "vote_weight": total, "self_funded_weight": mine,
            "self_funded_bp": 0 if total == 0 else 10_000 * mine // total, "funded_voters": len(own)}


# ---- reliability (section 8) ------------------------------------------------------------------------------------------


def _count_run(start: int, step: int, count: int, lo: int, hi: int) -> int:
    """How many of start + step x i, i in [0, count), lie in the closed range [lo, hi]."""
    if count <= 0 or hi < lo:
        return 0
    if step == 0:
        return count if lo <= start <= hi else 0
    if step < 0:
        start, step = start + step * (count - 1), -step
    first = max(0, -(-(lo - start) // step))
    last = min(count - 1, (hi - start) // step) if hi >= start else -1
    return max(0, last - first + 1)


def reliability_figure(as_of: int, days: int, seated: Sequence[Sequence[int]], produced: Sequence[Sequence[int]],
                       missed: Sequence[Sequence[int]]) -> dict:
    """The record of the shared vectors (class I19, operation `reliability`): the output of one input."""
    low = max(0, as_of - days * DAY)
    seconds = 0
    for start, end in seated:
        seconds += max(0, min(end, as_of) - max(start, low))
    n_prod = sum(_count_run(a, b, c, low, as_of) for a, b, c in produced)
    n_miss = sum(_count_run(a, b, c, low, as_of) for a, b, c in missed)
    out = {"produced": n_prod, "missed": n_miss, "seated_seconds": seconds, "ppm": None, "reason": None}
    if seconds < SEVEN_DAYS:
        out["reason"] = "insufficient_history"
    elif n_prod + n_miss == 0:
        out["reason"] = "no_slots"
    else:
        out["ppm"] = PPM * n_prod // (n_prod + n_miss)
    return out


def missed_slots(chain: Chain, height: int) -> List[Tuple[int, str]]:
    """(slot start time, validator) of every missed slot before the as-of block (section 2.5): a slot strictly
    between the slots of two consecutive blocks, scheduled to index slot mod seats of the later block's round."""
    out = []
    bt = chain.block_time
    prev_slot = 0                                              # the genesis block is in slot 0
    for b in chain.blocks:
        if b.height > height:
            break
        slot = b.time // bt
        order = chain.orders[chain.round_of(b.height)]
        for s in range(prev_slot + 1, slot):
            out.append((s * bt, order[s % chain.seats]))
        prev_slot = slot
    return out


def seat_periods(chain: Chain, validator: str, height: int) -> List[Tuple[int, int]]:
    """The periods during which the validator held a seat, half-open, up to the as-of time."""
    as_of = chain.time_of(height)
    snaps = _snaps_upto(chain, height)
    out = []
    for i, sn in enumerate(snaps):
        if sn.seated.get(validator):
            end = snaps[i + 1].time if i + 1 < len(snaps) else as_of
            out.append((sn.time, end))
    return out


def reliability(chain: Chain, validator: str, height: int, days: int) -> dict:
    """The reliability record of one window: days, produced, missed, seated_seconds and ppm or reason."""
    as_of = chain.time_of(height)
    produced = [[b.time, 0, 1] for b in chain.blocks if b.producer == validator and b.height <= height]
    missed = [[t, 0, 1] for t, v in missed_slots(chain, height) if v == validator]
    out = reliability_figure(as_of, days, seat_periods(chain, validator, height), produced, missed)
    out["days"] = days
    return out


# ---- the record of /validator/snapshot (2.15) -------------------------------------------------------------------------


def snapshot_record(chain: Chain, validator: str, height: int, intervals: Sequence[dict], rel: dict,
                    decl: Optional[dict], fund: dict) -> dict:
    """`rel` is the 30-day reliability record, `decl` the declaration that applies, `fund` the funding record."""
    latest = _snaps_upto(chain, height)[-1]
    record = {"status": chain.validators[validator].status_at(height), "seated": bool(latest.seated.get(validator)),
              "seated_seconds": rel["seated_seconds"], "vote_weight": latest.total(validator),
              "voters": len(latest.weights.get(validator, {})),
              "production": {"forged": rel["produced"], "assigned": rel["produced"] + rel["missed"]},
              "self_funded_bp": fund["self_funded_bp"]}
    if validator in latest.rank:
        record["rank"] = latest.rank[validator]
    if decl is not None:
        record["declarations"] = {k: decl[k] for k in ("operator", "host", "country") if k in decl}
        record["declarations"]["complete"] = decl["complete"]
    paid = payouts(chain, validator, height, intervals)
    if paid is not None:
        record["payouts"] = paid
    return record


# ---- everything the corpus stores for one validator at one as-of block ---------------------------------------------------


def figures(chain: Chain, validator: str, height: int) -> dict:
    as_of = chain.time_of(height)
    entries = timeline(chain, validator, height)
    ivs = measure(chain, validator, height)
    rel = [reliability(chain, validator, height, d) for d in RELIABILITY_DAYS]
    decl = declarations(chain, validator, height)
    fund = funding(chain, validator, height)
    return {
        "terms": entries,
        "in_force": in_force(entries, as_of),
        "declarations": decl,
        "intervals": ivs,
        "summary": summary(ivs),
        "windows": {str(d): summary(window_intervals(ivs, as_of, d)) for d in RELIABILITY_DAYS},
        "funding": fund,
        "reliability": rel,
        "snapshot_record": snapshot_record(chain, validator, height, ivs, rel[0], decl["current"], fund),
    }
