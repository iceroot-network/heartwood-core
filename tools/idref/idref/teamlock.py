"""The team-lock schedule: 16 quarterly tranches converted to unlock slots.  Standard library only.

DRAFT: not approved for a public network.  The tranche count, the amount, the interval and the first
unlock are the constants of the distribution profile's team lock (the team allocation of 20,000,000
ROOT keeps 2,000,000 liquid and locks 18,000,000 in 16 tranches of 1,125,000 ROOT, unlocking every three
months from three months after the genesis date for four years).  They are a draft until the network's
approvers sign them off; nothing here is a real allocation, address or key.

The schedule alone is a pure function of three inputs and these constants.  docs/spec/genesis.md says the
team lock is not in the genesis block ("the team places the lock in ordinary signed transactions in the
first blocks after genesis") and says nothing else about it: no month arithmetic, no rounding to slots,
no file layout.  The rules below are therefore this module's provisional reading, to be put into the
specification by the main session; the Rust command (`heartwood genesis team-lock`) is checked against
them.

Inputs
  epoch        the network epoch, `YYYY-MM-DDTHH:MM:SSZ` (config.md: ASCII digits, UTC, whole seconds,
               a real Gregorian time).  Slot 0 starts at the epoch.
  genesis date the instant the quarters count from, in the same form; not before the epoch.  The genesis
               block is in slot 0 (genesis.md), so on a launched network it equals the epoch; it is
               its own input so that a rehearsal can count from a later instant.
  block time   seconds per slot, 1 to 3,600 (config.md `blockTime`; 8).

Rules (PROVISIONAL, each marked where the specification is silent)
  1. Tranche k (k = 1 to 16) unlocks at the genesis date plus 3 k calendar months.  The day of the
     month and the time of day are the genesis date's; when the target month is shorter than the
     genesis day, the last day of the target month is used (31 January plus 3 months is 30 April, plus 6
     months is 31 July: every instant is counted from the genesis date, never from the previous one).
     PROVISIONAL (calendar-months): the specification says "three months apart"; fixed 90- or 91-day
     spans were the other readings.
  2. The unlock slot is the first slot that starts at or after the unlock instant:
     `ceil((unlock - epoch) / block_time)`, so a tranche is never claimable before its date.
     PROVISIONAL (slot-rounding-up): rounding down or to the nearest slot were the other readings.
  3. An unlock slot, and the timestamp of its first second (`slot * block_time`), must fit a `u32`
     (config.md and blocks.md: a timestamp is a `u32`; the time-locked transfer of the asset release
     carries a 4-byte slot).  Otherwise the schedule is refused (`slot_overflow`).
  4. Every tranche is 1,125,000 ROOT, 1,125,000 * 10^18 base units; the 16 tranches sum to 18,000,000
     ROOT.

Refusals (plain values, no signed material): `bad_time`, `bad_block_time`, `genesis_before_epoch`,
`slot_overflow`, and `amount_overflow` (a profile whose tranches sum beyond a `u128`; the constants above
cannot reach it, a command that takes the figures from a profile of other figures can).
"""

from __future__ import annotations

import calendar
import datetime
import json
import re
import sys
from typing import Dict, List

STATUS = "DRAFT: not approved for a public network"
FORMAT = "heartwood-team-lock/1"
CASES_FORMAT = "heartwood-team-lock-cases/1"

TRANCHES = 16
TRANCHE_ROOT = 1_125_000
DECIMALS = 18
TRANCHE_AMOUNT = TRANCHE_ROOT * 10**DECIMALS
FIRST_MONTHS = 3
INTERVAL_MONTHS = 3
MAX_U32 = 2**32 - 1

_TIME = re.compile(r"\A(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z\Z", re.ASCII)


class Refused(Exception):
    """A refusal with a stable code."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(code if not detail else f"{code}: {detail}")
        self.code = code


def parse_time(text: str) -> int:
    """Seconds since 1970-01-01T00:00:00Z of `YYYY-MM-DDTHH:MM:SSZ`; 1970 to the u32 limit."""
    m = _TIME.match(text) if isinstance(text, str) else None
    if m is None:
        raise Refused("bad_time", repr(text))
    y, mo, d, h, mi, s = (int(g) for g in m.groups())
    try:
        moment = datetime.datetime(y, mo, d, h, mi, s, tzinfo=datetime.timezone.utc)
    except ValueError:
        raise Refused("bad_time", repr(text)) from None
    unix = calendar.timegm(moment.timetuple())
    if not 0 <= unix <= MAX_U32:
        raise Refused("bad_time", repr(text))
    return unix


def format_time(unix: int) -> str:
    return datetime.datetime.fromtimestamp(unix, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def add_months(unix: int, months: int) -> int:
    """The instant `months` calendar months after `unix`, the day clamped to the target month's last."""
    moment = datetime.datetime.fromtimestamp(unix, datetime.timezone.utc)
    index = moment.year * 12 + (moment.month - 1) + months
    year, month = divmod(index, 12)
    month += 1
    if year > 9999:
        raise Refused("bad_time", "year")
    day = min(moment.day, calendar.monthrange(year, month)[1])
    return calendar.timegm(moment.replace(year=year, month=month, day=day).timetuple())


def schedule(epoch: str, genesis_date: str, block_time: int) -> Dict:
    """The schedule of the three inputs, or Refused."""
    if isinstance(block_time, bool) or not isinstance(block_time, int) or not 1 <= block_time <= 3600:
        raise Refused("bad_block_time", repr(block_time))
    epoch_unix = parse_time(epoch)
    genesis_unix = parse_time(genesis_date)
    if genesis_unix < epoch_unix:
        raise Refused("genesis_before_epoch")
    tranches: List[Dict] = []
    for k in range(1, TRANCHES + 1):
        unlock = add_months(genesis_unix, FIRST_MONTHS + (k - 1) * INTERVAL_MONTHS)
        slot = -((epoch_unix - unlock) // block_time)  # ceil((unlock - epoch) / block_time)
        if slot > MAX_U32 or slot * block_time > MAX_U32:
            raise Refused("slot_overflow", f"tranche {k}")
        tranches.append({
            "index": k,
            "unlockTime": format_time(unlock),
            "unlockUnix": unlock,
            "unlockSlot": slot,
            "amount": str(TRANCHE_AMOUNT),
        })
    return {
        "format": FORMAT,
        "status": STATUS,
        "epoch": epoch,
        "genesisDate": genesis_date,
        "blockTime": block_time,
        "tranches": tranches,
        "total": str(TRANCHE_AMOUNT * TRANCHES),
    }


# ---- the cases the Rust command is checked against ---------------------------------------------------------

E0 = "2026-12-01T00:00:00Z"

# (epoch, genesis date, block time, what the case covers)
CASE_INPUTS = [
    (E0, E0, 8, "genesis on the epoch, the default block time"),
    (E0, E0, 1, "one-second slots"),
    (E0, E0, 3600, "one-hour slots"),
    ("2027-01-31T00:00:00Z", "2027-01-31T00:00:00Z", 8, "day 31 from January: April clamps to 30, July and October do not"),
    ("2027-05-31T12:30:45Z", "2027-05-31T12:30:45Z", 8, "day 31 from May: November clamps to 30 and February to 29 in the leap year"),
    ("2026-11-30T00:00:00Z", "2026-11-30T00:00:00Z", 8, "day 30: February clamps to 28 and to 29 in the leap year"),
    ("2028-02-29T00:00:00Z", "2028-02-29T00:00:00Z", 8, "a leap day: 28 February after one year, 29 in 2032"),
    ("2027-12-31T23:59:59Z", "2027-12-31T23:59:59Z", 8, "the last second of a year"),
    ("2026-12-01T00:00:00Z", "2026-12-01T00:00:03Z", 8, "a genesis date 3 seconds after the epoch: slots round up"),
    ("2026-12-01T00:00:00Z", "2026-12-01T00:00:05Z", 7, "a block time that divides no unlock instant"),
    ("2026-12-01T00:00:00Z", "2026-12-01T00:00:08Z", 8, "an unlock instant that falls exactly on a slot start"),
    ("2026-12-01T00:00:00Z", "2027-03-15T06:00:00Z", 60, "a genesis date months after the epoch"),
    ("2026-12-01T00:00:00Z", "2028-02-29T13:14:15Z", 13, "a leap-day genesis date after the epoch"),
    ("2100-01-01T00:00:00Z", "2100-01-31T00:00:00Z", 8, "the year 2100 is not a leap year"),
    ("1970-01-01T00:00:00Z", "1970-01-01T00:00:00Z", 8, "the Unix epoch"),
    # refusals, on plain values
    (E0, "2026-11-30T23:59:59Z", 8, "a genesis date before the epoch"),
    (E0, E0, 0, "a block time of 0"),
    (E0, E0, 3601, "a block time above 3,600"),
    ("2026-12-01 00:00:00", E0, 8, "an epoch in the wrong form"),
    ("2027-02-29T00:00:00Z", "2027-03-01T00:00:00Z", 8, "an epoch that is not a calendar day"),
    (E0, "2026-12-01T00:00:00.000Z", 8, "a genesis date with a fraction"),
    ("1970-01-01T00:00:00Z", "2105-12-01T00:00:00Z", 1, "a first unlock more than 2^32 seconds after the epoch"),
    ("1970-01-01T00:00:00Z", "2105-12-01T00:00:00Z", 8, "a first unlock whose slot fits a u32 but whose first second does not"),
    ("1969-12-31T23:59:59Z", "1970-01-01T00:00:00Z", 8, "an epoch before 1970"),
]


def cases() -> Dict:
    out = []
    for epoch, genesis, block_time, note in CASE_INPUTS:
        entry: Dict = {"note": note, "epoch": epoch, "genesisDate": genesis, "blockTime": block_time}
        try:
            entry["tranches"] = schedule(epoch, genesis, block_time)["tranches"]
        except Refused as refused:
            entry["refused"] = refused.code
        out.append(entry)
    return {"format": CASES_FORMAT, "status": STATUS, "cases": out}


def cases_text() -> str:
    return json.dumps(cases(), indent=1, sort_keys=False) + "\n"


def main(argv: List[str]) -> int:
    if len(argv) == 3 and argv[1] in ("write", "check"):
        path = argv[2]
        text = cases_text()
        if argv[1] == "write":
            with open(path, "w", encoding="ascii") as handle:
                handle.write(text)
            return 0
        with open(path, "r", encoding="ascii") as handle:
            same = handle.read() == text
        if not same:
            print(f"{path}: differs from the generator", file=sys.stderr)
        return 0 if same else 1
    print("usage: python3 -B -m idref.teamlock write|check FILE", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
