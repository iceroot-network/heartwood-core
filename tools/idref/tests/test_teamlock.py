"""The team-lock schedule (idref.teamlock): hand-computed edges, the refusals on plain values, and the
stored cases the Rust command is checked against."""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from idref import teamlock as T  # noqa: E402

CASES = os.path.join(HERE, "..", "..", "..", "packages", "cli", "tests", "fixtures", "team-lock-cases.json")


def code(*args):
    try:
        T.schedule(*args)
    except T.Refused as refused:
        return refused.code
    return None


class Constants(unittest.TestCase):
    def test_sixteen_tranches_of_one_million_one_hundred_twenty_five_thousand(self):
        s = T.schedule("2026-12-01T00:00:00Z", "2026-12-01T00:00:00Z", 8)
        self.assertEqual(len(s["tranches"]), 16)
        self.assertEqual([t["index"] for t in s["tranches"]], list(range(1, 17)))
        self.assertEqual({t["amount"] for t in s["tranches"]}, {str(1_125_000 * 10**18)})
        self.assertEqual(s["total"], str(18_000_000 * 10**18))
        self.assertEqual(sum(int(t["amount"]) for t in s["tranches"]), int(s["total"]))

    def test_the_status_marks_the_draft(self):
        self.assertEqual(T.STATUS, "DRAFT: not approved for a public network")


class TeamPool(unittest.TestCase):
    def test_the_locked_tranches_and_the_liquid_part_equal_the_team_pool(self):
        from idref import genesis as G
        team = {key: whole for key, _, whole, _, _ in G.POOLS}["team"]
        liquid_root = 2_000_000  # DRAFT, with the profile
        self.assertEqual(T.TRANCHES * T.TRANCHE_ROOT + liquid_root, team)


class Dates(unittest.TestCase):
    def times(self, genesis, epoch=None):
        s = T.schedule(epoch or genesis, genesis, 8)
        return [t["unlockTime"] for t in s["tranches"]]

    def test_first_on_the_first_of_the_month_is_three_months_later_and_the_last_is_four_years(self):
        times = self.times("2026-12-01T00:00:00Z")
        self.assertEqual(times[0], "2027-03-01T00:00:00Z")
        self.assertEqual(times[1], "2027-06-01T00:00:00Z")
        self.assertEqual(times[-1], "2030-12-01T00:00:00Z")

    def test_day_31_from_january_clamps_in_april_only(self):
        times = self.times("2027-01-31T00:00:00Z")
        self.assertEqual(times[:4], ["2027-04-30T00:00:00Z", "2027-07-31T00:00:00Z",
                                     "2027-10-31T00:00:00Z", "2028-01-31T00:00:00Z"])
        self.assertEqual(times[-1], "2031-01-31T00:00:00Z")

    def test_every_instant_counts_from_the_genesis_date_not_from_the_previous_one(self):
        # Counting from the previous instant would turn 30 April into 30 July, 30 October and so on.
        self.assertIn("2027-07-31T00:00:00Z", self.times("2027-01-31T00:00:00Z"))

    def test_day_30_from_november_clamps_to_28_and_to_29_in_a_leap_year(self):
        times = self.times("2026-11-30T00:00:00Z")
        self.assertEqual(times[0], "2027-02-28T00:00:00Z")
        self.assertEqual(times[4], "2028-02-29T00:00:00Z")

    def test_a_leap_day_goes_to_28_in_a_common_year_and_29_in_2032(self):
        times = self.times("2028-02-29T00:00:00Z")
        self.assertEqual(times[3], "2029-02-28T00:00:00Z")
        self.assertEqual(times[-1], "2032-02-29T00:00:00Z")

    def test_the_century_year_2100_is_not_a_leap_year(self):
        times = self.times("2100-01-31T00:00:00Z")
        self.assertEqual(times[0], "2100-04-30T00:00:00Z")

    def test_the_time_of_day_is_kept(self):
        self.assertEqual(self.times("2027-05-31T12:30:45Z")[0], "2027-08-31T12:30:45Z")


class Slots(unittest.TestCase):
    def slot(self, epoch, genesis, block_time, k=1):
        return T.schedule(epoch, genesis, block_time)["tranches"][k - 1]["unlockSlot"]

    def test_ninety_days_in_eight_second_slots(self):
        # 2026-12-01 to 2027-03-01 is 31 + 31 + 28 = 90 days = 7,776,000 s = 972,000 slots.
        self.assertEqual(self.slot("2026-12-01T00:00:00Z", "2026-12-01T00:00:00Z", 8), 972_000)

    def test_a_start_that_is_not_on_a_slot_rounds_up(self):
        e = "2026-12-01T00:00:00Z"
        self.assertEqual(self.slot(e, "2026-12-01T00:00:03Z", 8), 972_001)
        self.assertEqual(self.slot(e, "2026-12-01T00:00:08Z", 8), 972_001)
        self.assertEqual(self.slot(e, "2026-12-01T00:00:01Z", 1), 7_776_001)

    def test_an_instant_exactly_on_a_slot_start_does_not_round(self):
        e = "2026-12-01T00:00:00Z"
        self.assertEqual(self.slot(e, e, 1), 7_776_000)
        self.assertEqual(self.slot(e, e, 3600), 2_160)

    def test_slots_rise_strictly(self):
        s = T.schedule("2026-12-01T00:00:00Z", "2027-01-31T10:00:00Z", 8)
        slots = [t["unlockSlot"] for t in s["tranches"]]
        self.assertEqual(slots, sorted(set(slots)))


class Refusals(unittest.TestCase):
    def test_codes(self):
        e = "2026-12-01T00:00:00Z"
        self.assertEqual(code(e, "2026-11-30T23:59:59Z", 8), "genesis_before_epoch")
        self.assertEqual(code(e, e, 0), "bad_block_time")
        self.assertEqual(code(e, e, 3601), "bad_block_time")
        self.assertEqual(code(e, e, True), "bad_block_time")
        self.assertEqual(code("2026-12-01 00:00:00", e, 8), "bad_time")
        self.assertEqual(code("2027-02-29T00:00:00Z", e, 8), "bad_time")
        self.assertEqual(code(e, "2026-12-01T00:00:00.000Z", 8), "bad_time")
        self.assertEqual(code("1969-12-31T23:59:59Z", e, 8), "bad_time")
        self.assertEqual(code("1970-01-01T00:00:00Z", "2105-12-01T00:00:00Z", 1), "slot_overflow")
        self.assertEqual(code("1970-01-01T00:00:00Z", "2105-12-01T00:00:00Z", 8), "slot_overflow")
        # Four years of quarters from a genesis date well inside the u32 span give a schedule.
        self.assertIsNone(code("1970-01-01T00:00:00Z", "2101-11-07T06:28:15Z", 8))


class StoredCases(unittest.TestCase):
    def test_the_file_the_rust_command_reads_is_what_the_generator_writes(self):
        with open(CASES, "r", encoding="ascii") as handle:
            self.assertEqual(handle.read(), T.cases_text())

    def test_the_cases_cover_both_outcomes(self):
        cases = T.cases()["cases"]
        self.assertGreaterEqual(sum("tranches" in c for c in cases), 10)
        self.assertEqual({c["refused"] for c in cases if "refused" in c},
                         {"genesis_before_epoch", "bad_block_time", "bad_time", "slot_overflow"})


if __name__ == "__main__":
    unittest.main()
