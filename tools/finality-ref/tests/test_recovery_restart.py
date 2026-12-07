"""The start checks of the recovery record (docs/finality.md 14.2 "Restart after application", as ruled): a decided
record (applied or void) that the release no longer holds, or holds with another hash, refuses the start naming the
height of the block that decided it; a record of the release whose round is at or below the stored tip's round and
that the node never decided refuses the start naming the height of the first stored block at or past its round. The
decided records are judged first, in ascending identity, then the release's. The installation check of the listed
accounts is the last one, on a synced node only; with a set change pending at the installation a synced node asks for
a set id at least the current sequence plus 2."""
import unittest

from finality_ref import recovery as rc
from finality_ref.params import scaled


def h(n):
    return bytes([n]) * 32


class Restart(unittest.TestCase):
    rows = [rc.DecidedRow(5, 2, h(1), 1, 40), rc.DecidedRow(9, 3, h(2), 2, 70)]
    configured = [rc.ConfiguredRecord(5, 2, h(1)), rc.ConfiguredRecord(9, 3, h(2))]

    @staticmethod
    def first_at(rnd):
        return 10 * rnd - 8

    def test_agreeing_rows_and_records(self):
        self.assertEqual(rc.restart_refusals(self.rows, self.configured, 12, self.first_at), [])

    def test_a_changed_hash_names_the_deciding_height(self):
        conf = [rc.ConfiguredRecord(5, 2, h(9)), self.configured[1]]
        self.assertEqual(rc.restart_refusals(self.rows, conf, 12, self.first_at), [("changed", 5, 2, 40)])

    def test_a_vanished_record(self):
        self.assertEqual(rc.restart_refusals(self.rows, self.configured[:1], 12, self.first_at),
                         [("changed", 9, 3, 70)])

    def test_an_undecided_record_at_or_below_the_tip_round(self):
        conf = self.configured + [rc.ConfiguredRecord(11, 4, h(3))]
        self.assertEqual(rc.restart_refusals(self.rows, conf, 11, self.first_at), [("not_decided", 11, 4, 102)])
        self.assertEqual(rc.restart_refusals(self.rows, conf, 10, self.first_at), [])

    def test_rows_first_then_the_release_in_ascending_identity(self):
        conf = [rc.ConfiguredRecord(3, 1, h(4)), rc.ConfiguredRecord(9, 3, h(8))]
        got = rc.restart_refusals(self.rows, conf, 12, self.first_at)
        self.assertEqual(got, [("changed", 5, 2, 40), ("changed", 9, 3, 70), ("not_decided", 3, 1, 22)])


class Install(unittest.TestCase):
    def test_listed_not_registered_last_and_synced_only(self):
        p = scaled(2)
        r = rc.RecoveryRecord(10, 3, 100, h(7), (h(1), h(2)))
        kw = dict(current_sequence=5, finalized_round=11, release_finalized_height=0, local_finalized_height=0,
                  anchor_id_at_height=h(6), conflicting_finalized=False, release_round=0)
        self.assertEqual(rc.install_refusals(r, p, synced=True, listed_registered=False, **kw),
                         ["set_id_not_above_current_sequence", "round_not_future", "anchor_mismatch",
                          "listed_not_registered"])
        self.assertEqual(rc.install_refusals(r, p, synced=False, listed_registered=False, **kw),
                         ["round_not_future"])

    def test_install_refuses_a_set_id_that_the_pending_change_reaches(self):
        p = scaled(2)
        kw = dict(current_sequence=4, finalized_round=11, release_finalized_height=0, local_finalized_height=0,
                  anchor_id_at_height=h(7), conflicting_finalized=False, release_round=0)

        def rec(set_id, rnd=20):
            return rc.RecoveryRecord(rnd, set_id, 100, h(7), (h(1), h(2)))

        self.assertEqual(rc.install_refusals(rec(5), p, synced=True, change_pending=True, **kw),
                         ["set_id_reached_by_pending_change"])
        self.assertEqual(rc.install_refusals(rec(6), p, synced=True, change_pending=True, **kw), [])
        # Not above the sequence: its own refusal only. In the order: before the round.
        self.assertEqual(rc.install_refusals(rec(4), p, synced=True, change_pending=True, **kw),
                         ["set_id_not_above_current_sequence"])
        self.assertEqual(rc.install_refusals(rec(5, rnd=10), p, synced=True, change_pending=True, **kw),
                         ["set_id_reached_by_pending_change", "round_not_future"])
        # Not synced: deferred with the sequence.
        self.assertEqual(rc.install_refusals(rec(5), p, synced=False, change_pending=True,
                                             **{**kw, "anchor_id_at_height": None}), [])

    def test_install_accepts_a_set_id_one_above_the_sequence_when_no_change_is_pending(self):
        p = scaled(2)
        kw = dict(synced=True, current_sequence=4, finalized_round=11, release_finalized_height=0,
                  local_finalized_height=0, anchor_id_at_height=h(7), conflicting_finalized=False, release_round=0)
        r = rc.RecoveryRecord(20, 5, 100, h(7), (h(1), h(2)))
        self.assertEqual(rc.install_refusals(r, p, change_pending=False, **kw), [])
        self.assertEqual(rc.install_refusals(r, p, **kw), [])


if __name__ == "__main__":
    unittest.main()
