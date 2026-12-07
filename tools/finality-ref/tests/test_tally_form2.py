"""The tally part of form 2: the undo of a recovery record's re-anchor (docs/spec/state.md, the tally part, as
ruled for the recovery record: form 2 = u8 2 ‖ the tally record before the re-anchor ‖ the members of form 1
after its form byte, against the re-anchored tally; s = 0; the record read with the chain record's checks at tip
h - 1; the form-1 finalized and expected equal, at or above the record's finalized height and at most h - 1; the
finalized height before the block is the record's; refused at a block that opens no round and on a chain without
finality.rulesFrom)."""
import unittest

from finality_ref import statedigest as sd, tallyform2 as f2
from finality_ref.params import scaled
from finality_ref.recovery import RecoveryRecord, reanchor
from finality_ref.tally import Tally, VState


def worked_case_b():
    """The ruling's worked case B, from its plain values: N = 4, W = 11, T = 3; the parent tally at tip 9 (anchor 1,
    finalized 3, expected 5, counts {6: (2, 0), 7: (2, 0), 8: (1, 0), 9: (1, 0)}, four members with one own block
    each); the record anchors at 5 with members {1, 2, 3, 5}; the crossing block 10 by account 1 with MHPF 8."""
    p = scaled(4)
    parent = Tally.anchored(p, 1, [1, 2, 3, 4])
    parent.finalized, parent.expected, parent.tip = 3, 5, 9
    parent.prevotes = {6: 2, 7: 2, 8: 1, 9: 1}
    for v, h in zip((1, 2, 3, 4), (6, 7, 8, 9)):
        parent.val[v] = VState(seat_start=2, max_prevoted=h, last_own=h, own_blocks=[(h, h - 1)])
    rec = RecoveryRecord(round=5, set_id=2, anchor_height=5, anchor_id=bytes(32), validators=())
    t = reanchor(parent, rec, [1, 2, 3, 5])
    op = t.apply(10, 1, 8)
    return p, parent, t, sd.block_undo([op])


class WorkedCaseB(unittest.TestCase):
    def test_the_bytes_of_the_ruled_worked_case(self):
        p, parent, t, u = worked_case_b()
        record = sd.tally_record(parent)
        self.assertEqual(len(record), 312)
        part = f2.encode_form2(parent, u)
        self.assertEqual(len(part), 395)
        self.assertEqual(part[0], 2)
        self.assertEqual(part[1:313], record)
        tail = (sd._u32(5) + sd._u32(5) + sd._u32(0) + sd._u32(2)
                + sd._u32(9) + b"\x00" + sd._u32(10) + b"\x00"
                + sd.account_of_id(1) + sd._u32(0) + sd._u32(0) + sd._u32(6) + sd._u32(0) + sd._u32(0)
                + sd._u32(0))
        self.assertEqual(len(tail), 82)
        self.assertEqual(part[313:], tail)
        # The form-1 part of the same block is one byte more than the members after the form byte.
        self.assertEqual(len(sd.encode_undo(u)), 83)

    def test_read_back_and_revert_to_the_parent(self):
        p, parent, t, u = worked_case_b()
        part = f2.encode_form2(parent, u)
        got = f2.decode_part(part, 10, p, opened_round=True, rules_from=True)
        self.assertEqual(got.form, 2)
        self.assertEqual(sd.tally_record(got.before), sd.tally_record(parent))
        self.assertEqual(f2.encode_part(got), part)
        self.assertEqual(f2.finalized_before(got), 3)
        f2.revert(t, got, 10)
        self.assertEqual(sd.tally_record(t), sd.tally_record(parent))
        self.assertEqual(t.digest(), parent.digest())


class Refusals(unittest.TestCase):
    def setUp(self):
        self.p, self.parent, self.t, self.u = worked_case_b()
        self.part = f2.encode_form2(self.parent, self.u)

    def refused(self, data, height=10, **kw):
        args = dict(opened_round=True, rules_from=True)
        args.update(kw)
        with self.assertRaises(sd.UndoMalformed):
            f2.decode_part(data, height, self.p, **args)

    def test_form_2_at_a_block_that_opens_no_round(self):
        self.refused(self.part, opened_round=False)

    def test_form_2_on_a_chain_without_rules_from(self):
        self.refused(self.part, rules_from=False)

    def test_a_before_tally_whose_tip_is_not_the_parent(self):
        self.refused(self.part, height=11)

    def test_an_unknown_form(self):
        self.refused(b"\x03" + self.part[1:])

    def test_form_1_still_reads(self):
        got = f2.decode_part(sd.encode_undo(self.u), 10, self.p, opened_round=False, rules_from=False)
        self.assertEqual(got.form, 1)
        self.assertIsNone(got.before)
        self.assertEqual(f2.finalized_before(got), 5)

    def test_the_encoder_refuses_a_seat_change(self):
        u = sd.BlockUndo(finalized=5, expected=5, leaving=[(sd.account_of_id(4), VState(seat_start=2))],
                         entering=[sd.account_of_id(5)], counts=[], producer=sd.account_of_id(1),
                         before=VState(seat_start=6))
        with self.assertRaises(ValueError):
            f2.encode_form2(self.parent, u)

    def test_the_reader_refuses_a_seat_change(self):
        # Form-1 members with one seat change (4 leaves, 5 enters) after the form byte, with finalized and expected
        # those of a re-anchor at 5: every other check passes, so only the seat-change check refuses it.
        u = sd.BlockUndo(finalized=5, expected=5, leaving=[(sd.account_of_id(4), VState(seat_start=2))],
                         entering=[sd.account_of_id(5)], counts=[], producer=sd.account_of_id(1),
                         before=VState(seat_start=6))
        members = sd.encode_undo(u)
        self.assertEqual(sd.decode_undo(members, 10, self.p).entering, [sd.account_of_id(5)])
        data = b"\x02" + sd.tally_record(self.parent) + members[1:]
        self.refused(data)
        # The same members without the seat change are read.
        u.leaving, u.entering = [], []
        got = f2.decode_part(b"\x02" + sd.tally_record(self.parent) + sd.encode_undo(u)[1:], 10, self.p,
                             opened_round=True, rules_from=True)
        self.assertEqual(got.form, 2)

    def test_cross_checks_of_the_heights_before_the_header(self):
        # finalized and expected of the form-1 members not equal, below the record's finalized height, at h.
        for fin, exp in ((5, 6), (2, 2), (10, 10)):
            u = sd.BlockUndo(finalized=fin, expected=exp, counts=[], producer=sd.account_of_id(1),
                             before=VState(seat_start=fin + 1))
            data = b"\x02" + sd.tally_record(self.parent) + sd.encode_undo(u)[1:]
            self.refused(data)


class ChainRecordReader(unittest.TestCase):
    def test_the_record_reader_round_trips_and_checks(self):
        p, parent, _, _ = worked_case_b()
        rec = sd.tally_record(parent)
        t, rest = f2.read_tally_record(rec + b"xy", 9, p)
        self.assertEqual(rest, b"xy")
        self.assertEqual(sd.tally_record(t), rec)
        for bad_tip in (8, 10):
            with self.assertRaises(sd.UndoMalformed):
                f2.read_tally_record(rec, bad_tip, p)
        with self.assertRaises(sd.UndoMalformed):
            f2.read_tally_record(rec[:-1], 9, p)

    def test_the_size_bound(self):
        p = scaled(4)
        self.assertEqual(f2.form2_size_bound(53, 158), 1 + 5972 + sd.size_bound(53, 158) - 1)
        _, parent, _, u = worked_case_b()
        self.assertLessEqual(len(f2.encode_form2(parent, u)), f2.form2_size_bound(p.seats, p.reach))


if __name__ == "__main__":
    unittest.main()
