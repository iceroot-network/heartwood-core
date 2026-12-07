"""The round start with a recovery record (docs/finality.md sections 4, 11, 13 and 14.2, with the rulings on the
recovery record: due exactly once by the chain; step 0 before the effect and the check; void first, then reject
(sequence, anchor, listed accounts), then apply; several records at one block decided in order on the state the
earlier ones left; the crossing block judged after step 0: free of the pause and rule 2 against the anchor; the
key table after this round start's enactment; the missed slots of empty rounds before the crossing charged to the
parent round's set)."""
import unittest

from finality_ref import recoveryworld as rw
from finality_ref.params import scaled
from finality_ref.recovery import RecoveryRecord, due_records


def stalled(extra=None, **kw):
    """Four seats of six registered validators; seats 1 and 2 go offline from world round 2, so finality stops
    (T = 3 of 4); `extra` overrides rounds."""
    rounds = [{} for _ in range(8)]
    for r in range(2, 8):
        rounds[r] = {"offline": [1, 2]}
    for r, ev in (extra or {}).items():
        rounds[r] = dict(rounds[r], **ev)
    p = scaled(4, stall_alert_rounds=2, stall_pause_rounds=3, **kw)
    return p, [3, 4, 1, 2, 5, 6], rounds


def rec(round_, set_id, anchor, validators, where="chain"):
    return {"round": round_, "set_id": set_id, "anchor_height": anchor, "anchor": where, "validators": validators}


def row(out, r):
    return next(x for x in out["rows"] if x["r"] == r)


class Crossing(unittest.TestCase):
    def test_due_exactly_once_and_equal_to_due_records(self):
        recs = [RecoveryRecord(5, 2, 1, bytes(32), ()), RecoveryRecord(6, 3, 1, bytes(32), ()),
                RecoveryRecord(9, 4, 1, bytes(32), ())]
        for parent in range(1, 12):
            for block in range(parent, 13):
                got = rw.crossing_due(recs, parent, block)
                applied = {(x.round, x.set_id) for x in recs if x.round <= parent}
                self.assertEqual(got, due_records(recs, block, applied))
        self.assertEqual(rw.crossing_due(recs, 5, 5), [])          # a record at the parent's round is not due
        self.assertEqual([x.round for x in rw.crossing_due(recs, 4, 7)], [5, 6])


class Worlds(unittest.TestCase):
    def test_no_record_is_the_world_without_a_release(self):
        p, ranking, rounds = stalled()
        a = rw.run_world(p, ranking, rounds, [])
        self.assertIsNone(a["refused"])
        self.assertEqual(row(a, 7)["level"], "paused")

    def test_an_applied_record(self):
        p, ranking, rounds = stalled()
        base = rw.run_world(p, ranking, rounds, [])
        out = rw.run_world(p, ranking, rounds, [rec(6, 2, row(base, 4)["tip"], [3, 4, 5, 6])])
        self.assertIsNone(out["refused"])
        x = row(out, 5)
        self.assertEqual(x["decisions"], [[6, 2, "apply", None]])
        self.assertEqual(x["sequence"], 2)
        self.assertEqual(x["seated"], [3, 4, 5, 6])
        self.assertEqual(x["level"], "ok")  # free of the pause
        self.assertEqual(x["mhp"], row(base, 4)["tip"])  # rule 2 against the anchor
        self.assertEqual(x["stall"][0], 6)                        # the last advance at the applying block
        self.assertGreater(row(out, 7)["finalized"], row(base, 7)["finalized"])
        self.assertNotEqual(row(base, 5)["level"], "ok")

    def test_a_void_record_changes_nothing(self):
        p, ranking, rounds = stalled()
        base = rw.run_world(p, ranking, rounds, [])
        out = rw.run_world(p, ranking, rounds, [rec(6, 2, row(base, 4)["finalized"] - 1, [3, 4, 5, 6])])
        self.assertEqual(row(out, 5)["decisions"], [[6, 2, "void", None]])
        strip = lambda o: [{k: v for k, v in x.items() if k != "decisions"} for x in o["rows"]]
        self.assertEqual(strip(out), strip(base))

    def test_rejects_each_reason(self):
        p, ranking, rounds = stalled()
        base = rw.run_world(p, ranking, rounds, [])
        tip4 = row(base, 4)["tip"]
        for r_, why in ((rec(6, 0, tip4, [3, 4, 5, 6]), "sequence_not_above"),
                        (rec(6, 2, tip4, [3, 4, 5, 6], "other"), "anchor_not_ancestor"),
                        (rec(6, 2, tip4 + 1, [3, 4, 5, 6]), "anchor_not_ancestor"),
                        (rec(6, 2, tip4, [3, 4, 5, 9]), "listed_not_registered")):
            out = rw.run_world(p, ranking, rounds, [r_])
            self.assertEqual(out["refused"]["code"], "recovery_not_applicable")
            self.assertEqual(out["refused"]["reason"], why)
            self.assertEqual(out["refused"]["height"], tip4 + 1)

    def test_step_zero_before_an_effect_due_at_the_crossing(self):
        # A change recorded early and due at the crossing round: the record with set_id = sequence + 1 applies.
        p, ranking, rounds = stalled(election_check_rounds=1)
        rounds[1] = dict(rounds[1], ranking=[3, 4, 5, 1, 2, 6])
        base = rw.run_world(p, ranking, rounds, [])
        self.assertTrue(any(e[0] == "election" for e in base["log"]))
        seq = row(base, 4)["sequence"]
        out = rw.run_world(p, ranking, rounds, [rec(6, seq + 1, row(base, 4)["tip"], [3, 4, 5, 6])])
        self.assertIsNone(out["refused"])
        self.assertEqual(row(out, 5)["sequence"], seq + 1)

    def test_two_records_at_one_block_after_an_empty_round(self):
        p, ranking, rounds = stalled()
        rounds[4] = {"offline": [1, 2, 3, 4, 5, 6]}
        base = rw.run_world(p, ranking, rounds, [])
        tip = row(base, 3)["tip"]
        out = rw.run_world(p, ranking, rounds, [rec(5, 2, tip, [3, 4, 5, 6]), rec(6, 3, tip - 1, [1, 2, 3, 4])])
        self.assertEqual(row(out, 5)["decisions"], [[5, 2, "apply", None], [6, 3, "void", None]])
        self.assertEqual(row(out, 4)["seated"], [3, 4, 1, 2])     # the empty round: the parent round's set
        self.assertEqual(row(out, 4)["missed"], [1, 2, 3, 4])

    def test_keys_after_the_enactment_of_the_crossing_round_start(self):
        p, ranking, rounds = stalled()
        rounds[5] = dict(rounds[5], rotate=[5])
        base = rw.run_world(p, ranking, rounds, [])
        out = rw.run_world(p, ranking, rounds, [rec(6, 2, row(base, 4)["tip"], [3, 4, 5, 6])])
        self.assertIn([5, 1], row(out, 5)["keys"])  # the listed validator's new key

    def test_the_check_after_the_recovery_and_a_jailed_listed_validator(self):
        p, ranking, rounds = stalled(election_check_rounds=1)
        rounds[3] = dict(rounds[3], jail=[5])
        base = rw.run_world(p, ranking, rounds, [])
        out = rw.run_world(p, ranking, rounds, [rec(6, 2, row(base, 4)["tip"], [3, 4, 5, 6])])
        self.assertIsNone(out["refused"])
        self.assertIn(5, row(out, 5)["seated"])  # seated although jailed
        self.assertIn(["election", 5, row(out, 5)["height"], 5, 1], out["log"])  # the check removes it first

    def test_the_sequence_after_a_skip_and_the_next_gated_change(self):
        p, ranking, rounds = stalled(election_check_rounds=1)
        base = rw.run_world(p, ranking, rounds, [])
        out = rw.run_world(p, ranking, rounds, [rec(6, 7, row(base, 4)["tip"], [3, 4, 5, 6])])
        self.assertEqual(row(out, 5)["sequence"], 7)
        effects = [e for e in out["log"] if e[0] == "effect" and e[1] > 5]
        self.assertTrue(effects and effects[0][4] == 8)

    def test_a_survivor_whose_record_is_above_the_anchor_keeps_refusing(self):
        p, ranking, rounds = stalled()
        base = rw.run_world(p, ranking, rounds, [])
        out = rw.run_world(p, ranking, rounds, [rec(6, 2, row(base, 4)["finalized"], [3, 4, 5, 6])])
        self.assertTrue(any(e[0] == "forger_skips" and e[3].startswith("would_contradict") for e in out["log"]))


class Chains(unittest.TestCase):
    def test_revert_across_the_crossing_and_replay(self):
        p, ranking, rounds = stalled()
        rounds[4] = {"offline": [1, 2, 3, 4, 5, 6]}
        base = rw.run_world(p, ranking, rounds, [])
        tip = row(base, 3)["tip"]
        out = rw.run_world(p, ranking, rounds, [rec(5, 2, tip, [3, 4, 5, 6]), rec(6, 3, tip - 1, [1, 2, 3, 4])])
        res = rw.revert_and_replay(out, 1)
        self.assertTrue(res["revert_ok"] and res["replay_ok"])
        self.assertEqual([h for h, _ in res["forms"]], [row(out, 5)["height"]])


if __name__ == "__main__":
    unittest.main()
