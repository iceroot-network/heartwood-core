"""The stored V-F3 records of the re-selection after a demotion (operation demotion_reselect)."""
import hashlib
import json
import os
import re
import unittest

from finality_ref import vectors_mode as vm, vectors_reselect as vr, vectors_rules as vrl
from finality_ref.vectors import rec
from finality_ref.forkchoice import HeldLeaf, TipView, demotion_reselect

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(HERE, "..", "vectors", "vf3.jsonl")

# vf3.jsonl before the re-selection records were added: its length and SHA-256 (the manifest's entry of
# the file at the last freeze). The file must still begin with exactly those bytes.
FROZEN_BYTES = 4854330
FROZEN_SHA256 = "d79090ccb8794303392d91929beeda6a6393b475f747858e6e6708a18e5da9b3"
FROZEN_RECORDS = 842
# the first records of the operation are the hand-written cases and the random ones; the tree cases, appended
# after them, end their note with a suffix of their own
FIRST_RECORDS = 105
RULES_OPS = {"rules_section", "csd2_height_rules", "rules_chain_part", "rules_undo", "rules_undo_bound",
             "rules_written"}
TREE_SUFFIX = "reference only, not replayed by the Rust node yet"
# a note names no plan group, stage, plan step or row of a ledger or register
PLAN_WORDS = re.compile(r"\bgroups?\b|\bstages?\b|\bplan\b|\b(?:L|D|F|HD|S|O|R)-?\d+\b|\b(?:FIN|ID|PQ|AC|MIG|CON|TN)-\d|\bHARDEN\b")


def names_the_plan(note: str) -> bool:
    return PLAN_WORDS.search(note) is not None


def views(record):
    i = record["input"]
    return [i["parent"]] + i["leaves"]


class Vectors(unittest.TestCase):
    def read(self):
        with open(VEC, "rb") as f:
            return f.read()

    def reselect_lines(self):
        """The records of the new operation: the ones that follow the frozen head. The fork choice records with a
        mode member are written after them (tests/test_forkchoice_mode.py)."""
        tail = self.read()[FROZEN_BYTES:].splitlines()
        return tail[:FIRST_RECORDS + len(vr.tree_cases())]

    def test_the_file_begins_with_the_frozen_records_byte_for_byte(self):
        data = self.read()
        head = data[:FROZEN_BYTES]
        self.assertEqual(hashlib.sha256(head).hexdigest(), FROZEN_SHA256)
        self.assertEqual(head.count(b"\n"), FROZEN_RECORDS)
        self.assertTrue(head.endswith(b"\n"))

    def test_the_new_records_follow_and_carry_only_the_new_operation(self):
        tail = self.reselect_lines()
        self.assertEqual(len(tail), FIRST_RECORDS + len(vr.tree_cases()))
        # after them the fork choice records with a mode member (and after those only the records of the
        # finality-rules section, tests/test_rulesrecord.py)
        after = self.read()[FROZEN_BYTES:].splitlines()[len(tail):]
        modes = len(vm.gen_f3_modes(rec))
        # and after those the 37 records of the recovery record's tally part of form 2
        rules = len(vrl.gen_all())
        self.assertEqual(len(after), modes + rules + 37)
        for line in after[modes:modes + rules]:
            self.assertIn(json.loads(line)["op"], RULES_OPS)
        for line in after[modes + rules:]:
            self.assertEqual(json.loads(line)["op"], "tally_undo_recovery")
        for line in after[:modes]:
            self.assertEqual(json.loads(line)["op"], "fork_choice")
        for n, line in enumerate(tail):
            r = json.loads(line)
            self.assertEqual((r["class"], r["op"]), ("V-F3", "demotion_reselect"))
            self.assertEqual(r["note"].endswith(TREE_SUFFIX), n >= FIRST_RECORDS, r["note"])
        # the old records hold no record of the new operation
        self.assertNotIn(b"demotion_reselect", self.read()[:FROZEN_BYTES])

    def test_no_note_names_a_plan_group_a_stage_or_a_row(self):
        for line in self.reselect_lines():
            note = json.loads(line)["note"]
            self.assertFalse(names_the_plan(note), note)

    def test_the_re_selection_records_are_not_listed_as_provisional(self):
        # every rule they carry is decided and they depend on no block format
        from finality_ref import vectors
        with open(os.path.join(HERE, "..", "vectors", "manifest.json")) as f:
            manifest = json.load(f)
        for table in (vectors.PROVISIONAL, manifest["provisional"]):
            self.assertNotIn("demotion_reselect", table["vf3.jsonl"])
        self.assertEqual(vectors.PROVISIONAL, manifest["provisional"])
        # the check can fail: the other entries do name their operations
        self.assertIn("evidence", vectors.PROVISIONAL["vf4.jsonl"])

    def test_the_plan_word_check_can_fail(self):
        for note in ("reference only until group 3.2", "the second stage", "as the plan says", "closed with HARDEN"):
            self.assertTrue(names_the_plan(note), note)
        for note in ("by id: a full tie goes to the lower block id", "finalized height 0: a leaf at height 2",
                     "held tree: the reverted block 21 under 20; leaves: [30]"):
            self.assertFalse(names_the_plan(note), note)

    def test_a_record_takes_a_leaf_that_is_lower_than_the_parent(self):
        # the comparison with the parent is the fork choice's: a larger MHP wins at a lower height
        def takes_lower(r):
            i, tip = r["input"], r["output"]["tip"]
            by_id = {x["block_id"]: x for x in i["leaves"]}
            return tip in by_id and by_id[tip]["height"] < i["parent"]["height"]
        recs = [json.loads(x) for x in self.reselect_lines()]
        self.assertTrue(any(takes_lower(r) for r in recs))
        # the check can fail: it sees no such record among the records of the parent-height cases
        self.assertFalse(takes_lower({"input": {"leaves": [{"block_id": "01", "height": 9}],
                                                "parent": {"height": 9}}, "output": {"tip": "01"}}))
        self.assertFalse(takes_lower({"input": {"leaves": [], "parent": {"height": 9}},
                                      "output": {"tip": "parent"}}))

    def test_every_view_has_an_mhp_below_its_height_the_genesis_view_mhp_0(self):
        # the MHP of a header is a prevoted height of the parent chain, so it is below the block's height; the
        # one block at height 0 is the genesis block (MHP 0), and it is only ever the parent
        recs = [json.loads(x) for x in self.reselect_lines()]
        self.assertEqual(len(recs), FIRST_RECORDS + len(vr.tree_cases()))
        for r in recs:
            i = r["input"]
            for name, v in [("parent", i["parent"])] + [("leaf", x) for x in i["leaves"]]:
                if v["height"] == 0:
                    self.assertEqual((name, v["max_height_prevoted"]), ("parent", 0), r["note"])
                else:
                    self.assertLess(v["max_height_prevoted"], v["height"], r["note"])
                    self.assertGreaterEqual(v["max_height_prevoted"], 0, r["note"])
            self.assertEqual(i["parent"]["height"], i["tip_height"] - 1, r["note"])
            self.assertTrue(i["parent"]["contains_finalized"], r["note"])

    def test_the_holdable_check_of_the_writer_can_fail(self):
        from finality_ref.forkchoice import TipView as TV
        vr.holdable(TV(0, 1, True, True), "x", False)
        vr.holdable(TV(0, 0, True, True), "x", True)
        for view, genesis in ((TV(1, 1, True, True), False), (TV(2, 1, True, True), False), (TV(0, 0, True, True), False),
                              (TV(1, 0, True, True), True)):
            with self.assertRaises(ValueError):
                vr.holdable(view, "x", genesis)

    def test_no_two_flat_records_hold_equal_inputs(self):
        recs = [json.loads(x) for x in self.reselect_lines()]
        seen = {}
        for n, r in enumerate(recs[:FIRST_RECORDS]):
            key = json.dumps(r["input"], sort_keys=True)
            self.assertNotIn(key, seen, "records %d and %d hold the same input" % (seen.get(key, -1), n))
            seen[key] = n
        # a tree record flattens a held tree to its candidates; two trees can flatten to the same leaves, so for
        # them the note (which names the tree) is part of the key, and none repeats a flat record's input
        trees = set()
        for r in recs[FIRST_RECORDS:]:
            self.assertNotIn(json.dumps(r["input"], sort_keys=True), seen, r["note"])
            self.assertNotIn(r["note"], trees)
            trees.add(r["note"])

    def test_each_record_is_answered_by_the_reference_as_stored(self):
        for line in self.reselect_lines():
            r = json.loads(line)
            i = r["input"]
            leaves = [HeldLeaf(bytes.fromhex(x["block_id"]), x["max_height_prevoted"], x["height"], x["received_in_slot"],
                               x["contains_finalized"], x["chain_valid"], x["in_pair"]) for x in i["leaves"]]
            got = demotion_reselect(i["tip_is_one_of_pair"], i["tip_has_child"], i["tip_height"], i["finalized_height"],
                                    TipView(**i["parent"]), leaves)
            self.assertEqual({"action": got.action, "tip": got.where}, r["output"], r["note"])

    def test_the_reference_answers_every_hand_written_expectation(self):
        # the writer writes what the reference answers; this is where the written expectation is checked
        for pair, child, tip_h, fin, parent, leaves, want, note in vr.cases():
            got = demotion_reselect(pair, child, tip_h, fin, parent, leaves)
            self.assertEqual(got.where, vr._want(want), note)
        for blocks, want, note in vr.tree_cases():
            self.assertEqual(vr.tree_record(blocks, note)["output"]["tip"], vr._want(want), note)

    def test_the_tree_records_hold_the_candidates_of_their_tree(self):
        for blocks, _, note in vr.tree_cases():
            r = vr.tree_record(blocks, note)
            ids = [x["block_id"] for x in r["input"]["leaves"]]
            self.assertIn("leaves: [%s]" % ", ".join(i[:2] for i in ids), note)
            self.assertNotIn("21" * 32, ids)        # the reverted block
            self.assertNotIn("20" * 32, ids)        # its parent, the starting tip

    def test_every_case_of_the_task_is_in_the_records(self):
        recs = [json.loads(x) for x in self.reselect_lines()]
        notes = " | ".join(r["note"] for r in recs)
        for word in ("by MHP", "by height", "by receipt", "by id", "only leaf", "without a child", "has a child",
                     "below the finalized height", "finalized height 0", "finalized height 1", "larger MHP"):
            self.assertIn(word, notes)
        self.assertEqual({r["output"]["action"] for r in recs}, {"Keep", "RevertTip"})
        self.assertIn("parent", {r["output"]["tip"] for r in recs})
        self.assertIn("current", {r["output"]["tip"] for r in recs})


if __name__ == "__main__":
    unittest.main()
