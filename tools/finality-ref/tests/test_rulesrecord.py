"""The finality-rules section of CSD-2 and the rules parts of the undo record and the chain record
(docs/spec/state.md). Plain values only: no key, signature or block, and no byte of a record is edited."""
import hashlib
import json
import os
import re
import unittest

from finality_ref import rulesrecord as rr, statedigest as sd, vectors_mode as vm, vectors_rules as vrl
from finality_ref.params import Params
from finality_ref.rng import Rng
from finality_ref.vectors import rec

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
STATE_MD = os.path.join(ROOT, "docs", "spec", "state.md")
VEC = os.path.join(HERE, "..", "vectors", "vf3.jsonl")

# vf3.jsonl before the records of the finality-rules section were appended: its length, SHA-256 and records (the
# manifest's entry of that file). The file must still begin with exactly those bytes.
EARLIER_BYTES = 5051761
EARLIER_SHA256 = "c7915a88a19153d0ca95af2ee3a44ab4fb3dc22c2fa47df9a96fd9e25db1ebb5"
EARLIER_RECORDS = 1294
RULES_OPS = {"rules_section", "csd2_height_rules", "rules_chain_part", "rules_undo", "rules_undo_bound",
             "rules_written"}
PLAN_WORDS = re.compile(r"\bgroups?\b|\bstages?\b|\bplan\b|\b(?:L|D|F|HD|S|O|R)-?\d+\b|\b(?:FIN|ID|PQ|AC|MIG|CON|TN)-\d|\bHARDEN\b")


def spec_example(heading: str) -> dict:
    """The values of the worked example under `heading` in state.md."""
    with open(STATE_MD, encoding="utf-8") as fh:
        text = fh.read()
    part = text.split(heading + "\n", 1)[1]
    m = re.search(r"```text\n(.*?)```", part, re.S)
    return dict(line.split(" = ", 1) for line in m.group(1).splitlines() if " = " in line)


class TheSpecExamples(unittest.TestCase):
    def check(self, name, s, tip):
        e = spec_example(name)
        r = rr.rules_record(s)
        self.assertEqual(int(e["rules_record_length"]), len(r))
        self.assertEqual(e["rules_record"], r.hex())
        self.assertEqual(e["finality_rules_payload"], rr.rules_payload(s).hex())
        self.assertEqual(e["finality_rules_section_hash"], rr.rules_section_hash(s).hex())
        part = rr.encode_chain_part(s)
        self.assertEqual(int(e["chain_rules_part_length"]), len(part))
        self.assertEqual(e["chain_rules_part"], part.hex())
        self.assertEqual(rr.decode_chain_part(part, tip), (s.sequence, s.pending, s.stall))

    def test_example_a_the_lift_of_four_seats(self):
        self.check("### Example: the rules record at the lift", vrl.example_a(), 2)

    def test_example_b(self):
        s = vrl.example_b()
        self.check("### Example: a rules record with a set change, a penalty and a key history", s, 40)
        self.assertEqual(s.penalties[sd.account_of_id(4)][:2], (15, 134))
        self.assertEqual(rr.decode_rules_record(rr.rules_record(s), vrl.EXAMPLE_B_PARAMS), s)

    def test_the_two_hash_constructions_are_the_registry_s(self):
        # TH(tag, x) = SHA-256(u8 len(tag) || tag || x); the tag is 27 bytes
        s = vrl.example_a()
        r = rr.rules_record(s)
        self.assertEqual(len(rr.TAG_RULES), 27)
        self.assertEqual(rr.rules_payload(s), hashlib.sha256(bytes([27]) + rr.TAG_RULES + r).digest())
        name = b"finality-rules"
        self.assertEqual(rr.rules_section_hash(s), hashlib.sha256(
            bytes([25]) + b"heartwood/csd2/section/v1" + bytes([len(name)]) + name + rr.rules_payload(s)).digest())


class RoundTrips(unittest.TestCase):
    def chains(self, count=40):
        rng = Rng(0xA11CE)
        for i in range(count):
            p = vrl._params(i + rng.below(7))
            prof = dict(vrl.PROFILES[i % 5], blocks=10 + rng.below(50))
            yield p, vrl.gen_chain(Rng(rng.u64()), p, prof)

    def test_records_parts_and_reverts_of_random_chains(self):
        for p, (validators, effects) in self.chains():
            s = rr.RulesState.at_lift(validators)
            states = [s.copy()]
            parts = []
            for i, e in enumerate(effects):
                h = rr.LIFT + i
                part = rr.encode_undo_part(rr.apply_block(s, e, h, p))
                u = rr.decode_undo_part(part, h, p)
                self.assertEqual(rr.encode_undo_part(u), part)
                self.assertLessEqual(len(part), rr.undo_part_bound(len(u.records), len(u.pairs), len(u.histories)))
                self.assertGreaterEqual(len(part), 15)
                self.assertEqual(rr.decode_rules_record(rr.rules_record(s), p), s)
                cp = rr.encode_chain_part(s)
                self.assertIn(len(cp), (14, 82))
                self.assertEqual(rr.decode_chain_part(cp, h), (s.sequence, s.pending, s.stall))
                parts.append(part)
                states.append(s.copy())
            for i in range(len(effects) - 1, -1, -1):
                h = rr.LIFT + i
                rr.revert_block(s, rr.decode_undo_part(parts[i], h, p), h, effects[i].round, effects[i].opens)
                self.assertEqual(s, states[i])
                self.assertEqual(rr.rules_record(s), rr.rules_record(states[i]))

    def test_a_block_that_changes_nothing_has_the_fifteen_byte_part(self):
        s = vrl.example_a()
        u = rr.apply_block(s, rr.Effect(round=1), 2, Params())
        self.assertEqual(rr.encode_undo_part(u).hex(), "01" + "00" + "00" + "00000000" * 3)
        self.assertEqual(s, vrl.example_a())

    def test_every_validator_has_a_history_at_the_lift(self):
        s = vrl.example_a()
        self.assertEqual(sorted(s.history), [sd.account_of_id(i) for i in range(1, 5)])
        self.assertTrue(all(v == (1, []) for v in s.history.values()))
        # a validator registered in a later block of round 1 is written as a genesis validator is
        s.history[sd.account_of_id(5)] = (1, [])
        t = rr.RulesState.at_lift([sd.account_of_id(i) for i in range(1, 6)])
        self.assertEqual(rr.rules_record(s), rr.rules_record(t))


class TheRevertChecks(unittest.TestCase):
    """The revert's checks on plain values: a state and an undo that do not fit are refused, and nothing moves."""

    def state(self):
        s = vrl.example_a()
        s.sequence = 2
        return s

    def test_a_set_change_by_more_than_one_only_at_a_recovery_block(self):
        u = rr.RulesUndo(set_change=(0, None))
        s = self.state()
        with self.assertRaises(rr.RevertRefused):
            rr.revert_block(s, u, 9, 3, opened_round=True)
        self.assertEqual(s, self.state())
        rr.revert_block(s, u, 9, 3, opened_round=False, recovery=True)
        self.assertEqual(s.sequence, 0)

    def test_a_set_change_only_at_a_block_that_opens_a_round(self):
        u = rr.RulesUndo(set_change=(1, None))
        s = self.state()
        with self.assertRaises(rr.RevertRefused):
            rr.revert_block(s, u, 9, 3, opened_round=False)
        rr.revert_block(s, u, 9, 3, opened_round=True)
        self.assertEqual(s.sequence, 1)

    def test_the_stall_undo_says_whether_the_block_changed_the_record(self):
        s = vrl.example_a()
        s.stall = (3, 9)
        with self.assertRaises(rr.RevertRefused):
            rr.revert_block(s, rr.RulesUndo(), 9, 3, opened_round=False)
        with self.assertRaises(rr.RevertRefused):
            rr.revert_block(s, rr.RulesUndo(stall=(2, 5)), 10, 3, opened_round=False)
        rr.revert_block(s, rr.RulesUndo(stall=(2, 5)), 9, 3, opened_round=False)
        self.assertEqual(s.stall, (2, 5))
        rr.revert_block(s, rr.RulesUndo(), 7, 2, opened_round=False)
        self.assertEqual(s.stall, (2, 5))

    def test_a_pair_a_record_and_a_history_must_be_held(self):
        a = sd.account_of_id(2)
        for u in (rr.RulesUndo(pairs=[(a, b"\x01" * 32, b"\x02" * 32)]), rr.RulesUndo(records=[(a, None)]),
                  rr.RulesUndo(histories=[(sd.account_of_id(9), None)]), rr.RulesUndo(histories=[(a, (1, 1))])):
            s = vrl.example_a()
            with self.assertRaises(rr.RevertRefused):
                rr.revert_block(s, u, 5, 2, opened_round=False)
            self.assertEqual(s, vrl.example_a())


class WhereItIsWritten(unittest.TestCase):
    def test_only_on_a_chain_with_both_keys_from_the_lift(self):
        self.assertFalse(rr.written(2, None, False))
        self.assertFalse(rr.written(2, 1, False))
        self.assertFalse(rr.written(1, 1, True))
        self.assertTrue(rr.written(2, 1, True))
        self.assertIsNone(rr.rules_lift(None, True))
        self.assertEqual(rr.rules_lift(1, True), 2)

    def test_the_ten_section_digest_puts_the_rules_section_last(self):
        eight = [bytes([i]) * 32 for i in range(8)]
        f, r = b"\x08" * 32, b"\x09" * 32
        ten = rr.height_digest_rules(5, eight, f, r)
        hashes = eight + [sd.section_hash("finality", f), sd.section_hash("finality-rules", r)]
        self.assertEqual(ten, sd.th(sd.TAG_CSD_HEIGHT, (5).to_bytes(4, "little") + b"".join(hashes)))
        self.assertNotEqual(ten, sd.height_digest(5, eight, f))


class Vectors(unittest.TestCase):
    def read(self):
        with open(VEC, "rb") as f:
            return f.read()

    def test_the_file_begins_with_the_earlier_records_byte_for_byte(self):
        head = self.read()[:EARLIER_BYTES]
        self.assertEqual(hashlib.sha256(head).hexdigest(), EARLIER_SHA256)
        self.assertEqual(head.count(b"\n"), EARLIER_RECORDS)
        self.assertTrue(head.endswith(b"\n"))
        for op in RULES_OPS:
            self.assertNotIn(('"op":"%s"' % op).encode(), head)

    def test_the_new_records_follow_every_earlier_record_and_carry_only_the_new_operations(self):
        tail = self.read()[EARLIER_BYTES:].splitlines()[:len(vrl.gen_all())]
        self.assertEqual(len(tail), len(vrl.gen_all()))
        ops = [json.loads(line)["op"] for line in tail]
        self.assertEqual(set(ops), RULES_OPS)
        for line in tail:
            note = json.loads(line)["note"]
            self.assertIsNone(PLAN_WORDS.search(note), note)

    def test_the_worked_examples_are_among_the_records(self):
        recs = [json.loads(line) for line in self.read()[EARLIER_BYTES:].splitlines()]
        records = {r["output"]["record"] for r in recs if r["op"] == "rules_section"}
        self.assertIn(rr.rules_record(vrl.example_a()).hex(), records)
        self.assertIn(rr.rules_record(vrl.example_b()).hex(), records)

    def test_the_mode_records_still_come_just_before(self):
        lines = self.read()[:EARLIER_BYTES].splitlines()
        modes = len(vm.gen_f3_modes(rec))
        for line in lines[-modes:]:
            self.assertIn("mode", json.loads(line)["input"])


if __name__ == "__main__":
    unittest.main()
