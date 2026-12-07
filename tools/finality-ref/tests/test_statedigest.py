"""The finality section of CSD-2 and the tally part of a block's undo record (docs/spec/state.md)."""
import json
import os
import re
import struct
import sys
import unittest

from finality_ref import csd2_today, statedigest as sd, vectors_state as vs
from finality_ref.hashing import th
from finality_ref.params import ICEROOT, scaled
from finality_ref.rng import Rng
from finality_ref.tally import Tally

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
STATE_MD = os.path.join(ROOT, "docs", "spec", "state.md")

# The running hashes that the node's identity test pins for the stored chains without the finality fields key
# (tools/difftest/tests/fin2_fields_identity.rs, PINNED and PINNED_BY_SLOT): SHA-256 over the milestone entries'
# fingerprints, the genesis block's id, and each later block's id and CSD-2 height digest.
RUST_PINS = {
    ("id", "devnet-53"): "c9a76d5851f6eac59b1c0031c79beaf3169532da66855be4a259fe009d9c1966",
    ("id", "donations"): "e185d7a32e4bdd421f8117d11684afaa780c7a30819005fe80a08540eb73a2d8",
    ("id", "gaps"): "c301f5289fe03ac31efc330fc9bfceb9ad8994eb10b984f2bdf12af5342c3a7e",
    ("id", "tour"): "b028c4a70ccb4a8409e35e1d1ee87d5a210b4389cd76d0f472c2bc3737d0c52c",
    ("fin", "slots"): "21e9be848b1f3cb06130d3896104bb82837552b05c37a66b78d118460a97de88",
}


def spec_block(heading: str) -> dict:
    with open(STATE_MD, encoding="utf-8") as fh:
        text = fh.read()
    part = text.split(heading, 1)[1]
    m = re.search(r"```text\n(.*?)```", part, re.S)
    return dict(line.split(" = ", 1) for line in m.group(1).splitlines() if " = " in line)


def run_chain(p, members, blocks):
    """Forward run: the tally, the per-operation undo records of each block and the record after each."""
    t = Tally.anchored(p, vs.ANCHOR, members)
    ops_per_block, records = [], [sd.tally_record(t)]
    for b in blocks:
        h = t.tip + 1
        ops = [t.seat_change(x, y, h) for x, y in b["seat"]]
        ops.append(t.apply(h, b["header"][0], b["header"][1]))
        ops_per_block.append(ops)
        records.append(sd.tally_record(t))
    return t, ops_per_block, records


def state_of(t: Tally):
    return (t.anchor, t.finalized, t.expected, t.tip, dict(t.prevotes), dict(t.precommits),
            {k: (s.seat_start, s.max_prevoted, s.max_precommitted, s.last_own, [tuple(x) for x in s.own_blocks])
             for k, s in t.val.items()})


class TheSpecExample(unittest.TestCase):
    def test_the_four_seat_example_of_state_md(self):
        e = spec_block("### Example: a tally of four seats")
        p = scaled(4)
        self.assertEqual((p.reach, p.threshold), (11, 3))
        t = Tally.anchored(p, 1, [1, 2, 3, 4])
        parts = {}
        for seat, v, m in [([], 1, 0), ([], 2, 0), ([], 3, 0), ([], 4, 0), ([(4, 5)], 5, 0), ([], 1, 2)]:
            h = t.tip + 1
            ops = [t.seat_change(a, b, h) for a, b in seat] + [t.apply(h, v, m)]
            parts[h] = sd.encode_undo(sd.block_undo(ops))
        self.assertEqual((t.finalized, t.expected), (1, 4))
        r = sd.tally_record(t)
        self.assertEqual(r.hex(), e["tally_record"])
        self.assertEqual(len(r), int(e["tally_record_length"]))
        pay = sd.tally_digest(t)
        self.assertEqual(pay.hex(), e["finality_payload"])
        self.assertEqual(th(b"heartwood/finality-tally/v1", r), pay)
        self.assertEqual(sd.section_hash("finality", pay).hex(), e["finality_section_hash"])
        for h in (6, 7):
            self.assertEqual(parts[h].hex(), e["tally_part_%d" % h])
            self.assertEqual(len(parts[h]), int(e["tally_part_%d_length" % h]))
        self.assertEqual(sd.size_bound(4, 11), int(e["tally_part_bound_4_11"]))
        self.assertEqual(sd.size_bound(53, 158), int(e["tally_part_bound_53_158"]))
        # the figure for a block with no seat change, written in the text
        self.assertEqual(73 + 13 * 160 + 8 * 159 + 36 * 52, 5297)


class TheRecord(unittest.TestCase):
    def test_the_record_is_the_frtally1_order_with_accounts(self):
        """With a 4-byte id in place of each 32-byte account the record is the FRTALLY1 test digest's
        body (docs/finality.md 6.1), so the two differ only where the specification says."""
        rng = Rng(0xA11)
        for i in range(40):
            p = scaled(4 + i % 4)
            members, blocks = vs.gen_blocks(Rng(rng.u64()), p, vs.PROFILES[i % 5])
            t, _, _ = run_chain(p, members, blocks)
            body = sd.tally_record(t, account_of=lambda k: struct.pack("<I", k))
            self.assertEqual(Tally.digest(t), __import__("hashlib").sha256(b"FRTALLY1" + body).digest())

    def test_the_tag_and_its_length(self):
        self.assertEqual(sd.TAG_TALLY, b"heartwood/finality-tally/v1")
        self.assertEqual(len(sd.TAG_TALLY), 27)

    def test_the_section_is_written_from_the_lift_only(self):
        self.assertIsNone(sd.lift_height(None))
        self.assertEqual(sd.lift_height(1), 2)
        self.assertFalse(sd.written(1, sd.lift_height(1)))
        self.assertTrue(sd.written(2, sd.lift_height(1)))
        for h in (1, 2, 3, 10 ** 6):
            self.assertFalse(sd.written(h, None))

    def test_a_key_in_an_entry_other_than_height_1_has_no_lift(self):
        """The key is accepted only in the entry at height 1; the reference gives no lift for another."""
        for entry in (0, 2, 5, 1000):
            with self.assertRaises(ValueError):
                sd.lift_height(entry)


class TodaysDigests(unittest.TestCase):
    """Without the finality section the height digest is today's, byte for byte."""

    def test_the_states_against_the_stored_id_vectors(self):
        sections, steps = {}, {}
        with open(os.path.join(ROOT, "vectors", "id", "I12.jsonl"), encoding="ascii") as fh:
            for line in fh:
                r = json.loads(line)
                if r.get("op") == "csd2_sections":
                    sections[(r["input"]["chain"], r["input"]["height"])] = r["output"]
                elif r.get("op") == "chain_replay":
                    for s in r["output"]["steps"]:
                        steps[(r["input"]["chain"], s["height"])] = s["csd2_height_digest"]
        seen = 0
        for chain, vec, h, eight, today in csd2_today.STATES:
            got = sd.height_digest(h, [bytes.fromhex(x) for x in eight]).hex()
            self.assertEqual(got, today)
            if (chain, h) in sections:
                self.assertEqual([s["hash"] for s in sections[(chain, h)]["sections"]], list(eight))
                self.assertEqual(sections[(chain, h)]["height_digest"], today)
                seen += 1
            if (chain, h) in steps:
                self.assertEqual(steps[(chain, h)], today)
                seen += 1
        self.assertGreaterEqual(seen, 10)

    def test_every_height_of_every_stored_chain_through_the_rules_model(self):
        """The rules model of tools/idref replays the five stored chains; at every height the reference's
        composition with no finality section equals the model's height digest, and the running hashes over
        ids and digests are the ones the node's identity test pins. The table of states equals the model's."""
        sys.path.insert(0, os.path.join(ROOT, "tools", "idref"))
        try:
            from idref import apiref, config as C, model as M
        finally:
            sys.path.pop(0)
        import hashlib
        table = {(c, v, h): (eight, d) for c, v, h, eight, d in csd2_today.STATES}
        heights = 0
        for (vec, name), pin in sorted(RUST_PINS.items()):
            w = apiref.load_world(name, os.path.join(ROOT, "vectors", vec))
            run = hashlib.sha256()
            run.update(C.fingerprint(apiref.milestone_entry(w.cfg)))
            run.update(w.genesis_hash)
            for st in w.states:
                c = M.csd2(st)
                mine = sd.height_digest(st.height, c.section_hashes)
                self.assertEqual(mine, c.height_digest, "%s at %d" % (name, st.height))
                key = (name, vec, st.height)
                if key in table:
                    self.assertEqual(list(table[key][0]), [x.hex() for x in c.section_hashes])
                    self.assertEqual(table[key][1], mine.hex())
                if st.height >= 2:
                    run.update(st.last_id)
                    run.update(mine)
                heights += 1
            self.assertEqual(run.hexdigest(), pin, name)
        self.assertEqual(heights, 18 + 12 + 14 + 56 + 150)


class TheUndoPart(unittest.TestCase):
    def check_chain(self, p, members, blocks):
        t, ops_per_block, records = run_chain(p, members, blocks)
        bound = sd.size_bound(p.seats, p.reach)
        parts = []
        for i, ops in enumerate(ops_per_block):
            h = vs.ANCHOR + 1 + i
            u = sd.block_undo(ops)
            b = sd.encode_undo(u)
            parts.append(b)
            d = sd.decode_undo(b, h, p)
            self.assertEqual(d, u)
            self.assertEqual(sd.encode_undo(d), b)
            s, c, pp = len(u.leaving), len(u.counts), len(u.pruned)
            k = sum(len(x.own_blocks) for _, x in u.leaving) + len(u.before.own_blocks) + sum(len(x) for _, x in u.pruned)
            self.assertLessEqual(c, p.reach + 2)
            self.assertLessEqual(k, p.reach + 1)
            self.assertLessEqual(pp, min(p.seats - s, p.seats - 1))
            self.assertEqual(len(b), 73 + 84 * s + 36 * pp + 13 * c - 8 * sum(1 for _, x in u.counts if x is None) + 8 * k)
            self.assertLessEqual(len(b), bound)
        # unwind block by block through the stored parts: each step is the forward tally one block earlier
        for i in range(len(blocks) - 1, -1, -1):
            h = vs.ANCHOR + 1 + i
            sd.revert_block(t, sd.decode_undo(parts[i], h, p), h)
            self.assertEqual(sd.tally_record(t), records[i])
        self.assertEqual(state_of(t), state_of(Tally.anchored(p, vs.ANCHOR, members)))
        return parts

    def test_apply_then_revert_through_the_encoded_part_restores_the_tally(self):
        rng = Rng(0x0BAD5EED)
        profiles = list(vs.PROFILES) + [{"rounds": 12, "stall": [2, 8, 2], "change": 300, "switch": 300},
                                        {"rounds": 9, "change": 1000, "many": 500, "miss": 300}]
        n = 0
        for i in range(400):
            p = scaled(3 + i % 8)
            members, blocks = vs.gen_blocks(Rng(rng.u64()), p, profiles[i % len(profiles)])
            self.check_chain(p, members, blocks)
            n += len(blocks)
        for i in range(12):
            prof = [{"rounds": 6, "change": 600, "switch": 100}, {"rounds": 8, "stall": [1, 6, 18], "change": 400},
                    {"rounds": 4, "change": 1000, "many": 1000}][i % 3]
            members, blocks = vs.gen_blocks(Rng(rng.u64()), ICEROOT, prof)
            self.check_chain(ICEROOT, members, blocks)
            n += len(blocks)
        self.assertGreater(n, 10000)

    def test_the_reader_s_limits_admit_no_part_above_the_bound(self):
        """The stated bound follows from the reader's checks: with every count the checks admit at its
        limit, the largest part is the bound, for each pair of seats and reach of the bound vectors."""
        for n, w in [(53, 158), (4, 11), (7, 20), (10, 29), (101, 302), (1, 2)]:
            self.assertEqual(sd.largest_admitted(n, w), sd.size_bound(n, w), (n, w))
            for s in range(n + 1):
                self.assertLessEqual(sd.max_pruned(n, s), n - s)
                self.assertLessEqual(sd.max_pruned(n, s), n - 1)
        self.assertEqual(sd.largest_admitted(53, 158), 7877)

    def test_the_part_reverts_as_the_reference_s_own_undo_does(self):
        rng = Rng(0x5A5A)
        for i in range(60):
            p = scaled(4 + i % 5)
            members, blocks = vs.gen_blocks(Rng(rng.u64()), p, vs.PROFILES[i % 5])
            a, ops_per_block, _ = run_chain(p, members, blocks)
            b, _, _ = run_chain(p, members, blocks)
            for i2 in range(len(blocks) - 1, -1, -1):
                h = vs.ANCHOR + 1 + i2
                for u in reversed(ops_per_block[i2]):
                    a.revert(u)
                sd.revert_block(b, sd.decode_undo(sd.encode_undo(sd.block_undo(ops_per_block[i2])), h, p), h)
                self.assertEqual(state_of(a), state_of(b))

    def test_the_seat_term_and_a_count_list_longer_than_n_are_reached(self):
        """Two of the bound's terms are reached in the generated chains: a block with every seat changing,
        and parts whose count list is longer than N on 53 seats under a stall. The bound is an upper
        bound; it is not shown tight (c = W + 2, K = W + 1 and a large p together are not reached)."""
        members, blocks = vs.gen_blocks(Rng(7), ICEROOT, {"rounds": 4, "change": 1000, "many": 1000})
        t, ops_per_block, _ = run_chain(ICEROOT, members, blocks)
        self.assertTrue(any(len(sd.block_undo(o).leaving) == 53 for o in ops_per_block))
        longest = 0
        for seed in range(3):
            members, blocks = vs.gen_blocks(Rng(100 + seed), ICEROOT, {"rounds": 9, "stall": [1, 7, 18]})
            _, ops_per_block, _ = run_chain(ICEROOT, members, blocks)
            longest = max(longest, max(len(sd.block_undo(o).counts) for o in ops_per_block))
        self.assertGreater(longest, 53)
        self.assertLessEqual(longest, ICEROOT.reach + 2)


if __name__ == "__main__":
    unittest.main()
