"""Tests of idref.measure: the worked examples of docs/spec/indexer.md, the shared reliability and memo vectors, the
rules on plain facts, the scripted chains against the rules model, and the stored corpus.

Run from tools/idref:   python3 -B -m unittest discover -s tests -p 'test_measure.py'

Every chain is a script of valid operations; no test builds a tampered or invalid input of any kind.
"""

import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from idref import measure as MS  # noqa: E402
from idref import measurechain as MC  # noqa: E402
from idref import measurecorpus as CO  # noqa: E402
from idref import measurescripts as SC  # noqa: E402
from idref import vecworld as W  # noqa: E402

R = 10**18
D = 86_400


def vector_records(op):
    with open(os.path.join(W.VEC_DIR, "I19.jsonl"), encoding="ascii") as f:
        lines = f.read().splitlines()
    return [r for r in map(json.loads, lines[1:]) if r["op"] == op]


def facts(blocks=(), snaps=(), transfers=(), decls=(), validators=("V",), memos=(), seats=3, block_time=100):
    """A chain written by hand: validators V (and the others named), nothing else."""
    snaps = list(snaps) or [MS.Snap(1, 1, 0)]
    return MS.Chain(seats, block_time, {v: MS.ValInfo("name" + v.lower()) for v in validators}, list(blocks), snaps,
                    list(transfers), {"V": list(decls)}, list(memos), {})


def tip_block(height, time):
    return MS.BlockFact(height, time, "O", 0)


class SharedVectors(unittest.TestCase):
    def test_the_unicode_tables_are_those_of_the_text(self):
        import unicodedata
        self.assertIn(unicodedata.unidata_version, ("15.0.0", "15.1.0"))

    def test_the_ranges_of_the_node_are_the_categories_of_the_unicode_tables(self):
        import re
        import unicodedata
        path = os.path.join(W.REPO, "packages", "indexer", "src", "declarations.rs")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        block = text[text.index("const REFUSED"):]
        block = block[:block.index("];")]
        ranges = [(int(a, 16), int(b, 16)) for a, b in re.findall(r"\(0x([0-9A-Fa-f]+), 0x([0-9A-Fa-f]+)\)", block)]
        self.assertEqual(len(ranges), 25)
        listed = {c for lo, hi in ranges for c in range(lo, hi + 1)}
        wanted = {c for c in range(0x110000) if unicodedata.category(chr(c)) in MS._BAD_CATEGORIES}
        self.assertEqual(listed, wanted)

    def test_memos(self):
        recs = vector_records("declaration_memo")
        self.assertGreater(len(recs), 40)
        for r in recs:
            self.assertEqual(MS.parse_memo(r["input"]["memo"]), r["output"], r["input"]["memo"])

    def test_reliability(self):
        recs = vector_records("reliability")
        self.assertGreaterEqual(len(recs), 28)
        for r in recs:
            i = r["input"]
            out = MS.reliability_figure(i["as_of_seconds"], i["window_days"], i["seated"], i["produced"], i["missed"])
            self.assertEqual(out, r["output"], r["note"])

    def test_terms(self):
        for r in vector_records("terms_effective"):
            self.assertEqual(MS.effective_from(r["input"]["declared_seconds"], r["input"]["interval_days"]),
                             r["output"]["effective_seconds"])

    def test_the_specification_figure(self):
        out = MS.reliability_figure(1905000, 30, [[0, 1905000]], [[8, 296, 6000]], [[420000, 4240, 3]])
        self.assertEqual((out["produced"], out["missed"], out["seated_seconds"], out["ppm"]), (6000, 3, 1905000, 999500))
        out = MS.reliability_figure(1905000, 30, [[1500000, 1905000]], [[8, 296, 6000]], [[420000, 4240, 3]])
        self.assertEqual((out["ppm"], out["reason"], out["seated_seconds"]), (None, "insufficient_history", 405000))


class WorkedExamples(unittest.TestCase):
    """indexer.md 6.6, with the numbers of the text."""

    def example_one(self):
        weights = [(600, 400, 1000), (600, 200, 1200), (300, 200, 1500), (300, 100, 1600)]
        times = [1_730_000, 1_760_000, 1_790_000, 1_810_000]
        snaps = [MS.Snap(1, 1, 0)] + [MS.Snap(i + 2, 2, t, weights={"V": {"X": x * R, "Y": y * R, "Z": z * R}})
                                      for i, (t, (x, y, z)) in enumerate(zip(times, weights))]
        blocks = [MS.BlockFact(2, 1_735_000, "V", 171 * R // 100), MS.BlockFact(3, 1_765_000, "V", 19 * R // 10),
                  MS.BlockFact(4, 1_795_000, "V", 171 * R // 100), tip_block(5, 1_950_000)]
        for s in snaps[1:]:
            s.height = 2
        return blocks, snaps

    def test_one_interval(self):
        blocks, snaps = self.example_one()
        tr = [MS.Transfer(5, 1_817_400, 0, "P", (("X", 1197 * R // 10000),)),
              MS.Transfer(5, 1_854_400, 0, "P", (("X", 1197 * R // 10000),)),
              MS.Transfer(5, 1_823_400, 0, "P", (("Y", R // 10),)), MS.Transfer(5, 1_904_400, 0, "P", (("Y", 197 * R // 10000),))]
        c = facts(blocks, snaps, tr, [MS.Decl(0, 2, 100_000, 2000, 1, "P")])
        iv = [i for i in MS.measure(c, "V", 5) if i["start_seconds"] == 1_728_000][0]
        self.assertEqual(iv["pool"], 5_320_000_000_000_000_000)
        self.assertEqual(iv["owed"], 1_064_000_000_000_000_000)
        self.assertEqual(iv["snapshots"], 4)
        self.assertEqual({k: v["expected"] for k, v in iv["voters"].items()},
                         {"X": 239_400_000_000_000_000, "Y": 119_700_000_000_000_000, "Z": 704_900_000_000_000_000})
        self.assertEqual({k: v["credited"] for k, v in iv["voters"].items()},
                         {"X": 239_400_000_000_000_000, "Y": 100_000_000_000_000_000, "Z": 0})
        self.assertEqual((iv["expected"], iv["credited"], iv["shortfall"]),
                         (1_064_000_000_000_000_000, 339_400_000_000_000_000, 724_600_000_000_000_000))
        self.assertEqual((iv["ratio_ppm"], iv["state"], iv["shows_shortfall"], iv["paid_total"]),
                         (318_984, "closed", True, 339_400_000_000_000_000))

    def test_overlapping_windows(self):
        # interval 19 (expected 0.2 for X) and interval 20 (expected 0.2394 for X, as above)
        blocks, snaps = self.example_one()
        snaps.append(MS.Snap(9, 2, 1_650_000, weights={"V": {"X": 5 * R}}))
        blocks.insert(0, MS.BlockFact(2, 1_660_000, "V", R))
        blocks = [MS.BlockFact(i + 2, b.time, b.producer, b.payout) for i, b in enumerate(sorted(blocks, key=lambda b: b.time))]
        snaps.sort(key=lambda s: s.time)
        for s in snaps[1:]:
            s.height = 2
        tr = [MS.Transfer(6, 1_718_000, 0, "P", (("X", 5 * R // 100),)), MS.Transfer(6, 1_738_000, 0, "P", (("X", 25 * R // 100),)),
              MS.Transfer(6, 1_820_000, 0, "P", (("X", R // 10),))]
        c = facts(blocks, snaps, tr, [MS.Decl(0, 2, 100_000, 2000, 1, "P")])
        by_start = {i["start_seconds"]: i for i in MS.measure(c, "V", 6)}
        self.assertEqual(by_start[1_641_600]["voters"]["X"], {"expected": 2 * R // 10, "credited": 2 * R // 10, "shortfall": 0})
        self.assertEqual(by_start[1_728_000]["voters"]["X"],
                         {"expected": 239_400_000_000_000_000, "credited": 2 * R // 10, "shortfall": 39_400_000_000_000_000})

    def test_terms_changes(self):
        c = facts([tip_block(2, 3_000_000)], decls=[MS.Decl(0, 2, 100_000, 1000, 1, "P"), MS.Decl(1, 2, 3 * D + 5000, 1000, 7, "P")])
        entries = MS.timeline(c, "V", 2)
        self.assertEqual([e["effective_from_seconds"] for e in entries], [259_200, 604_800])
        spans = [(i["start"], i["end"]) for i in MS.produce_intervals(entries, 1_300_000)]
        self.assertEqual(spans, [(259_200, 345_600), (345_600, 432_000), (432_000, 518_400), (518_400, 604_800),
                                 (604_800, 1_209_600)])


class Rules(unittest.TestCase):
    def test_a_latest_declaration_that_takes_effect_first_wins(self):
        # weekly declared first (effective day 7), daily declared later (effective day 3): the daily is in force
        # from day 3 on, and again at day 7 because it is the later of the two
        c = facts([tip_block(2, 12 * D)], decls=[MS.Decl(0, 2, D + 3 * 3600, 3000, 7, "P"), MS.Decl(1, 2, D + 9 * 3600, 1000, 1, "Q")])
        entries = MS.timeline(c, "V", 2)
        self.assertEqual([e["effective_from_seconds"] for e in entries], [7 * D, 3 * D])
        ivs = MS.produce_intervals(entries, 12 * D)
        self.assertEqual({i["terms"]["payout_address"] for i in ivs}, {"Q"})
        self.assertEqual(ivs[0]["start"], 3 * D)
        self.assertEqual(len(ivs), 9)

    def test_no_terms_no_interval_and_a_gap_is_skipped(self):
        c = facts([tip_block(2, 5 * D)])
        self.assertEqual(MS.measure(c, "V", 2), [])
        c = facts([tip_block(2, 20 * D)], decls=[MS.Decl(0, 2, 5 * D, 1000, 7, "P")])
        self.assertEqual([i["start"] for i in MS.produce_intervals(MS.timeline(c, "V", 2), 20 * D)], [7 * D])

    def test_a_declaration_after_the_as_of_block_is_ignored(self):
        c = facts([tip_block(2, 10 * D), tip_block(3, 11 * D)], decls=[MS.Decl(0, 3, D, 1000, 1, "P")])
        self.assertEqual(MS.measure(c, "V", 2), [])
        self.assertEqual(MS.timeline(c, "V", 2), [])
        self.assertEqual(len(MS.timeline(c, "V", 3)), 1)

    def test_interval_states(self):
        c = facts([tip_block(2, 5 * D)], decls=[MS.Decl(0, 2, 0, 1000, 1, "P")])
        self.assertEqual([i["state"] for i in MS.measure(c, "V", 2)], ["closed", "closed", "closed", "settling"])
        c = facts([tip_block(2, 4 * D - 1)], decls=[MS.Decl(0, 2, 0, 1000, 1, "P")])   # the day grid starts at 86,400
        self.assertEqual([i["start_seconds"] for i in MS.measure(c, "V", 2)], [D, 2 * D])

    def snaps_one_voter(self, times, weights):
        return [MS.Snap(1, 1, 0)] + [MS.Snap(i + 2, 2, t, weights={"V": {"X": w}} if w else {"V": {}}) for i, (t, w) in enumerate(zip(times, weights))]

    def test_expected_is_floored_and_never_above_owed(self):
        # three voters of equal weight at one snapshot: owed = 10, each 3
        snaps = [MS.Snap(1, 1, 0), MS.Snap(2, 2, 2 * D + 5, weights={"V": {"X": 1, "Y": 1, "Z": 1}})]
        blocks = [MS.BlockFact(2, 2 * D + 10, "V", 100), tip_block(3, 5 * D)]
        c = facts(blocks, snaps, decls=[MS.Decl(0, 2, 0, 1000, 1, "P")])
        iv = MS.measure(c, "V", 3)[1]
        self.assertEqual((iv["pool"], iv["owed"], iv["expected"]), (100, 10, 9))
        self.assertEqual({v["expected"] for v in iv["voters"].values()}, {3})

    def test_no_snapshot_means_no_expected_share(self):
        blocks = [MS.BlockFact(2, 2 * D + 10, "V", 100), tip_block(3, 5 * D)]
        c = facts(blocks, decls=[MS.Decl(0, 2, 0, 1000, 1, "P")])
        iv = MS.measure(c, "V", 3)[1]
        self.assertEqual((iv["snapshots"], iv["owed"], iv["expected"], iv["ratio_ppm"], iv["shows_shortfall"]), (0, 10, 0, 1_000_000, False))

    def test_a_snapshot_without_weight_adds_a_sample_of_zero(self):
        snaps = [MS.Snap(1, 1, 0), MS.Snap(2, 2, 2 * D + 5, weights={"V": {"X": 4}}), MS.Snap(3, 2, 2 * D + 50, weights={"V": {}})]
        blocks = [MS.BlockFact(2, 2 * D + 10, "V", 1000), tip_block(3, 5 * D)]
        c = facts(blocks, snaps, decls=[MS.Decl(0, 2, 0, 5000, 1, "P")])
        iv = MS.measure(c, "V", 3)[1]
        self.assertEqual((iv["snapshots"], iv["owed"], iv["voters"]["X"]["expected"]), (2, 500, 250))

    def test_window_edges(self):
        snaps = [MS.Snap(1, 1, 0), MS.Snap(2, 2, 2 * D + 5, weights={"V": {"X": 1}})]
        blocks = [MS.BlockFact(2, 2 * D + 10, "V", 1000), tip_block(3, 6 * D)]
        edge = {"in": 4 * D - 1, "out": 4 * D, "first": 2 * D, "end_of_interval": 3 * D}
        tr = [MS.Transfer(3, t, i, "P", (("X", 10),)) for i, t in enumerate(edge.values())]
        c = facts(blocks, snaps, tr, [MS.Decl(0, 2, 0, 1000, 1, "P")])
        iv = MS.measure(c, "V", 3)[1]
        self.assertEqual(iv["voters"]["X"]["expected"], 100)
        self.assertEqual(iv["voters"]["X"]["credited"], 30)      # the payment at 4D is outside [2D, 4D)
        self.assertEqual(iv["paid_total"], 30)

    def paid_one_interval(self, weight, pool, paid):
        """One closed interval of one voter of the given weight: the validator's pool, one payment of `paid`."""
        snaps = [MS.Snap(1, 1, 0), MS.Snap(2, 2, 2 * D + 5, weights={"V": {"X": weight}})]
        blocks = [MS.BlockFact(2, 2 * D + 10, "V", pool), tip_block(3, 6 * D)]
        tr = [MS.Transfer(3, 2 * D + 100, 0, "P", (("X", paid),))]
        c = facts(blocks, snaps, tr, [MS.Decl(0, 2, 0, 10_000, 1, "P")])
        return MS.payouts(c, "V", 3, MS.measure(c, "V", 3))

    def test_the_rate_per_weight_is_kept_while_a_json_reader_holds_it_whole(self):
        rec = self.paid_one_interval(40, 1000, 250)
        self.assertEqual((rec["weight_days"], rec["credited"], rec["per_weight_ppb"]), (40, 250, 6_250_000_000))
        # a rate of exactly 2^53 - 1 is kept, one above it is left out
        self.assertEqual(MS.per_weight_ppb(MS.MAX_SAFE_INTEGER, 10**9), MS.MAX_SAFE_INTEGER)
        self.assertIsNone(MS.per_weight_ppb(MS.MAX_SAFE_INTEGER + 1, 10**9))
        self.assertIsNone(MS.per_weight_ppb(5, 0))

    def test_the_rate_per_weight_is_absent_for_a_weight_of_a_few_base_units(self):
        rec = self.paid_one_interval(1, R, R)       # one base unit of weight paid one whole ROOT
        self.assertEqual((rec["weight_days"], rec["credited"]), (1, R))
        self.assertNotIn("per_weight_ppb", rec)

    def test_a_payment_is_credited_once_oldest_first(self):
        snaps = [MS.Snap(1, 1, 0), MS.Snap(2, 2, 2 * D + 5, weights={"V": {"X": 1}}), MS.Snap(3, 2, 3 * D + 5, weights={"V": {"X": 1}})]
        blocks = [MS.BlockFact(2, 2 * D + 10, "V", 1000), MS.BlockFact(3, 3 * D + 10, "V", 1000), tip_block(4, 7 * D)]
        tr = [MS.Transfer(4, 3 * D + 100, 0, "P", (("X", 250),))]
        c = facts(blocks, snaps, tr, [MS.Decl(0, 2, 0, 1000, 1, "P")])
        ivs = MS.measure(c, "V", 4)
        self.assertEqual([iv["voters"]["X"]["credited"] for iv in ivs[1:3]], [100, 100])   # 250 -> 100 + 100, 50 credits nobody
        self.assertEqual([iv["paid_total"] for iv in ivs[1:3]], [250, 250])               # each window counts the payment

    def test_payments_from_another_address_or_to_oneself_credit_nothing(self):
        snaps = [MS.Snap(1, 1, 0), MS.Snap(2, 2, 2 * D + 5, weights={"V": {"X": 1}})]
        blocks = [MS.BlockFact(2, 2 * D + 10, "V", 1000), tip_block(3, 6 * D)]
        tr = [MS.Transfer(3, 3 * D, 0, "Q", (("X", 50),)), MS.Transfer(3, 3 * D + 1, 0, "P", (("P", 50), ("W", 50)))]
        c = facts(blocks, snaps, tr, [MS.Decl(0, 2, 0, 1000, 1, "P")])
        iv = MS.measure(c, "V", 3)[1]
        self.assertEqual((iv["credited"], iv["paid_total"]), (0, 50))

    def test_self_funded_share(self):
        snaps = [MS.Snap(1, 1, 0), MS.Snap(2, 3, 50, weights={"V": {"X": 30, "Y": 70}})]
        blocks = [MS.BlockFact(2, 10, "V", 1), MS.BlockFact(3, 60, "O", 0)]
        tr = [MS.Transfer(3, 60, 0, "V", (("X", 5),)), MS.Transfer(3, 60, 1, "W", (("Y", 5),))]
        c = facts(blocks, snaps, tr)
        self.assertEqual(MS.funding(c, "V", 3), {"snapshot_round": 2, "vote_weight": 100, "self_funded_weight": 30,
                                                 "self_funded_bp": 3000, "funded_voters": 1})
        # funded in a block after the snapshot's block
        tr2 = [MS.Transfer(4, 70, 0, "V", (("X", 5),))]
        c = facts(blocks + [MS.BlockFact(4, 70, "O", 0)], snaps, tr2)
        self.assertEqual(MS.funding(c, "V", 4)["self_funded_bp"], 0)
        self.assertEqual(MS.funding(c, "V", 4)["snapshot_round"], 2)
        # a weight of zero
        c = facts(blocks, [MS.Snap(1, 1, 0)], tr)
        self.assertEqual(MS.funding(c, "V", 3)["self_funded_bp"], 0)

    def test_declarations_apply_in_block_order(self):
        memos = [MS.MemoFact(2, 10, 0, "V", "iceroot:decl:v1 operator=A host=B country=DE"),
                 MS.MemoFact(3, 20, 0, "V", "iceroot:decl:v1 country=de"),
                 MS.MemoFact(4, 30, 1, "V", "iceroot:decl:v1 country=FR"),
                 MS.MemoFact(4, 30, 0, "V", "iceroot:decl:v1 country=NL"),
                 MS.MemoFact(5, 40, 0, "W", "iceroot:decl:v1 country=SE"),
                 MS.MemoFact(6, 50, 0, "V", "")]
        c = facts([tip_block(6, 50)], memos=memos, validators=("V", "W"))
        d = MS.declarations(c, "V", 6)
        self.assertEqual([r["memo"][-5:] for r in d["all"]], ["ry=FR", "ry=NL", "ry=de", "ry=DE"])
        self.assertEqual(d["current"]["country"], "FR")
        self.assertFalse(d["current"]["complete"])
        self.assertEqual(MS.declarations(c, "V", 3)["current"]["operator"], "A")

    def test_declarations_stop_after_a_permanent_resignation(self):
        c = facts([tip_block(9, 90)], validators=("V",), memos=[MS.MemoFact(5, 10, 0, "V", "iceroot:decl:v1 country=DE"),
                                                                MS.MemoFact(7, 20, 0, "V", "iceroot:decl:v1 country=FR"),
                                                                MS.MemoFact(8, 30, 0, "V", "iceroot:decl:v1 country=NL")])
        c.validators["V"].permanent_resignation = 7
        self.assertEqual(MS.declarations(c, "V", 9)["current"]["country"], "FR")
        c.validators["V"].registered = 6
        self.assertEqual([r["height"] for r in MS.declarations(c, "V", 9)["all"]], [7])

    def test_count_run(self):
        self.assertEqual(MS._count_run(10, 5, 4, 10, 25), 4)
        self.assertEqual(MS._count_run(10, 5, 4, 11, 24), 2)
        self.assertEqual(MS._count_run(10, 0, 3, 10, 10), 3)
        self.assertEqual(MS._count_run(10, 5, 0, 0, 100), 0)
        self.assertEqual(MS._count_run(10, 5, 4, 26, 30), 0)


class ScriptedChains(unittest.TestCase):
    """The facts the scripts yield agree with the rules model's own state at every snapshot."""

    @classmethod
    def setUpClass(cls):
        cls.built = {}
        for make in (SC.daily_basic, SC.late_joiner, SC.validator_down, SC.resigned_validators):
            cls.built[make.__name__] = MC.run(MC.resolve(make()))

    def test_weights_equal_the_models(self):
        for name, b in self.built.items():
            w, chain = b.world, b.chain
            for sn in chain.snaps:
                st = w.states[sn.height - 1]
                model_weights = w.model.vote_weights(st)
                for v, voters in sn.weights.items():
                    addr = [a for a in st.validators if b.shorts[a] == v][0]
                    self.assertEqual(sum(voters.values()), model_weights.get(addr, 0), (name, sn.round, v))
                seated = [b.shorts[a] for a in st.round.seated]
                self.assertEqual(sorted(v for v, s in sn.seated.items() if s), sorted(seated), (name, sn.round))

    def test_missed_slots_equal_the_models(self):
        for name, b in self.built.items():
            w, chain = b.world, b.chain
            ours = MS.missed_slots(chain, chain.tip_height())
            theirs = []
            for st in w.states[1:]:
                theirs += [(t, b.shorts[a]) for t, a in st.missed]
            self.assertEqual(ours, theirs, name)
        self.assertGreater(len(MS.missed_slots(self.built["validator_down"].chain, 10**6)), 15)

    def test_pools_equal_the_models_totals(self):
        for name, b in self.built.items():
            st = b.world.states[-1]
            for a, v in st.validators.items():
                paid = v.forged_rewards - v.donations + v.forged_fees - v.burned_fees
                self.assertEqual(sum(x.payout for x in b.chain.blocks if x.producer == b.shorts[a]), paid, (name, b.shorts[a]))

    def test_the_validators_addresses_ascend(self):
        for b in self.built.values():
            addrs = [a for a, s in sorted(b.shorts.items(), key=lambda kv: kv[1]) if s[0] == "v" and s[1:].isdigit()]
            self.assertEqual(addrs, sorted(addrs))

    def test_resignations_and_registrations_are_recorded(self):
        chain = self.built["resigned_validators"].chain
        self.assertEqual([s for _h, s in chain.validators["v0"].statuses][1:], ["resigned_temporary", "active"])
        self.assertEqual(chain.validators["v1"].statuses[-1][1], "resigned_permanent")
        self.assertIsNotNone(chain.validators["v1"].permanent_resignation)
        self.assertGreater(chain.validators["v3"].registered, 1)
        h = chain.tip_height()
        self.assertEqual(MS.declarations(chain, "v1", h)["current"]["operator"], "Before")

    def test_a_validator_has_no_status_before_its_registration(self):
        info = self.built["resigned_validators"].chain.validators["v3"]
        self.assertEqual(info.status_at(1), "unregistered")
        self.assertEqual(info.status_at(info.registered), "active")

    def test_a_validator_that_is_not_ranked_has_no_expected_share(self):
        chain = self.built["resigned_validators"].chain
        ivs = {i["start_seconds"]: i for i in MS.measure(chain, "v0", chain.tip_height())}
        self.assertEqual(ivs[4 * D]["snapshots"] > 0, True)
        self.assertEqual((ivs[4 * D]["expected"], ivs[4 * D]["voters"]), (0, {}))
        self.assertGreater(ivs[2 * D]["expected"], 0)


class Corpus(unittest.TestCase):
    def test_the_chains(self):
        self.assertGreaterEqual(len(SC.ALL), 20)
        self.assertEqual(len({f().get("name") for f in SC.ALL}), len(SC.ALL))

    def test_the_stored_files(self):
        names = {f"{make()['name']}.jsonl" for make in SC.ALL}
        self.assertEqual(set(os.listdir(CO.OUT_DIR)), names | {"README.md"})
        for name in sorted(names):
            with open(os.path.join(CO.OUT_DIR, name), encoding="ascii") as f:
                lines = [json.loads(x) for x in f.read().splitlines()]
            meta = lines[0]["meta"]
            self.assertEqual(meta["format"], CO.FORMAT)
            self.assertIn("script", lines[1])
            self.assertEqual(len(lines) - 2, meta["asof"])
            for row in lines[2:]:
                self.assertEqual(sorted(row["asof"]["validators"]), sorted(meta["reported"]))

    def test_a_sample_regenerates(self):
        for make in (SC.never_paid, SC.no_voters, SC.short_history, SC.funding_timing):
            name, text = CO.render(make)
            with open(os.path.join(CO.OUT_DIR, name + ".jsonl"), encoding="ascii") as f:
                self.assertEqual(f.read(), text, name)


if __name__ == "__main__":
    unittest.main()
