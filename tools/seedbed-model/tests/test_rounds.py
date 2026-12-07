"""The round schedule: an entry takes effect at the first block at or after its height that opens a round
(docs/finality.md sections 3.1 to 3.3; docs/spec/config.md; docs/spec/assets.md section 7)."""

import unittest

from seedbed import milestones as M, rounds as R
from seedbed.scenario import World
from seedbed.vectors_rules import T, base_setup


def spec(rounds="slot", n=4, height=22, parent=(20, 20), in_force=1):
    return {"active_validators": n, "rounds": rounds, "parent": {"height": parent[0], "slot": parent[1], "entries_in_force": in_force},
            "entries": [{"height": 1, "set": {}}, M.devnet_entry(height, ("assets",))]}


class RoundArithmetic(unittest.TestCase):
    def test_the_round_by_height_holds_n_heights_and_starts_at_1(self):
        self.assertEqual([R.round_of_height(h, 4) for h in (1, 4, 5, 8, 9)], [1, 1, 2, 2, 3])

    def test_the_round_by_slot_is_one_plus_the_slot_div_n(self):
        self.assertEqual([R.round_of_slot(s, 4) for s in (0, 3, 4, 7, 8)], [1, 1, 2, 2, 3])
        self.assertEqual(R.round_of_slot(52, 53), 1)
        self.assertEqual(R.round_of_slot(53, 53), 2)

    def test_an_unknown_kind_of_rounds_is_an_error(self):
        with self.assertRaises(ValueError):
            R.round_of("epoch", 1, 0, 4)


class Activation(unittest.TestCase):
    def test_by_slot_a_height_inside_a_round_waits_for_the_block_that_opens_the_next(self):
        s = R.Schedule(spec())
        on = [s.block(h, slot).features["assets"] for h, slot in ((21, 21), (22, 22), (23, 23), (24, 25), (25, 26))]
        self.assertEqual(on, [False, False, False, True, True])

    def test_by_slot_a_height_whose_block_opens_a_round_takes_effect_there(self):
        s = R.Schedule(spec(parent=(21, 23)))
        self.assertTrue(s.block(22, 24).features["assets"])

    def test_by_slot_a_block_that_opens_a_round_below_the_height_changes_nothing(self):
        s = R.Schedule(spec(height=23, parent=(21, 23)))
        self.assertFalse(s.block(22, 24).features["assets"])      # opens round 7 at height 22, below the entry
        self.assertFalse(s.block(23, 25).features["assets"])      # at the height, inside round 7
        self.assertTrue(s.block(24, 30).features["assets"])       # slots 26 to 29 stayed empty: the block still opens a round

    def test_by_height_the_block_at_a_round_start_takes_it(self):
        s = R.Schedule(spec(rounds="height", height=22, parent=(20, 0)))
        on = [s.block(h, 0).features["assets"] for h in (21, 22, 23, 24, 25)]
        self.assertEqual(on, [False, False, False, False, True])   # round 7 by height starts at height 25

    def test_the_values_before_the_entry_are_those_of_the_earlier_entries(self):
        p = R.Schedule(spec()).block(21, 21)
        self.assertEqual(p.addon["assetCreate"], 0)
        self.assertEqual(p.features, {"assets": False, "timeLocks": False, "htlc": False, "swaps": False})

    def test_a_block_must_extend_its_parent_and_stay_in_its_round_or_a_later_one(self):
        with self.assertRaises(ValueError):
            R.Schedule(spec()).block(22, 22)
        with self.assertRaises(ValueError):
            R.Schedule(spec()).block(21, 19)

    def test_the_parent_cannot_have_an_entry_above_it_in_force(self):
        with self.assertRaises(ValueError):
            R.Schedule(spec(in_force=2))

    def test_the_file_must_pass_the_loader(self):
        bad = spec()
        bad["entries"][1]["set"]["seedbed.assets"] = False
        with self.assertRaises(M.Refusal):
            R.Schedule(bad)

    def test_params_at_is_the_selection_by_height(self):
        entries = spec()["entries"]
        self.assertFalse(M.params_at(21, 27668, entries).features["assets"])
        self.assertTrue(M.params_at(22, 27668, entries).features["assets"])


class DefaultCount(unittest.TestCase):
    """docs/spec/config.md: "the round length is the first entry's `activeValidators` (1 when it sets none)"."""

    @staticmethod
    def without_count(**kw):
        s = spec(**kw)
        del s["active_validators"]
        return s

    def test_a_schedule_without_a_validator_count_has_rounds_of_one(self):
        self.assertEqual(R.DEFAULT_COUNT, 1)
        for rounds in ("slot", "height"):
            self.assertEqual(R.Schedule(self.without_count(rounds=rounds)).n, 1)
        self.assertEqual(R.Schedule(spec(n=1)).n, 1)

    def test_with_rounds_of_one_every_block_opens_a_round(self):
        s = R.Schedule(self.without_count())
        self.assertEqual([s.opens_round(21, slot) for slot in (21, 22, 40)], [True, True, True])
        s = R.Schedule(self.without_count(rounds="height", parent=(20, 0)))
        self.assertTrue(s.opens_round(21, 0))
        self.assertEqual([R.round_of_slot(x, 1) for x in (0, 1, 2)], [1, 2, 3])
        self.assertEqual([R.round_of_height(h, 1) for h in (1, 2, 3)], [1, 2, 3])

    def test_with_rounds_of_one_an_entry_takes_effect_at_the_block_of_its_height(self):
        blocks = ((21, 21), (22, 22), (23, 23), (24, 25), (25, 26))
        for rounds in ("slot", "height"):
            s = R.Schedule(self.without_count(rounds=rounds))
            self.assertEqual([s.block(h, slot).features["assets"] for h, slot in blocks], [False, True, True, True, True], rounds)
        s = R.Schedule(spec())                                    # the same blocks with rounds of four: block 24 is the first
        self.assertEqual([s.block(h, slot).features["assets"] for h, slot in blocks], [False, False, False, True, True])

    def test_the_default_is_the_same_schedule_as_a_count_of_one_written_out(self):
        a, b = R.Schedule(self.without_count()), R.Schedule(spec(n=1))
        for h, slot in ((21, 21), (22, 24), (23, 25)):
            self.assertEqual(a.block(h, slot).features, b.block(h, slot).features)

    def test_a_count_outside_1_to_53_is_still_refused(self):
        for n in (0, 54, "4", None):
            with self.assertRaises(ValueError):
                R.Schedule(spec(n=n))


class FromGenesis(unittest.TestCase):
    """The genesis block (height 1, slot 0) opens round 1; the first replayed block extends it."""

    PARENT = (R.GENESIS_PARENT["height"], R.GENESIS_PARENT["slot"])

    def test_the_genesis_block_is_in_round_1_under_every_count_and_both_kinds_of_rounds(self):
        self.assertEqual(R.GENESIS_PARENT, {"height": 1, "slot": 0, "entries_in_force": 1})
        for n in range(1, 54):
            self.assertEqual((R.round_of_slot(0, n), R.round_of_height(1, n)), (1, 1))
        for rounds in ("slot", "height"):
            self.assertEqual(R.Schedule(spec(rounds=rounds, parent=self.PARENT)).parent_round, 1)

    def test_the_first_entry_is_in_force_at_the_genesis_block(self):
        first = M.devnet_entry(1, ("assets",))
        s = R.Schedule({"active_validators": 4, "rounds": "slot", "parent": dict(R.GENESIS_PARENT), "entries": [first]})
        self.assertEqual(s.in_force, 1)
        self.assertTrue(s.block(2, 1).features["assets"])         # inside round 1: nothing waits, the entry is the genesis block's
        with self.assertRaises(ValueError):                       # the genesis block has at least its own entry in force
            R.Schedule({**spec(parent=self.PARENT), "parent": {"height": 1, "slot": 0, "entries_in_force": 0}})

    def test_by_slot_an_entry_inside_round_1_waits_for_the_first_block_of_round_2(self):
        for height in (2, 3, 4):
            s = R.Schedule(spec(height=height, parent=self.PARENT))
            on = [s.block(h, slot).features["assets"] for h, slot in ((2, 1), (3, 2), (4, 3), (5, 4), (6, 5))]
            self.assertEqual(on, [False, False, False, True, True], height)

    def test_by_height_an_entry_inside_round_1_waits_for_the_first_height_of_round_2(self):
        for height in (2, 3, 4, 5):
            s = R.Schedule(spec(rounds="height", height=height, parent=self.PARENT))
            on = [s.block(h, 9 * h).features["assets"] for h in (2, 3, 4, 5, 6)]
            self.assertEqual(on, [False, False, False, True, True], height)

    def test_by_slot_the_block_after_genesis_opens_round_2_when_the_rest_of_round_1_stayed_empty(self):
        s = R.Schedule(spec(height=2, parent=self.PARENT))
        self.assertTrue(s.block(2, 4).features["assets"])         # slots 1 to 3 stayed empty: block 2 is the first of round 2
        s = R.Schedule(spec(height=3, parent=self.PARENT))
        self.assertFalse(s.block(2, 4).features["assets"])        # opens round 2 below the entry's height
        self.assertFalse(s.block(3, 5).features["assets"])
        self.assertTrue(s.block(4, 8).features["assets"])

    def test_from_genesis_with_rounds_of_one_the_entry_is_in_force_at_its_own_height(self):
        s = spec(height=3, parent=self.PARENT)
        del s["active_validators"]
        s = R.Schedule(s)
        self.assertEqual([s.block(h, slot).features["assets"] for h, slot in ((2, 1), (3, 2), (4, 3))], [False, True, True])


class Replay(unittest.TestCase):
    def test_a_creation_is_reserved_in_the_block_at_the_height_and_accepted_in_the_block_that_opens_the_round(self):
        w = World().setup(base_setup(gold=False))
        w.use_schedule(spec())
        tx = T("asset_create", "alice", 6, {"name": "Late", "symbol": "LATE", "decimals": 0, "supply": "1000", "metadata": None},
               fee=str(10 ** 21 // 4))
        got = []
        for h, slot in ((21, 21), (22, 22), (23, 23), (24, 25)):
            b = {"height": h, "slot": slot}
            w.enter_block(b)
            out = w.run_tx(tx, b)
            got.append("ok" if out["result"].get("ok") else out["result"]["error"])
            self.assertEqual("assets" in out["digest"]["sections"], got[-1] == "ok")
        self.assertEqual(got, ["reserved_type"] * 3 + ["ok"])


def file_spec(first=None, later=None, parent=(20, 20)):
    first = M.first_entry(4) if first is None else first
    later = M.file_entry(M.devnet_entry(22, ("assets",))) if later is None else later
    return {"file": {"milestones": [first, later]}, "parent": {"height": parent[0], "slot": parent[1], "entries_in_force": 1}}


class FileForm(unittest.TestCase):
    """A replay under a complete milestone file as a node reads it: no member stands beside the file."""

    BLOCKS = ((21, 21), (22, 22), (23, 23), (24, 25), (25, 26))

    def test_the_file_form_and_the_entries_form_give_the_same_schedule(self):
        a, b = R.Schedule(spec()), R.Schedule(file_spec())
        self.assertEqual((b.n, b.rounds), (4, "slot"))
        for h, slot in self.BLOCKS:
            pa, pb = a.block(h, slot), b.block(h, slot)
            self.assertEqual((pa.features, pa.addon, pa.max_entries, pa.min_lock_blocks, pa.min_fee),
                             (pb.features, pb.addon, pb.max_entries, pb.min_lock_blocks, pb.min_fee))

    def test_the_first_entry_holds_every_key_a_node_needs_before_it_starts(self):
        required = ("block.headerVersions", "transaction.formats", "activeValidators", "blockTime", "reward.tiers", "reward.secondary",
                    "feeBasisPoints", "dynamicFees.minFee", "dynamicFees.witnessAllowance", "dynamicFees.addonBytes",
                    "burn.minimumAmount", "validator.revokeDelay", "vote", "voteWeight.supplyThresholdBasisPoints",
                    "names.listVersion", "block.maxTransactions", "block.maxPayload", "block.maxTransactionBytes", "multisig.maxKeys")
        first = M.first_entry(4)
        self.assertEqual([k for k in required if k not in first], [])
        self.assertEqual(tuple(first["dynamicFees.addonBytes"]), M.CONFIG_ADDON_NAMES)
        self.assertNotIn("donations", first)

    def test_a_file_entry_holds_its_surcharges_as_names_of_one_object(self):
        e = M.file_entry(M.devnet_entry(22, ("assets",)))
        self.assertEqual(sorted(k for k in e if k != "dynamicFees.addonBytes"), ["height", "seedbed.assets"])
        self.assertEqual(len(e["dynamicFees.addonBytes"]), 7)
        self.assertFalse(any(k.startswith(M.ADDON_PREFIX) for k in e))

    def test_a_first_entry_without_its_validator_count_is_refused(self):
        first = M.first_entry(4)
        del first["activeValidators"]
        with self.assertRaises(ValueError):
            R.Schedule(file_spec(first))

    def test_a_first_entry_without_rounds_by_slot_is_refused(self):
        for change in (lambda f: f.pop("finality.roundsBySlot"), lambda f: f.update({"finality.roundsBySlot": False})):
            first = M.first_entry(4)
            change(first)
            with self.assertRaises(ValueError):
                R.Schedule(file_spec(first))

    def test_a_first_entry_with_another_fee_value_is_refused(self):
        for key, value in (("dynamicFees.minFee", "1"), ("feeBasisPoints", 1), ("block.maxTransactionBytes", 1024), ("multisig.maxKeys", 4),
                           ("burn.minimumAmount", "1"), ("dynamicFees.witnessAllowance", {"ml-dsa-65": 1})):
            first = M.first_entry(4)
            first[key] = value
            with self.assertRaises(ValueError, msg=key):
                R.Schedule(file_spec(first))
        first = M.first_entry(4)
        first["dynamicFees.addonBytes"]["transfer"] = 84
        with self.assertRaises(ValueError):
            R.Schedule(file_spec(first))

    def test_a_member_beside_the_file_or_an_entry_in_the_other_form_is_refused(self):
        for extra in ({"active_validators": 4}, {"rounds": "slot"}, {"entries": []}):
            with self.assertRaises(ValueError):
                R.Schedule({**file_spec(), **extra})
        with self.assertRaises(ValueError):
            R.Schedule(file_spec(later=M.devnet_entry(22, ("assets",))))                      # {"height", "set"}
        with self.assertRaises(ValueError):
            R.Schedule(file_spec(later={"height": 22, "seedbed.assets": True, "dynamicFees.addonBytes.assetCreate": 1}))
        with self.assertRaises(ValueError):
            R.Schedule(file_spec(later={"height": 22, "activeValidators": 5}))

    def test_the_file_must_pass_the_loader(self):
        with self.assertRaises(M.Refusal):
            R.Schedule(file_spec(later={"height": 22, "seedbed.assets": True}))               # the switch without its surcharges


class StoredActivationRecords(unittest.TestCase):
    """The three stored replays under a milestone file: `ac-rules:805` (entries and two members beside them), `ac-rules:806`
    (a complete file) and `ac-rules:807` (entries from the genesis block, no validator count beside them). The earlier records of
    the class are the bytes they were before the second, and before the third, was appended."""

    EARLIER_806_SHA256 = "f405de53070a1043c1452f49897063ba38f7372c53e3425d9c2d51ae06896dd4"
    EARLIER_807_SHA256 = "60eb1bf6bc616fe04e12bc3eb7f0be570e4e30fd0e4c313a4deff00ffa42caf5"

    @classmethod
    def setUpClass(cls):
        import hashlib
        import json
        import os
        import pathlib
        root = pathlib.Path(os.environ.get("AC_VECTORS_DIR") or pathlib.Path(__file__).resolve().parents[3] / "vectors" / "ac")
        cls.lines = (root / "ac-rules.jsonl").read_bytes().split(b"\n")
        cls.sha = hashlib.sha256(b"\n".join(cls.lines[1:807]) + b"\n").hexdigest()
        cls.sha_807 = hashlib.sha256(b"\n".join(cls.lines[1:808]) + b"\n").hexdigest()
        cls.recs = [json.loads(x) for x in cls.lines[1:] if x]
        cls.with_file = [r for r in cls.recs if r["op"] == "replay" and r["input"].get("milestones")]

    def setUp(self):
        if os_environ_no_standin():
            self.skipTest("the set without the stand-in records numbers its records otherwise (AC_VECTORS_NO_STANDIN=1)")

    def test_the_first_806_records_are_the_earlier_bytes(self):
        self.assertEqual(self.sha, self.EARLIER_806_SHA256)

    def test_the_first_807_records_are_the_earlier_bytes(self):
        self.assertEqual(self.sha_807, self.EARLIER_807_SHA256)

    def test_three_records_carry_a_file_and_the_second_carries_nothing_beside_it(self):
        self.assertEqual([r["id"] for r in self.with_file], ["ac-rules:805", "ac-rules:806", "ac-rules:807"])
        self.assertEqual(sorted(self.with_file[0]["input"]["milestones"]), ["active_validators", "entries", "parent", "rounds"])
        self.assertEqual(sorted(self.with_file[1]["input"]["milestones"]), ["file", "parent"])
        self.assertEqual(sorted(self.with_file[1]["input"]["milestones"]["file"]), ["milestones"])

    def test_the_third_record_starts_at_the_genesis_block_and_names_no_validator_count(self):
        a, c = self.with_file[0], self.with_file[2]
        ms = c["input"]["milestones"]
        self.assertEqual(sorted(ms), ["entries", "parent", "rounds"])
        self.assertEqual((ms["rounds"], ms["parent"]), ("slot", R.GENESIS_PARENT))
        self.assertEqual(ms["entries"], [{"height": 1, "set": {}}, M.devnet_entry(4, ("assets",))])
        self.assertEqual(R.Schedule(ms).n, 1)
        self.assertEqual(c["input"]["setup"], a["input"]["setup"])
        self.assertEqual([(b["height"], b["slot"]) for b in c["input"]["blocks"]], [(2, 1), (3, 2), (4, 3), (5, 4)])
        self.assertEqual([len(b["txs"]) for b in c["input"]["blocks"]], [1, 1, 1, 1])   # a refusal is alone in its block
        codes = [[x.get("error", "ok") for x in blk["results"]] for blk in c["output"]["blocks"]]
        self.assertEqual(codes, [["ok"], ["reserved_type"], ["ok"], ["ok"]])
        # the transactions are those of the first record, byte for byte: the refused creation is the accepted one
        hexes = lambda r: {x["tx_hex"] for blk in r["output"]["blocks"] for x in blk["results"]}
        self.assertEqual(hexes(c), hexes(a))
        refused, accepted = c["output"]["blocks"][1]["results"][0], c["output"]["blocks"][2]["results"][0]
        self.assertEqual(refused["tx_hex"], accepted["tx_hex"])

    def test_under_a_count_of_four_the_third_record_s_creation_would_wait(self):
        ms = {**self.with_file[2]["input"]["milestones"], "active_validators": 4}
        s = R.Schedule(ms)
        self.assertEqual([s.block(h, slot).features["assets"] for h, slot in ((2, 1), (3, 2), (4, 3), (5, 4))], [False, False, False, True])
        s = R.Schedule(self.with_file[2]["input"]["milestones"])
        self.assertEqual([s.block(h, slot).features["assets"] for h, slot in ((2, 1), (3, 2), (4, 3), (5, 4))], [False, False, True, True])

    def test_the_two_records_have_the_same_setup_blocks_and_answer(self):
        a, b = self.with_file[:2]
        self.assertEqual(a["input"]["setup"], b["input"]["setup"])
        self.assertEqual(a["input"]["blocks"], b["input"]["blocks"])
        self.assertEqual(a["output"], b["output"])
        codes = [[x.get("error", "ok") for x in blk["results"]] for blk in b["output"]["blocks"]]
        self.assertEqual(codes, [["ok"], ["reserved_type"], ["reserved_type"], ["ok"], ["ok"]])

    def test_the_stored_file_is_the_model_s_complete_file(self):
        file = self.with_file[1]["input"]["milestones"]["file"]
        self.assertEqual(file, {"milestones": [M.first_entry(4), M.file_entry(M.devnet_entry(22, ("assets",)))]})
        seats, rounds, entries = M.from_file(file)
        self.assertEqual((seats, rounds), (4, "slot"))
        self.assertIsNone(M.check(27668, entries))


def os_environ_no_standin():
    import os
    return os.environ.get("AC_VECTORS_NO_STANDIN") == "1"


if __name__ == "__main__":
    unittest.main()
