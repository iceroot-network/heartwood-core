"""The milestone loader for the keys of the asset release (docs/spec/assets.md section 7, "Order of the checks", and
docs/spec/config.md, "Order of refusals for milestones.json"). Every file here is plain data: well-formed values, or
values of the wrong type or range that a loader answers by name."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from seedbed import milestones as M  # noqa: E402
from seedbed.base import Refusal  # noqa: E402
from seedbed.params import Params  # noqa: E402

FEAT = ["assets", "timeLocks", "htlc", "swaps"]
A = M.ADDON_PREFIX


def verdict(entries, chain=27668):
    try:
        M.check(chain, entries)
    except Refusal as r:
        return r.code
    return "ok"


def first(**extra):
    """The first entry of a development network with every feature, which enforces finality (hash locks need it)."""
    e = M.devnet_entry(1, FEAT)
    e["set"] = {**M.ENFORCING, **e["set"], **extra}
    return e


class Types(unittest.TestCase):
    """`config.md` judges the type of every key of the release before this layer's own rules."""

    def test_a_feature_is_true_false_or_a_bad_value(self):
        self.assertEqual(verdict([first(**{"seedbed.assets": True})]), "ok")
        self.assertEqual(verdict([first(**{"seedbed.assets": False})]), "feature_switched_off")
        for v in (None, 1, 0, "true", [], {}, 1.0):
            self.assertEqual(verdict([first(**{"seedbed.swaps": v})]), "bad_value", repr(v))

    def test_a_parameter_is_an_integer_in_the_64_bit_range(self):
        for key in ("timeLocks.maxEntries", "timeLocks.minEntryWholeUnits", "htlc.minLockBlocks"):
            for v in (True, None, "5", 5.0, 2 ** 64, -2 ** 63 - 1):
                self.assertEqual(verdict([first(**{key: v})]), "bad_value", (key, v))

    def test_a_parameter_in_the_64_bit_range_meets_the_range_of_this_layer(self):
        self.assertEqual(verdict([first(**{"timeLocks.maxEntries": 0})]), "max_entries_out_of_range")
        self.assertEqual(verdict([first(**{"timeLocks.maxEntries": -1})]), "max_entries_out_of_range")
        self.assertEqual(verdict([first(**{"timeLocks.maxEntries": 257})]), "max_entries_out_of_range")
        self.assertEqual(verdict([first(**{"timeLocks.maxEntries": 256})]), "ok")
        self.assertEqual(verdict([first(**{"timeLocks.minEntryWholeUnits": 0})]), "min_entry_out_of_range")
        self.assertEqual(verdict([first(**{"timeLocks.minEntryWholeUnits": 2 ** 64 - 1})]), "ok")
        self.assertEqual(verdict([first(**{"htlc.minLockBlocks": 0})]), "min_lock_blocks_too_low")
        self.assertEqual(verdict([first(**{"htlc.minLockBlocks": 2 ** 32})]), "bad_value")
        self.assertEqual(verdict([first(**{"htlc.minLockBlocks": 2 ** 32 - 1})]), "ok")

    def test_the_public_networks_need_900_blocks(self):
        for chain in (7668, 17668):
            self.assertEqual(verdict([first(**{"htlc.minLockBlocks": 899})], chain), "min_lock_blocks_too_low")
            self.assertEqual(verdict([first(**{"htlc.minLockBlocks": 900})], chain), "ok")
        self.assertEqual(verdict([first(**{"htlc.minLockBlocks": 899})], 27668), "ok")

    def test_an_addon_bytes_name_is_an_integer_from_0_to_2_40(self):
        for name in ("assetCreate", "transfer"):
            for v in (-1, 2 ** 40 + 1, "5", None, True):
                self.assertEqual(verdict([first(**{A + name: v})]), "bad_value", (name, v))
            self.assertEqual(verdict([first(**{A + name: 2 ** 40})]), "ok", name)
            self.assertEqual(verdict([first(**{A + name: 0})]), "ok", name)

    def test_the_names_are_the_twenty_three(self):
        self.assertEqual(len(set(M.CONFIG_ADDON_NAMES) | {k[len(A):] for k in M.ADDON_KEYS}), 23)
        self.assertEqual(verdict([first(**{A + "transfers": 1})]), "unknown_key")

    def test_an_unknown_key_in_a_namespace_of_this_layer_is_unknown_key(self):
        for key in ("seedbed.lifecycle", "timeLocks.maxEntry", "htlc.maxLockBlocks"):
            self.assertEqual(verdict([first(**{key: 1})]), "unknown_key", key)


class Order(unittest.TestCase):
    """Within an entry `config.md`'s checks come first (names in file order, the height, then the values in the order of
    its key table), then `config.md`'s bound on the fee floor, then this layer's value rules (rule 1, then the ranges of
    rules 6 and 5); after all entries the height rules; then rule 4, rules 2 and 3 on the effective values."""

    def test_a_bad_type_is_answered_before_a_feature_switched_off(self):
        e = first(**{"seedbed.assets": False, "timeLocks.maxEntries": "5"})
        self.assertEqual(verdict([e]), "bad_value")

    def test_the_addon_bytes_object_is_examined_before_the_switches(self):
        e = first(**{"seedbed.assets": False, A + "assetCreate": 2 ** 41})
        self.assertEqual(verdict([e]), "bad_value")
        e = first(**{"seedbed.assets": False, A + "nothing": 1})
        self.assertEqual(verdict([e]), "unknown_key")

    def test_the_names_of_the_object_are_examined_before_its_values(self):
        e = M.devnet_entry(1, FEAT)
        s = e["set"]
        s.pop(A + "swap")
        s[A + "swap"] = 2 ** 41            # a bad value named before the unknown name
        s[A + "nothing"] = 1
        self.assertEqual(verdict([e]), "unknown_key")

    def test_the_types_of_all_parameters_come_before_the_range_of_the_first(self):
        e = first(**{"timeLocks.maxEntries": 0, "htlc.minLockBlocks": "x"})
        self.assertEqual(verdict([e]), "bad_value")

    def test_rule_1_comes_before_the_ranges_of_the_same_entry(self):
        e = first(**{"seedbed.swaps": False, "timeLocks.maxEntries": 0})
        self.assertEqual(verdict([e]), "feature_switched_off")

    def test_the_ranges_follow_the_order_of_the_parameters(self):
        e = first(**{"htlc.minLockBlocks": 0, "timeLocks.minEntryWholeUnits": 0, "timeLocks.maxEntries": 0})
        self.assertEqual(verdict([e]), "max_entries_out_of_range")
        e = first(**{"htlc.minLockBlocks": 0, "timeLocks.minEntryWholeUnits": 0})
        self.assertEqual(verdict([e]), "min_entry_out_of_range")

    def test_the_rules_of_an_entry_come_before_the_checks_of_the_next(self):
        second = {"height": 2, "set": {"seedbed.assets": "no"}}
        bad_first = first(**{"timeLocks.maxEntries": 0})
        self.assertEqual(verdict([bad_first, second]), "max_entries_out_of_range")

    def test_a_height_is_judged_before_the_values_of_its_entry(self):
        e = first(**{"timeLocks.maxEntries": 0})
        e["height"] = 0
        self.assertEqual(verdict([e]), "bad_value")

    def test_the_file_rules_come_after_every_entry(self):
        late = first(**{"timeLocks.maxEntries": 0})
        late["height"] = 5
        self.assertEqual(verdict([late]), "max_entries_out_of_range")          # the entry's own rules before the first-height rule
        self.assertEqual(verdict([{"height": 5, "set": {}}, {"height": 3, "set": {}}]), "bad_value")
        self.assertEqual(verdict([{"height": 1, "set": {}}, {"height": 1, "set": {}}]), "not_increasing")

    def test_key_before_feature_comes_before_dependencies(self):
        entries = [{"height": 1, "set": {"timeLocks.maxEntries": 4, "seedbed.htlc": True}}]
        self.assertEqual(verdict(entries), "key_before_feature")

    def test_a_parameter_may_be_named_in_the_entry_that_makes_its_feature_true(self):
        entries = [{"height": 1, "set": {"timeLocks.maxEntries": 4, "seedbed.timeLocks": True}}]
        self.assertEqual(verdict(entries), "feature_dependency")


class HashLocksNeedEnforcedFinality(unittest.TestCase):
    """Rule 2: `seedbed.htlc` needs `seedbed.timeLocks` and `finality.rulesFrom` true in force where it becomes true
    (`feature_dependency`); the other features do not need enforcement."""

    def test_hash_locks_without_enforcement_are_refused(self):
        bare = M.devnet_entry(1, FEAT)
        self.assertEqual(verdict([bare]), "feature_dependency")
        lifted_only = {"height": 1, "set": {"finality.roundsBySlot": True, "finality.fieldsFrom": True, **bare["set"]}}
        self.assertEqual(verdict([lifted_only]), "feature_dependency")
        switched_off = {"height": 1, "set": {**M.ENFORCING, M.RULES_FROM: False, **bare["set"]}}
        self.assertEqual(verdict([switched_off]), "feature_dependency")

    def test_the_other_features_do_not_need_enforcement(self):
        self.assertEqual(verdict([M.devnet_entry(1, ["assets", "timeLocks", "swaps"])]), "ok")

    def test_enforcement_from_the_first_entry_lets_a_later_entry_turn_hash_locks_on(self):
        entries = [{"height": 1, "set": dict(M.ENFORCING)}, M.devnet_entry(2, ["assets", "timeLocks"]), M.devnet_entry(9, ["htlc"])]
        self.assertEqual(verdict(entries), "ok")
        entries[0] = {"height": 1, "set": {}}
        self.assertEqual(verdict(entries), "feature_dependency")

    def test_the_missing_enforcement_is_a_dependency_judged_before_the_required_keys(self):
        e = M.devnet_entry(1, FEAT)
        del e["set"]["htlc.minLockBlocks"]
        self.assertEqual(verdict([e]), "feature_dependency")
        e["set"].update(M.ENFORCING)
        self.assertEqual(verdict([e]), "feature_missing_key")

    def test_the_rules_of_an_entry_come_before_the_missing_enforcement(self):
        self.assertEqual(verdict([M.devnet_entry(1, FEAT) | {"set": {**M.devnet_entry(1, FEAT)["set"], "htlc.minLockBlocks": 0}}]),
                         "min_lock_blocks_too_low")


class FloorBound(unittest.TestCase):
    """The bound on the fee floor is `config.md`'s, and is made only once a `minFee` is in force."""

    HUGE = {A + "assetCreate": 2 ** 40}

    def test_no_check_without_a_min_fee(self):
        e = {"height": 1, "set": {A + "transfer": 2 ** 40, "block.maxTransactionBytes": 2 ** 32 - 1}}
        self.assertEqual(verdict([e]), "ok")

    def test_the_bound_applies_once_a_min_fee_is_in_force(self):
        e = {"height": 1, "set": {"dynamicFees.minFee": str(2 ** 120), A + "transfer": 2 ** 40}}
        self.assertEqual(verdict([e]), "amount_overflow")

    def test_an_entry_inherits_the_min_fee_of_an_earlier_one(self):
        e1 = {"height": 1, "set": {"dynamicFees.minFee": str(2 ** 100)}}
        e2 = {"height": 2, "set": {A + "transfer": 2 ** 40}}
        self.assertEqual(verdict([e1, e2]), "amount_overflow")
        self.assertEqual(verdict([{"height": 1, "set": {}}, e2]), "ok")

    def test_time_lock_surcharge_counts_per_entry_only_while_the_feature_is_true(self):
        mf = str(2 ** 84)
        base = {"dynamicFees.minFee": mf, A + "timeLockTransfer": 2 ** 40}
        off = {"height": 1, "set": dict(base)}
        self.assertEqual(verdict([off]), "ok")
        on = {"height": 1, "set": {**base, **{k: v for k, v in M.devnet_entry(1, ["assets", "timeLocks"])["set"].items() if k != A + "timeLockTransfer"}}}
        on["set"]["timeLocks.maxEntries"] = 256
        self.assertEqual(verdict([on]), "amount_overflow")

    def test_the_bound_comes_after_the_types_of_the_entry_and_before_its_own_rules(self):
        over = {"dynamicFees.minFee": str(2 ** 80), A + "timeLockTransfer": 2 ** 40}
        self.assertEqual(verdict([first(**over, **{"timeLocks.maxEntries": 300})]), "amount_overflow")
        self.assertEqual(verdict([first(**over, **{"timeLocks.maxEntries": "300"})]), "bad_value")
        self.assertEqual(verdict([first(**over, **{"timeLocks.maxEntries": 128})]), "ok")

    def test_the_bound_comes_before_the_rules_over_the_file(self):
        over = {"dynamicFees.minFee": str(2 ** 110), A + "assetCreate": 2 ** 40}
        self.assertEqual(verdict([{"height": 2, "set": dict(over)}]), "amount_overflow")
        self.assertEqual(verdict([{"height": 1, "set": dict(over)}, {"height": 1, "set": {}}]), "amount_overflow")
        self.assertEqual(verdict([{"height": 1, "set": {}}, {"height": 1, "set": dict(over)}]), "amount_overflow")

    def test_a_count_below_one_counts_the_surcharge_once(self):
        over = {"dynamicFees.minFee": str(2 ** 100), A + "timeLockTransfer": 2 ** 40}
        for count in (0, -1):
            self.assertEqual(verdict([first(**over, **{"timeLocks.maxEntries": count})]), "amount_overflow", count)
        self.assertEqual(verdict([first(**{"dynamicFees.minFee": str(2 ** 80), A + "timeLockTransfer": 2 ** 40,
                                            "timeLocks.maxEntries": 0})]), "max_entries_out_of_range")

    def test_the_ordinary_devnet_file_passes(self):
        self.assertEqual(verdict([first()]), "ok")
        self.assertEqual(Params().min_fee, 31_250_000_000_000)


class ParametersHaveNoDefault(unittest.TestCase):
    """`params_at` writes a parameter that no entry in force sets as absent, never as 256 or 0."""

    def test_unset_parameters_are_absent_and_unset_surcharges_are_zero(self):
        p = M.params_at(2, 27668, [{"height": 1, "set": {}}, M.devnet_entry(2, ["assets"])])
        self.assertIsNone(p.max_entries)
        self.assertIsNone(p.min_entry_whole_units)
        self.assertIsNone(p.min_lock_blocks)
        self.assertEqual(p.addon["timeLockTransfer"], 0)
        self.assertEqual(p.features, {"assets": True, "timeLocks": False, "htlc": False, "swaps": False})

    def test_a_parameter_an_entry_sets_is_what_it_sets(self):
        entries = [{"height": 1, "set": {}}, M.devnet_entry(2, ["assets", "timeLocks", "htlc"], min_lock_blocks=7),
                   {"height": 5, "set": {"timeLocks.maxEntries": 16}}]
        self.assertEqual(M.params_at(2, 27668, entries).max_entries, 256)
        self.assertEqual(M.params_at(2, 27668, entries).min_lock_blocks, 7)
        self.assertEqual(M.params_at(5, 27668, entries).max_entries, 16)
        self.assertIsNone(M.params_at(1, 27668, entries).max_entries)


if __name__ == "__main__":
    unittest.main()
