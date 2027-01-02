"""config.md: the strict schema of network.json and milestones.json and the milestone fingerprint."""

import json
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(HERE, "..", "examples"))

from idref import address as A  # noqa: E402
from idref import config as C  # noqa: E402
from idref.enc import Refusal  # noqa: E402
import spec_examples as SE  # noqa: E402

SPEC = os.path.join(HERE, "..", "..", "..", "docs", "spec")
DONATION = A.address_text(bytes(range(0x60, 0x80)), "tice")
ENTRY = {
    "height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1], "transaction.formats": [1],
    "feeBasisPoints": 9000, "block.maxTransactions": 150, "block.maxPayload": 4194304,
    "block.maxTransactionBytes": 32768, "dynamicFees.minFee": "31250000000000",
    "donations": [{"address": DONATION, "basisPoints": 500}],
}


def code(fn, *args):
    try:
        fn(*args)
    except Refusal as e:
        return e.code
    return None


def milestones(*entries):
    return json.dumps({"milestones": list(entries)})


class Fingerprint(unittest.TestCase):
    def test_the_worked_example(self):
        with open(os.path.join(SPEC, "config.md"), encoding="utf-8") as fh:
            text = fh.read()
        m = re.search(r"```example milestone_fingerprint\n(.*?)\n```", text, re.S)
        fields = dict(line.split(" = ", 1) for line in m.group(1).splitlines())
        self.assertEqual(C.canonical(ENTRY).decode(), fields["canonical_json"])
        self.assertEqual(len(C.canonical(ENTRY)), int(fields["canonical_json_length"]))
        self.assertEqual(C.fingerprint(ENTRY).hex(), fields["fingerprint"])
        # the calculator of the examples gets the same value from the rules alone
        self.assertEqual(SE.blocks()["milestone_fingerprint"][-1][1], fields["fingerprint"])

    def test_network_scope_keys_do_not_change_it(self):
        base = C.fingerprint(ENTRY)
        self.assertEqual(C.fingerprint(dict(ENTRY, protocolVersion=2)), base)
        self.assertEqual(C.fingerprint(dict(ENTRY, **{"p2p.minimumVersions": [">=0.4.2"]})), base)

    def test_a_consensus_key_changes_it(self):
        base = C.fingerprint(ENTRY)
        self.assertNotEqual(C.fingerprint(dict(ENTRY, blockTime=9)), base)
        self.assertNotEqual(C.fingerprint(dict(ENTRY, height=2)), base)
        self.assertNotEqual(C.fingerprint(dict(ENTRY, **{"validator.revokeDelay": 106})), base)

    def test_key_order_and_whitespace_in_the_file_do_not_matter(self):
        shuffled = dict(reversed(list(ENTRY.items())))
        self.assertEqual(C.fingerprint(shuffled), C.fingerprint(ENTRY))

    def test_nothing_defaulted_is_added(self):
        self.assertNotEqual(C.fingerprint({"height": 1}), C.fingerprint(ENTRY))
        self.assertEqual(C.canonical({"height": 1}), b'{"height":1}')

    def test_the_finality_switches_enter_it(self):
        # the values the Rust loader tests pin for the same entries
        self.assertEqual(C.fingerprint({"height": 1}).hex(),
                         "9b1c62640cff3b2404a47eeb93392d17c0145ef8bbea5f9f7d8350cc370aaf6e")
        self.assertEqual(C.fingerprint({"height": 1, "finality.roundsBySlot": True}).hex(),
                         "1bc5379f8ed372049c2f35b3c17d403ceb9336dcd52f3d27ceb21b403296db71")
        self.assertEqual(C.fingerprint({"height": 1, "finality.roundsBySlot": True, "finality.fieldsFrom": True}).hex(),
                         "f388b9ecc9e34fcebb6398714b955c3386cbbb8c9a0e62fad17495129291c05c")
        self.assertEqual(C.fingerprint({"height": 1, "finality.fieldsFrom": False}).hex(),
                         "5733e468d781131144f5130aa9ca1d143279dd71a9ce90fb1884a631343c6519")


LIFTED = {"height": 1, "finality.roundsBySlot": True, "finality.fieldsFrom": True}


def lifted(**more):
    """The first entry of a chain by slot whose finality fields are lifted, with `more` added (dotted keys
    are given with underscores after `finality_`)."""
    return dict(LIFTED, **{k.replace("finality_", "finality."): v for k, v in more.items()})


class RulesFrom(unittest.TestCase):
    """config.md, finality.rulesFrom: a boolean switch, first entry only, with the fields lifted, one way;
    the same files as the Rust loader's tests (packages/crypto/src/managers/finality_tests.rs)."""

    def judged(self, want, refused, accepted):
        for entries in refused:
            self.assertEqual(code(C.parse_milestones, milestones(*entries)), want, entries)
        for entries in accepted:
            self.assertIsNone(code(C.parse_milestones, milestones(*entries)), entries)

    def test_a_boolean_only(self):
        for value in (1, 0, "true", 1.5):
            self.assertEqual(code(C.parse_milestones, milestones(lifted(finality_rulesFrom=value))), "bad_value")
        entries = C.parse_milestones(milestones(lifted(finality_rulesFrom=True)))
        self.assertIs(entries[0]["finality.rulesFrom"], True)

    def test_one_way(self):
        self.judged("rules_from_reverted", [
            (lifted(finality_rulesFrom=True), {"height": 5, "finality.rulesFrom": False}),
            (lifted(finality_rulesFrom=True), {"height": 5, "protocolVersion": 2}, {"height": 9, "finality.rulesFrom": True},
             {"height": 12, "finality.rulesFrom": False}),
        ], [
            (lifted(finality_rulesFrom=True), {"height": 5, "finality.rulesFrom": True}),
            (lifted(finality_rulesFrom=False), {"height": 5, "finality.rulesFrom": False}),
        ])

    def test_first_entry_only_in_a_lifted_file(self):
        self.judged("rules_from_not_at_start", [
            (lifted(), {"height": 5, "finality.rulesFrom": True}),
            (lifted(finality_rulesFrom=False), {"height": 5, "finality.rulesFrom": True}),
            (lifted(), {"height": 5, "finality.fieldsFrom": True, "finality.rulesFrom": True}),
        ], [
            (lifted(finality_rulesFrom=True),),
            (lifted(finality_rulesFrom=True), {"height": 5, "finality.rulesFrom": True}),
            (lifted(), {"height": 5, "finality.rulesFrom": False}),
        ])

    def test_needs_the_lifted_fields_in_force(self):
        self.judged("rules_from_without_fields_from", [
            ({"height": 1, "finality.rulesFrom": True},),
            ({"height": 1, "finality.roundsBySlot": True, "finality.rulesFrom": True},),
            ({"height": 1, "finality.roundsBySlot": True, "finality.fieldsFrom": False, "finality.rulesFrom": True},),
            ({"height": 1, "finality.rulesFrom": False}, {"height": 5, "finality.rulesFrom": True}),
            ({"height": 1, "finality.roundsBySlot": True}, {"height": 5, "finality.rulesFrom": True}),
        ], [
            (lifted(finality_rulesFrom=True),),
            ({"height": 1, "finality.rulesFrom": False},),
            ({"height": 1, "finality.roundsBySlot": True, "finality.fieldsFrom": False, "finality.rulesFrom": False},
             {"height": 5, "protocolVersion": 2}),
        ])

    def test_the_order_of_the_rules(self):
        for entries, want in (
            # the rules of the lift come first
            (({"height": 1, "finality.roundsBySlot": True, "finality.rulesFrom": True},
              {"height": 5, "finality.fieldsFrom": True}), "fields_from_not_at_start"),
            # one way before the other two
            (({"height": 1, "finality.rulesFrom": True}, {"height": 5, "finality.rulesFrom": False}),
             "rules_from_reverted"),
            ((lifted(), {"height": 5, "finality.rulesFrom": True}, {"height": 9, "finality.rulesFrom": False}),
             "rules_from_reverted"),
        ):
            self.assertEqual(code(C.parse_milestones, milestones(*entries)), want, entries)

    def test_the_rules_from_refusals_name_the_key_and_the_entry(self):
        # the text the Rust loader writes for the same three refusals
        for entries, want in (
            ((lifted(finality_rulesFrom=True), {"height": 5, "finality.rulesFrom": False}),
             "rules_from_reverted: finality.rulesFrom at height 5"),
            ((lifted(), {"height": 7, "finality.rulesFrom": True}), "rules_from_not_at_start: finality.rulesFrom at height 7"),
            (({"height": 1, "finality.rulesFrom": True},),
             "rules_from_without_fields_from: finality.rulesFrom at height 1"),
        ):
            with self.assertRaises(Refusal) as caught:
                C.parse_milestones(milestones(*entries))
            self.assertEqual(str(caught.exception), want)


PARAMETERS = ("finality.electionCheckRounds", "finality.stallAlertRounds", "finality.stallPauseRounds",
              "finality.jailElectionChecks", "finality.withheldRounds")


def enforcing(**keys):
    """The first entry of an enforcing chain with the dotted `keys` added."""
    return dict(lifted(finality_rulesFrom=True), **keys)


class FinalityParameters(unittest.TestCase):
    """config.md, the five parameter keys of enforced finality: integers from 1 to 2^32 - 1, the stall alert
    below the pause, only with finality.rulesFrom; the same files as the Rust loader's
    tests (packages/crypto/src/managers/finality_tests.rs)."""

    def verdict(self, *entries):
        return code(C.parse_milestones, milestones(*entries))

    def test_the_defaults(self):
        self.assertEqual(C.FINALITY_DEFAULTS, {
            "finality.electionCheckRounds": 24, "finality.stallAlertRounds": 4, "finality.stallPauseRounds": 24,
            "finality.jailElectionChecks": 8, "finality.withheldRounds": 128})
        for entries in ((enforcing(), {"height": 5, "protocolVersion": 2}), (lifted(),), ({"height": 1},)):
            self.assertEqual(C.finality_parameters(C.parse_milestones(milestones(*entries))), C.FINALITY_DEFAULTS)
        some = C.parse_milestones(milestones(enforcing(**{"finality.electionCheckRounds": 1,
                                                           "finality.withheldRounds": 1})))
        self.assertEqual(C.finality_parameters(some), dict(C.FINALITY_DEFAULTS, **{
            "finality.electionCheckRounds": 1, "finality.withheldRounds": 1}))

    def test_one_election_milestone_at_the_round_opener(self):
        settings = {"finality.electionCheckRounds": 3, "finality.jailElectionChecks": 68, "finality.inactivityRounds": 24}
        entry = dict(settings, height=7, protocolVersion=2)
        self.assertEqual(C.fingerprint(entry).hex(), "392fb7fcfb56eee020a83ba004afead991e60b622acc1c8d1e03ee980276976f")
        entries = C.parse_milestones(milestones(enforcing(), entry, {"height": 9, "feeBasisPoints": 8000}))
        self.assertEqual(C.finality_parameters(entries, 6), C.FINALITY_DEFAULTS)
        for opened in (7, 8, 9):
            self.assertEqual(C.finality_parameters(entries, opened), dict(C.FINALITY_DEFAULTS, **settings))
        self.assertIsNone(self.verdict(enforcing(**settings)))
        self.assertEqual(self.verdict(lifted(), entry), "finality_parameter_without_rules")
        self.assertEqual(self.verdict(enforcing(**{"finality.inactivityRounds": 24})), "bad_value")
        for wrong in (dict(entry, feeBasisPoints=9000), dict(entry, **{"finality.stallAlertRounds": 4}),
                      dict(entry, **{"finality.withheldRounds": 128}), dict(entry, **{"finality.inactivityRounds": 1})):
            self.assertEqual(self.verdict(enforcing(), wrong), "finality_parameter_not_at_start")
        for key in settings:
            self.assertEqual(self.verdict(enforcing(), {k: v for k, v in entry.items() if k != key}),
                             "finality_parameter_not_at_start")
            for value in (0, 2 ** 32, -1, 1.5, True, "24"):
                self.assertEqual(self.verdict(enforcing(), dict(entry, **{key: value})), "bad_value")
        self.assertEqual(self.verdict(enforcing(), entry, dict(entry, height=10)), "finality_parameter_not_at_start")
        self.assertEqual(self.verdict(enforcing(**settings), entry), "finality_parameter_not_at_start")

    def test_written_values_are_read(self):
        for written in ((1, 1, 2, 1, 1), (24, 4, 24, 8, 128), (C.U32, C.U32 - 1, C.U32, C.U32, C.U32)):
            entries = C.parse_milestones(milestones(enforcing(**dict(zip(PARAMETERS, written))),
                                                    {"height": 9, "protocolVersion": 2}))
            self.assertEqual(C.finality_parameters(entries), dict(zip(PARAMETERS, written)))

    def test_ranges(self):
        companion = {"finality.stallAlertRounds": {"finality.stallPauseRounds": C.U32},
                     "finality.stallPauseRounds": {"finality.stallAlertRounds": 1}}
        for key in PARAMETERS:
            def entry(value):
                return dict(enforcing(**companion.get(key, {})), **{key: value})
            for value in (0, 2 ** 32, -1, 1.5, True, "24"):
                with self.assertRaises(Refusal) as caught:
                    C.parse_milestones(milestones(entry(value)))
                self.assertEqual(caught.exception.code, "bad_value", (key, value))
                self.assertIn(key, str(caught.exception))
            self.assertIsNone(self.verdict(entry(2 if key == "finality.stallPauseRounds" else 1)), key)
            self.assertIsNone(self.verdict(entry(C.U32 - 1 if key == "finality.stallAlertRounds" else C.U32)), key)

    def test_the_stall_alert_is_below_the_pause(self):
        def stall(alert, pause):
            e = enforcing()
            if alert is not None:
                e["finality.stallAlertRounds"] = alert
            if pause is not None:
                e["finality.stallPauseRounds"] = pause
            return e
        for alert, pause in ((24, None), (25, None), (None, 4), (None, 3), (5, 5), (6, 5), (C.U32, C.U32)):
            with self.assertRaises(Refusal) as caught:
                C.parse_milestones(milestones(stall(alert, pause)))
            self.assertEqual(str(caught.exception), "bad_value: finality.stallAlertRounds: below finality.stallPauseRounds")
        for alert, pause in ((23, None), (None, 5), (1, 2), (4, 24), (C.U32 - 1, C.U32)):
            self.assertIsNone(self.verdict(stall(alert, pause)), (alert, pause))

    def test_first_entry_only(self):
        for key in PARAMETERS:
            value = 30 if key == "finality.stallPauseRounds" else 2
            for entries in ((enforcing(), {"height": 5, key: value}),
                            (enforcing(**{key: value}), {"height": 5, key: value}),
                            (enforcing(), {"height": 5, "protocolVersion": 2}, {"height": 9, key: value})):
                self.assertEqual(self.verdict(*entries), "finality_parameter_not_at_start", entries)
            self.assertIsNone(self.verdict(enforcing(**{key: value}), {"height": 5, "protocolVersion": 2}), key)

    def test_only_with_the_rules_switch(self):
        for key in PARAMETERS:
            value = 30 if key == "finality.stallPauseRounds" else 2
            for first in ({"height": 1}, {"height": 1, "finality.roundsBySlot": True}, lifted(),
                          lifted(finality_rulesFrom=False)):
                self.assertEqual(self.verdict(dict(first, **{key: value})), "finality_parameter_without_rules",
                                 (key, first))
            self.assertIsNone(self.verdict(enforcing(**{key: value})), key)

    def test_the_parameter_refusals_name_the_key_and_the_entry(self):
        # the text the Rust loader writes for the same two refusals
        for entries, want in (
            ((enforcing(), {"height": 5, "finality.withheldRounds": 2, "finality.jailElectionChecks": 2}),
             "finality_parameter_not_at_start: finality.jailElectionChecks at height 5"),
            ((lifted(**{"finality_withheldRounds": 2, "finality_electionCheckRounds": 1}),),
             "finality_parameter_without_rules: finality.electionCheckRounds at height 1"),
        ):
            with self.assertRaises(Refusal) as caught:
                C.parse_milestones(milestones(*entries))
            self.assertEqual(str(caught.exception), want)

    def test_the_order(self):
        for entries, want in (
            ((enforcing(), {"height": 5, "finality.stallAlertRounds": 30}), "bad_value"),
            ((enforcing(**{"finality.stallPauseRounds": 100}), {"height": 5, "finality.stallAlertRounds": 30}),
             "finality_parameter_not_at_start"),
            ((enforcing(**{"finality.stallAlertRounds": 20}), {"height": 5, "finality.stallPauseRounds": 10}),
             "bad_value"),
            (({"height": 1, "finality.rulesFrom": True, "finality.electionCheckRounds": 1},),
             "rules_from_without_fields_from"),
            ((enforcing(), {"height": 5, "finality.rulesFrom": False, "finality.electionCheckRounds": 1}),
             "rules_from_reverted"),
            ((lifted(finality_electionCheckRounds=1), {"height": 5, "finality.electionCheckRounds": 1}),
             "finality_parameter_not_at_start"),
        ):
            self.assertEqual(self.verdict(*entries), want, entries)


class EnforcementFingerprint(unittest.TestCase):
    """config.md, Fingerprint: the keys of enforced finality enter the canonical JSON of the entry that sets them;
    the values the Rust loader pins for the same entries (finality_tests.rs)."""

    def value(self, **more):
        entry = dict(ENTRY, **more)
        C.parse_milestones(milestones(entry))
        return len(C.canonical(entry)), C.fingerprint(entry).hex()

    def test_the_worked_values_of_the_enforcement_form(self):
        self.assertEqual(self.value(), (360, "7417052ba07ce4d1357658b20ecb31213c400653b1a589023f422e5e21738d3f"))
        lift = {"finality.roundsBySlot": True, "finality.fieldsFrom": True}
        self.assertEqual(self.value(**lift), (416, "e6c1611172059eaa14516e33265e35f56b02190a3a01f5f08a73f253ed243589"))
        self.assertEqual(self.value(**lift, **{"finality.rulesFrom": True}),
                         (442, "6422c24be463bb6ef6d1a9c132e67207a606139a429cf5dc97261ce4aa8c06c7"))

    def test_the_parameter_keys_enter_it_as_written(self):
        switches = {"finality.roundsBySlot": True, "finality.fieldsFrom": True, "finality.rulesFrom": True}
        self.assertEqual(self.value(**switches, **dict(zip(PARAMETERS, (24, 4, 24, 8, 128)))),
                         (599, "2b2eaf6b9773e976164905353acedb74dbb19e6b89590ad4c04c9b564b6ba884"))
        self.assertEqual(self.value(**switches, **dict(zip(PARAMETERS, (1, 1, 2, 1, 1)))),
                         (595, "93265c054b55be483173ade8660216f2d25b94cb0b0248aa8a4abb04f1e2f412"))


class MilestoneLoader(unittest.TestCase):
    def test_the_fields_from_refusals_name_the_key_and_the_entry(self):
        # the text the Rust loader writes for the same three refusals
        for text, want in (
            (milestones({"height": 1, "finality.roundsBySlot": True, "finality.fieldsFrom": True},
                        {"height": 5, "finality.fieldsFrom": False}), "fields_from_reverted: finality.fieldsFrom at height 5"),
            (milestones({"height": 1, "finality.roundsBySlot": True}, {"height": 7, "finality.fieldsFrom": True}),
             "fields_from_not_at_start: finality.fieldsFrom at height 7"),
            (milestones({"height": 1, "finality.fieldsFrom": True}),
             "fields_from_without_slot_rounds: finality.fieldsFrom at height 1"),
        ):
            with self.assertRaises(Refusal) as caught:
                C.parse_milestones(text)
            self.assertEqual(str(caught.exception), want)

    def test_duplicate_names_are_refused_at_every_depth(self):
        cases = (
            '{"milestones": [], "milestones": [{"height": 1}]}',
            '{"milestones": [{"height": 1, "height": 2}]}',
            '{"milestones": [{"height": 1, "he\\u0069ght": 2}]}',
            '{"milestones": [{"height": 1, "dynamicFees.addonBytes": {"transfer": 1, "transfer": 2}}]}',
        )
        for text in cases:
            self.assertEqual(code(C.parse_milestones, text), "bad_json", text)

    def test_the_example_loads(self):
        entries = C.parse_milestones(milestones(ENTRY))
        self.assertEqual(entries[0]["donations"], [(bytes(range(0x60, 0x80)), 500)])
        self.assertEqual(entries[0]["dynamicFees.minFee"], 31250000000000)

    def test_refusals_in_the_documented_order(self):
        cases = [
            ("not json", "bad_json"),
            ("[]", "bad_json"),
            ('{"milestones": []}', "bad_json"),
            ('{"milestones": [{"height": 1}], "extra": 1}', "bad_json"),
            (milestones([]), "bad_json"),
            (milestones({"height": 1, "activeDelegates": 53}), "renamed_key"),
            (milestones({"height": 1, "bogus": 1}), "unknown_key"),
            (milestones({"activeValidators": 53}), "missing_key"),
            (milestones({"height": 0}), "bad_value"),
            (milestones({"height": True}), "bad_value"),
            (milestones({"height": 1, "activeValidators": 54}), "bad_value"),
            (milestones({"height": 1, "block.headerVersions": [2]}), "unknown_version"),
            (milestones({"height": 1, "block.headerVersions": [1, 1]}), "not_increasing"),
            (milestones({"height": 1, "dynamicFees.minFee": 5}), "bad_value"),
            (milestones({"height": 1, "dynamicFees.minFee": "05"}), "bad_amount_text"),
            (milestones({"height": 1, "dynamicFees.minFee": "1" + "0" * 39}), "amount_overflow"),
            (milestones({"height": 1, "dynamicFees.addonBytes": {"secondSignature": 1}}), "renamed_key"),
            (milestones({"height": 1, "dynamicFees.addonBytes": {"burn": 1}}), "unknown_key"),
            (milestones({"height": 1, "dynamicFees.addonBytes": {"vote": 98, "secondKeyRegister": 99}}), None),
            # the asset release's names and switches are known to the loader; its own rules judge their values
            (milestones({"height": 1, "dynamicFees.addonBytes": {"assetCreate": 5, "swap": 2 ** 40}}), None),
            (milestones({"height": 1, "dynamicFees.addonBytes": {"swap": 2 ** 40 + 1}}), "bad_value"),
            (milestones({"height": 1, "seedbed.assets": True, "seedbed.swaps": False}), None),
            (milestones({"height": 1, "seedbed.htlc": 1}), "bad_value"),
            (milestones({"height": 1, "seedbed.timeLocks": "true"}), "bad_value"),
            (milestones({"height": 1, "finality.roundsBySlot": True}), None),
            (milestones({"height": 1, "finality.roundsBySlot": False}), None),
            (milestones({"height": 1, "finality.roundsBySlot": True}, {"height": 5, "finality.roundsBySlot": False}),
             "rounds_by_slot_reverted"),
            (milestones({"height": 1, "finality.roundsBySlot": False}, {"height": 5, "finality.roundsBySlot": True},
                        {"height": 9, "finality.roundsBySlot": True}), None),
            (milestones({"height": 1, "activeValidators": 4, "finality.roundsBySlot": True},
                        {"height": 5, "activeValidators": 5}), "active_validators_changed"),
            (milestones({"height": 1, "activeValidators": 4}, {"height": 5, "activeValidators": 5},
                        {"height": 9, "finality.roundsBySlot": True}), "active_validators_changed"),
            (milestones({"height": 1, "finality.roundsBySlot": True}, {"height": 5, "activeValidators": 4}),
             "active_validators_changed"),
            (milestones({"height": 1, "activeValidators": 4, "finality.roundsBySlot": True},
                        {"height": 5, "activeValidators": 4}), None),
            (milestones({"height": 1, "blockTime": 8, "finality.roundsBySlot": True}, {"height": 5, "blockTime": 6}),
             "block_time_changed"),
            (milestones({"height": 1, "blockTime": 8}, {"height": 5, "blockTime": 6}, {"height": 9, "finality.roundsBySlot": True}),
             "block_time_changed"),
            (milestones({"height": 1, "finality.roundsBySlot": True}, {"height": 5, "blockTime": 8}), "block_time_changed"),
            (milestones({"height": 1, "blockTime": 8, "finality.roundsBySlot": True}, {"height": 5, "blockTime": 8}), None),
            (milestones({"height": 1, "blockTime": 8}, {"height": 9, "blockTime": 6}), "block_time_changed"),
            (milestones({"height": 1, "blockTime": 8, "finality.roundsBySlot": False}, {"height": 9, "blockTime": 6}),
             "block_time_changed"),
            (milestones({"height": 1}, {"height": 9, "blockTime": 10}), "block_time_changed"),
            (milestones({"height": 1, "blockTime": 8}, {"height": 9, "blockTime": 8}), None),
            (milestones({"height": 1, "activeValidators": 4}, {"height": 9, "activeValidators": 6}),
             "active_validators_changed"),
            (milestones({"height": 1, "activeValidators": 4, "finality.roundsBySlot": False},
                        {"height": 9, "activeValidators": 6}), "active_validators_changed"),
            (milestones({"height": 1, "activeValidators": 4}, {"height": 9, "activeValidators": 4}), None),
            (milestones({"height": 1, "finality.roundsBySlot": True, "finality.fieldsFrom": True}), None),
            (milestones({"height": 1, "finality.fieldsFrom": False}), None),
            # the three file rules of finality.fieldsFrom: one way, on a chain by slot only in the first entry,
            # and only with finality.roundsBySlot true in force at the entry
            (milestones({"height": 1, "finality.roundsBySlot": True, "finality.fieldsFrom": True},
                        {"height": 5, "finality.fieldsFrom": False}), "fields_from_reverted"),
            (milestones({"height": 1, "finality.roundsBySlot": True, "finality.fieldsFrom": True},
                        {"height": 5, "protocolVersion": 2}, {"height": 9, "finality.fieldsFrom": True},
                        {"height": 12, "finality.fieldsFrom": False}), "fields_from_reverted"),
            (milestones({"height": 1, "finality.roundsBySlot": True, "finality.fieldsFrom": True},
                        {"height": 5, "finality.fieldsFrom": True}), None),
            (milestones({"height": 1, "finality.roundsBySlot": True, "finality.fieldsFrom": False},
                        {"height": 5, "finality.fieldsFrom": False}), None),
            (milestones({"height": 1, "finality.roundsBySlot": True}, {"height": 5, "finality.fieldsFrom": True}),
             "fields_from_not_at_start"),
            (milestones({"height": 1, "finality.roundsBySlot": True, "finality.fieldsFrom": False},
                        {"height": 5, "finality.fieldsFrom": True}), "fields_from_not_at_start"),
            (milestones({"height": 1}, {"height": 5, "finality.roundsBySlot": True, "finality.fieldsFrom": True}),
             "fields_from_not_at_start"),
            (milestones({"height": 1}, {"height": 5, "finality.fieldsFrom": True},
                        {"height": 9, "finality.roundsBySlot": True}), "fields_from_not_at_start"),
            (milestones({"height": 1, "finality.roundsBySlot": True}, {"height": 5, "finality.fieldsFrom": False}), None),
            (milestones({"height": 1, "finality.fieldsFrom": True}), "fields_from_without_slot_rounds"),
            (milestones({"height": 1, "finality.roundsBySlot": False, "finality.fieldsFrom": True}),
             "fields_from_without_slot_rounds"),
            (milestones({"height": 1, "finality.fieldsFrom": True}, {"height": 5, "finality.roundsBySlot": True}),
             "fields_from_without_slot_rounds"),
            (milestones({"height": 1, "finality.fieldsFrom": False}, {"height": 5, "finality.fieldsFrom": True}),
             "fields_from_without_slot_rounds"),
            (milestones({"height": 1, "finality.roundsBySlot": False, "finality.fieldsFrom": False},
                        {"height": 5, "protocolVersion": 2}), None),
            # the order: the rules of rounds by slot first, then one way, the first entry only, rounds by slot in force
            (milestones({"height": 1, "finality.roundsBySlot": True},
                        {"height": 5, "finality.roundsBySlot": False, "finality.fieldsFrom": True}),
             "rounds_by_slot_reverted"),
            (milestones({"height": 1, "finality.fieldsFrom": True}, {"height": 5, "finality.fieldsFrom": False}),
             "fields_from_reverted"),
            (milestones({"height": 1, "finality.fieldsFrom": 1}), "bad_value"),
            (milestones({"height": 1, "finality.fieldsFrom": "true"}), "bad_value"),
            (milestones({"height": 1, "finality.roundsBySlot": 1}), "bad_value"),
            (milestones({"height": 1, "finality.roundsBySlot": "true"}), "bad_value"),
            (milestones({"height": 1, "timeLocks.maxEntries": 256, "htlc.minLockBlocks": 900}), None),
            (milestones({"height": 1, "timeLocks.minEntryWholeUnits": True}), "bad_value"),
            (milestones({"height": 1, "htlc.minLockBlocks": "900"}), "bad_value"),
            (milestones({"height": 1, "validator.revokeDelay": 0}), "bad_value"),
            (milestones({"height": 1, "validator.revokeDelay": 106}), None),
            (milestones({"height": 1, "vote": {"minEntries": 20}}), "bad_value"),
            (milestones({"height": 1, "vote": {"minEntries": 54, "maxEntries": 53, "maxBasisPointsPerValidator": 500,
                                              "maxContentBytes": 1280}}), "bad_value"),
            (milestones({"height": 1, "p2p.minimumVersions": [">=01.2.3"]}), "bad_value"),
            (milestones({"height": 1, "p2p.minimumVersions": [">=1.2.3"], "protocolVersion": 2}), None),
            (milestones({"height": 1, "multisig.maxKeys": 6}), "bad_value"),
            (milestones({"height": 2}), "bad_value"),
            (milestones({"height": 1}, {"height": 1}), "not_increasing"),
            (milestones({"height": 1}, {"height": 5}, {"height": 3}), "not_increasing"),
            (milestones({"height": 1, "dynamicFees.minFee": str(2 ** 128 - 1),
                         "dynamicFees.addonBytes": {"transfer": 85}}), "amount_overflow"),
            (milestones({"height": 1, "dynamicFees.minFee": "31250000000000",
                         "dynamicFees.addonBytes": {"transfer": 85}}), None),
        ]
        for text, want in cases:
            self.assertEqual(code(C.parse_milestones, text), want, text[:100])

    def test_the_finality_switch_is_checked_after_the_other_keys(self):
        # an entry with two bad values names the earlier key in the table, as the loader does
        with self.assertRaises(Refusal) as caught:
            C.check_entry(dict(ENTRY, **{"protocolVersion": 0, "finality.roundsBySlot": 1}))
        self.assertEqual(caught.exception.code, "bad_value")
        self.assertIn("protocolVersion", str(caught.exception))

    def test_addon_bytes_merge_by_name(self):
        # config.md: the object merges name by name from entry to entry; it is never replaced whole
        big = {"height": 1, "dynamicFees.minFee": "100000000000000000000",
               "dynamicFees.addonBytes": {"transfer": 2 ** 40}}
        later = {"height": 2, "dynamicFees.minFee": "3000000000000000000000000000",
                 "dynamicFees.addonBytes": {"vote": 0}}
        self.assertEqual(code(C.parse_milestones, milestones(big, later)), "amount_overflow")
        again = {"height": 2, "dynamicFees.minFee": "3000000000000000000000000000",
                 "dynamicFees.addonBytes": {"transfer": 0}}
        self.assertIsNone(code(C.parse_milestones, milestones(big, again)))
        values = {}
        C.merge_entry(values, C.check_entry(big))
        C.merge_entry(values, C.check_entry({"height": 3, "dynamicFees.addonBytes": {"vote": 98}}))
        self.assertEqual(values["dynamicFees.addonBytes"], {"transfer": 2 ** 40, "vote": 98})

    def test_the_time_lock_surcharge_counts_once_per_entry_in_the_floor_bound(self):
        # config.md, Loader bounds: timeLockTransfer is counted timeLocks.maxEntries times while the switch is on
        entry = {"height": 1, "dynamicFees.minFee": str(10 ** 28),
                 "dynamicFees.addonBytes": {"timeLockTransfer": 2 ** 30}}
        self.assertIsNone(code(C.parse_milestones, milestones(entry)))
        self.assertIsNone(code(C.parse_milestones, milestones(dict(entry, **{
            "timeLocks.maxEntries": 256, "seedbed.timeLocks": False}))))
        self.assertEqual(code(C.parse_milestones, milestones(dict(entry, **{
            "timeLocks.maxEntries": 256, "seedbed.timeLocks": True}))), "amount_overflow")
        # 256 times 2^30 times 10^28 is above 2^128 - 1; 8 times is below it
        self.assertIsNone(code(C.parse_milestones, milestones(dict(entry, **{
            "timeLocks.maxEntries": 8, "seedbed.timeLocks": True}))))
        # another name is not multiplied
        other = dict(entry, **{"dynamicFees.addonBytes": {"transfer": 2 ** 30},
                               "timeLocks.maxEntries": 256, "seedbed.timeLocks": True})
        self.assertIsNone(code(C.parse_milestones, milestones(other)))
        # inherited values count: the later entry sets only the switch
        first = dict(entry, **{"timeLocks.maxEntries": 256})
        later = {"height": 2, "seedbed.timeLocks": True, "dynamicFees.minFee": str(10 ** 28)}
        self.assertEqual(code(C.parse_milestones, milestones(first, later)), "amount_overflow")

    def test_an_entry_that_names_none_of_the_fee_keys_is_still_checked_against_the_bound(self):
        # config.md, Loader bounds: the entry is checked with the values it inherits, so switching the
        # time locks on or raising their count overflows the floor without restating minFee
        first = {"height": 1, "dynamicFees.minFee": str(2 ** 40),
                 "dynamicFees.addonBytes": {"timeLockTransfer": 2 ** 40}}
        self.assertIsNone(code(C.parse_milestones, milestones(first)))
        switch = {"height": 5, "seedbed.timeLocks": True, "timeLocks.maxEntries": 2 ** 63}
        self.assertEqual(code(C.parse_milestones, milestones(first, switch)), "amount_overflow")
        # the same entry with minFee restated was already refused
        self.assertEqual(code(C.parse_milestones, milestones(first, dict(switch, **{
            "dynamicFees.minFee": str(2 ** 40)}))), "amount_overflow")
        # a small count stays inside the bound, and an entry of network keys alone is still valid
        small = {"height": 5, "seedbed.timeLocks": True, "timeLocks.maxEntries": 4}
        self.assertIsNone(code(C.parse_milestones, milestones(first, small)))
        self.assertIsNone(code(C.parse_milestones, milestones(first, {"height": 6, "protocolVersion": 2})))

    def test_the_base_rate_is_above_zero(self):
        for value, want in (("0", "bad_value"), ("1", None), ("31250000000000", None)):
            self.assertEqual(code(C.parse_milestones, milestones({"height": 1, "dynamicFees.minFee": value})), want, value)
        first = {"height": 1, "dynamicFees.minFee": "1"}
        self.assertEqual(code(C.parse_milestones, milestones(first, {"height": 2, "dynamicFees.minFee": "0"})), "bad_value")

    def test_asset_release_parameters_hold_a_64_bit_integer(self):
        for key in ("timeLocks.maxEntries", "timeLocks.minEntryWholeUnits", "htlc.minLockBlocks"):
            for value, want in ((0, None), (2 ** 64 - 1, None), (-(2 ** 63), None), (2 ** 64, "bad_value"),
                                (-(2 ** 63) - 1, "bad_value"), (10 ** 30, "bad_value")):
                self.assertEqual(code(C.parse_milestones, milestones({"height": 1, key: value})), want, (key, value))
        self.assertEqual(code(C.parse_milestones, '{"milestones":[{"height":1,"htlc.minLockBlocks":900.0}]}'), "bad_value")
        self.assertEqual(code(C.parse_milestones, '{"milestones":[{"height":1,"htlc.minLockBlocks":9e2}]}'), "bad_value")

    def test_a_single_donation_above_the_total_is_the_total_code(self):
        a1 = A.address_text(bytes([1]) * 32, "tice")

        def d(bp):
            return milestones({"height": 1, "donations": [{"address": a1, "basisPoints": bp}]})

        self.assertIsNone(code(C.parse_milestones, d(10000)))
        self.assertEqual(code(C.parse_milestones, d(10001)), "donations_total")
        self.assertEqual(code(C.parse_milestones, d(2 ** 64 - 1)), "donations_total")
        self.assertEqual(code(C.parse_milestones, d(2 ** 64)), "bad_value")
        self.assertEqual(code(C.parse_milestones, d(-1)), "bad_value")

    def test_donations(self):
        a1, a2 = (A.address_text(bytes([i]) * 32, "tice") for i in (1, 2))

        def d(*items):
            return milestones({"height": 1, "donations": [{"address": a, "basisPoints": b} for a, b in items]})

        self.assertIsNone(code(C.parse_milestones, d((a1, 500), (a2, 500))))
        self.assertEqual(code(C.parse_milestones, d((a2, 500), (a1, 500))), "donations_unsorted")
        self.assertEqual(code(C.parse_milestones, d((a1, 500), (a1, 500))), "donations_duplicate")
        self.assertEqual(code(C.parse_milestones, d((a1, 5000), (a2, 5001))), "donations_total")
        self.assertIsNone(code(C.parse_milestones, d((a1, 5000), (a2, 5000))))
        self.assertEqual(code(C.parse_milestones, d((A.address_text(bytes([1]) * 32, "ice"), 500))), "wrong_network")
        self.assertEqual(code(C.parse_milestones, milestones({"height": 1, "donations": [{"address": a1}]})), "bad_value")

    def test_old_names_carry_their_replacement(self):
        for old, new in (("activeDelegates", "activeValidators"), ("delegates", "validators"), ("nethash", "chainId")):
            with self.assertRaises(Refusal) as c:
                C.parse_milestones(milestones({"height": 1, old: 1}))
            self.assertIn(new, str(c.exception))


NETWORK = {"name": "iceroot-devnet", "chainId": 27668, "hrp": "tice", "epoch": "2026-01-01T00:00:00Z"}


class NetworkFile(unittest.TestCase):
    def test_the_devnet_file(self):
        out = C.parse_network(json.dumps(dict(NETWORK, genesisHash="ab" * 32, slip44=1, ports={"p2p": 27668, "api": 27669, "indexer": 27670})))
        self.assertEqual(out["genesisHash"], "ab" * 32)
        self.assertIsNone(C.parse_network(json.dumps(NETWORK))["genesisHash"])

    def test_refusals(self):
        cases = [
            (dict(NETWORK, networkByte=23), "renamed_key"),
            (dict(NETWORK, nethash="x"), "renamed_key"),
            (dict(NETWORK, bogus=1), "unknown_key"),
            ({k: v for k, v in NETWORK.items() if k != "epoch"}, "missing_key"),
            (dict(NETWORK, name="Upper"), "bad_value"),
            (dict(NETWORK, name="a" * 65), "bad_value"),
            (dict(NETWORK, chainId=0), "bad_value"),
            (dict(NETWORK, chainId=2 ** 64), "bad_value"),
            (dict(NETWORK, chainId=True), "bad_value"),
            (dict(NETWORK, hrp="bc"), "bad_value"),
            (dict(NETWORK, genesisHash="AB" * 32), "bad_value"),
            (dict(NETWORK, epoch="2026-02-30T00:00:00Z"), "bad_value"),
            (dict(NETWORK, epoch="2026-01-01T00:00:00+00:00"), "bad_value"),
            (dict(NETWORK, epoch="2026-01-01T24:00:00Z"), "bad_value"),
            (dict(NETWORK, epoch="2106-02-07T06:28:16Z"), "bad_value"),
            (dict(NETWORK, epoch="1969-12-31T23:59:59Z"), "bad_value"),
            (dict(NETWORK, token={"symbol": "ROOT", "decimals": 8}), "bad_value"),
            (dict(NETWORK, token={"symbol": "ROOT", "decimals": 18.0}), "bad_value"),
            (dict(NETWORK, token={"symbol": "ROOT", "decimals": True}), "bad_value"),
            (dict(NETWORK, token={"symbol": "ROOT", "decimals": 18, "extra": 1}), "bad_value"),
            (dict(NETWORK, token={"symbol": "ROOT"}), "bad_value"),
            (dict(NETWORK, slip44=-1), "bad_value"),
            (dict(NETWORK, headerSetHash=True), "unknown_key"),
            (dict(NETWORK, ports={"p2p": 1, "api": 2}), "bad_value"),
            (dict(NETWORK, ports={"p2p": 1, "api": 2, "indexer": 0}), "bad_value"),
        ]
        for doc, want in cases:
            self.assertEqual(code(C.parse_network, json.dumps(doc)), want, doc)
        self.assertEqual(code(C.parse_network, "[]"), "bad_json")

    def test_duplicate_names_are_refused_at_every_depth(self):
        cases = (
            '{"name":"test","chainId":1,"chainId":2,"hrp":"tice","epoch":"2026-01-01T00:00:00Z"}',
            '{"name":"test","chainId":1,"hrp":"tice","epoch":"2026-01-01T00:00:00Z",'
            '"ports":{"p2p":1,"p2p":2,"api":3,"indexer":4}}',
            '{"name":"test","chainId":1,"hrp":"tice","epoch":"2026-01-01T00:00:00Z",'
            '"chain\\u0049d":2}',
        )
        for text in cases:
            self.assertEqual(code(C.parse_network, text), "bad_json", text)

    def test_epoch_edges(self):
        self.assertEqual(C.epoch_seconds("1970-01-01T00:00:00Z"), 0)
        self.assertEqual(C.epoch_seconds("2026-01-01T00:00:00Z"), 1767225600)
        self.assertEqual(C.epoch_seconds("2106-02-07T06:28:15Z"), 2 ** 32 - 1)
        self.assertEqual(C.epoch_seconds("2024-02-29T00:00:00Z"), 1709164800)
        self.assertIsNone(C.epoch_seconds("2023-02-29T00:00:00Z"))
        self.assertIsNone(C.epoch_seconds("2026-01-01T00:00:60Z"))


if __name__ == "__main__":
    unittest.main()
