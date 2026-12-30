#!/usr/bin/env python3
"""Tests of recovery_check.py. Every input is a legal file of its kind: records written by the reference's own
encoder, entries and facts as a release team would assemble them. A refusal case changes one honest value (a height
above the anchor, a missing file); nothing is signed and no byte of a record is edited after it is written."""

import contextlib
import copy
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import recovery_check as R  # noqa: E402
from finality_ref import recovery as rc  # noqa: E402
from finality_ref import signingrecord as sr  # noqa: E402

CHAIN_ID = 7
GENESIS = hashlib.sha256(b"genesis").hexdigest()
SEATS = 7                       # T = 5


def account(i):
    return hashlib.sha256(b"account%d" % i).hexdigest()


ACCOUNTS = sorted(account(i) for i in range(12))
SET = ACCOUNTS[:SEATS]
ANCHOR_ID = hashlib.sha256(b"anchor").hexdigest()


def facts(**changes):
    out = {"chainId": CHAIN_ID, "genesisHash": GENESIS, "seats": SEATS, "tip": 100, "tipRound": 4, "tipSlot": 2,
           "finalizedHeight": 80, "sequence": 1, "protocolVersion": 1, "anchorBlockId": ANCHOR_ID,
           "releaseRound": 5, "stalledBlocksPerRound": 5}
    out.update(changes)
    return out


def entry(**changes):
    out = {"height": 112, "protocolVersion": 2,
           "finality.recovery": {"round": 7, "setId": 3, "anchor": {"height": 100, "blockId": ANCHOR_ID},
                                 "validators": list(SET)}}
    out.update(changes)
    return out


def with_record(height=112, **changes):
    e = entry(height=height)
    e["finality.recovery"].update(changes)
    return e


def record_of(validator, mhp=90, height=96, chain=CHAIN_ID, genesis=GENESIS, mhpf=None, confirmed=None):
    return {"format": sr.FORMAT, "chainId": chain, "genesisHash": genesis, "validator": validator,
            "keyId": hashlib.sha256(b"key" + validator.encode()).hexdigest(), "height": height, "slot": 10,
            "blockId": hashlib.sha256(b"block" + validator.encode()).hexdigest(), "bytes": "00ff",
            "maxHeightPreviouslyForged": height - 1 if mhpf is None else mhpf, "maxHeightPrevoted": mhp,
            "confirmedAt": confirmed}


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = os.path.join(self.tmp.name, "records")
        os.makedirs(self.dir)

    def write_records(self, validators, directory=None, **kw):
        for v in validators:
            with open(os.path.join(directory or self.dir, v + ".json"), "wb") as handle:
                handle.write(sr.encode(record_of(v, **kw)))

    def run_check(self, e=None, f=None, counted=None, fresh=(), lead=2, dirs=None):
        return R.run(e or entry(), f or facts(), SET[:5] if counted is None else counted, dirs or [self.dir], fresh,
                     lead)

    def assertRefused(self, report, prefix):
        self.assertFalse(report["ok"], report)
        self.assertTrue(any(c.startswith(prefix) for c in report["refusals"]), (prefix, report["refusals"]))


class TheChecks(Case):
    def test_an_honest_release_passes_and_reports_what_to_publish(self):
        self.write_records(SET[:5])
        report = self.run_check()
        self.assertEqual((report["ok"], report["refusals"]), (True, []))
        digest = rc.recovery_hash(CHAIN_ID, bytes.fromhex(GENESIS), 7, 3, 100, bytes.fromhex(ANCHOR_ID),
                                  [bytes.fromhex(v) for v in SET])
        self.assertEqual(report["recoveryHash"], digest.hex())
        self.assertEqual(report["countedRecords"], {v: 90 for v in SET[:5]})
        self.assertEqual(len(report["checklist"]), 5)
        self.assertIn("holds the block the record names at the anchor height", report["checklist"][0])
        self.assertNotIn("protocolVersion", report["entryText"])

    def test_the_entry_text_is_the_loaders_canonical_text(self):
        # the second implementation of the loader (tools/idref) writes the same text and the same fingerprint
        sys.path.insert(0, os.path.join(HERE, "..", "idref"))
        from idref import config, tags
        e = entry()
        text = R.canonical_text(e)
        self.assertEqual(text.encode("ascii"), config.canonical(e))
        self.assertEqual(R.fingerprint(e), tags.th(tags.MILESTONE_ENTRY, config.canonical(e)).hex())
        self.assertTrue(text.startswith('{"finality.recovery":{"anchor":{"blockId":'))
        self.assertNotIn(" ", text)

    def test_the_anchor_may_equal_the_highest_prevoted_height_but_not_lie_below_it(self):
        self.write_records(SET[:5], mhp=100)
        self.assertTrue(self.run_check()["ok"])
        self.write_records(SET[:1], mhp=101)
        report = self.run_check()
        self.assertRefused(report, "record_above_anchor:" + SET[0])
        self.assertNotIn(SET[1], "".join(report["refusals"]))

    def test_at_least_t_counted_validators_every_one_in_the_set(self):
        self.write_records(SET)
        self.assertRefused(self.run_check(counted=SET[:4]), "too_few_counted")
        self.assertTrue(self.run_check(counted=SET[:5])["ok"])
        self.assertTrue(self.run_check(counted=SET)["ok"])
        self.assertRefused(self.run_check(counted=SET[:5] + SET[:1]), "counted_duplicate")
        outside = ACCOUNTS[SEATS]
        self.write_records([outside])
        self.assertRefused(self.run_check(counted=SET[:4] + [outside]), "counted_not_in_set")

    def test_t_is_36_of_53(self):
        accounts = sorted(account(100 + i) for i in range(53))
        e = entry()
        e["finality.recovery"]["validators"] = accounts
        self.write_records(accounts)
        f = facts(seats=53, stalledBlocksPerRound=40)
        self.assertRefused(R.run(e, f, accounts[:35], [self.dir]), "too_few_counted")
        self.assertTrue(R.run(e, f, accounts[:36], [self.dir])["ok"])

    def test_a_counted_validator_without_a_record_is_refused_unless_it_never_forged(self):
        self.write_records(SET[:4])
        self.assertRefused(self.run_check(), "record_missing:" + SET[4])
        report = self.run_check(fresh=[SET[4]])
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["advisories"][0], "no_record:" + SET[4])
        self.assertRefused(self.run_check(fresh=[SET[4], ACCOUNTS[SEATS]]), "fresh_not_counted")
        self.write_records(SET[4:5])
        self.assertRefused(self.run_check(fresh=[SET[4]]), "fresh_has_record:" + SET[4])

    def test_a_record_is_read_by_the_references_reader_and_must_be_this_validators_and_this_chains(self):
        self.write_records(SET[:5])
        with open(os.path.join(self.dir, SET[0] + ".json"), "w") as handle:
            handle.write("not json")
        self.assertRefused(self.run_check(), "record_unreadable:" + SET[0] + ":not_json")
        self.write_records(SET[:1], chain=CHAIN_ID + 1)
        self.assertRefused(self.run_check(), "record_other_chain:" + SET[0])
        self.write_records(SET[:1], genesis=hashlib.sha256(b"other").hexdigest())
        self.assertRefused(self.run_check(), "record_other_chain:" + SET[0])
        with open(os.path.join(self.dir, SET[0] + ".json"), "wb") as handle:
            handle.write(sr.encode(record_of(SET[1])))
        self.assertRefused(self.run_check(), "record_other_validator:" + SET[0])

    def test_two_different_files_for_one_validator_are_refused(self):
        other = os.path.join(self.tmp.name, "second")
        os.makedirs(other)
        self.write_records(SET[:5])
        self.write_records(SET[:5], directory=other)
        self.assertTrue(self.run_check(dirs=[self.dir, other])["ok"])
        self.write_records(SET[:1], directory=other, mhp=91)
        self.assertRefused(self.run_check(dirs=[self.dir, other]), "record_ambiguous:" + SET[0])

    def test_the_anchor_is_the_tip_of_the_halted_chain_and_the_chains_block(self):
        # the prevoted height can rise until the record's round, but not above the tip while fewer than T forge:
        # an anchor at the highest prevoted height on record is refused when it lies below the tip
        self.write_records(SET[:5], mhp=50)
        self.assertTrue(self.run_check(e=with_record(anchor={"height": 100, "blockId": ANCHOR_ID}))["ok"])
        for below in (99, 81):
            report = self.run_check(e=with_record(anchor={"height": below, "blockId": ANCHOR_ID}))
            self.assertRefused(report, "anchor_below_tip")
            self.assertNotIn("anchor_below_finalized", report["refusals"])
        report = self.run_check(e=with_record(anchor={"height": 79, "blockId": ANCHOR_ID}))
        self.assertEqual([c for c in report["refusals"] if c.startswith("anchor_")],
                         ["anchor_below_finalized", "anchor_below_tip"])
        self.assertRefused(self.run_check(e=with_record(anchor={"height": 101, "blockId": ANCHOR_ID})),
                           "anchor_above_tip")
        self.assertRefused(self.run_check(e=with_record(anchor={"height": 100, "blockId": "ab" * 32})),
                           "anchor_id_mismatch")

    def test_the_round_is_a_lead_after_the_release_and_after_the_tip(self):
        self.write_records(SET[:5])
        self.assertTrue(self.run_check(e=with_record(round=7))["ok"])
        self.assertRefused(self.run_check(e=with_record(round=6)), "round_too_early")
        self.assertTrue(self.run_check(e=with_record(round=6, height=107), lead=1)["ok"])
        self.assertRefused(self.run_check(e=with_record(round=6, height=107), lead=0,
                                          f=facts(releaseRound=1, tipRound=6)), "round_too_early")

    def test_the_set_id_is_at_least_the_sequence_plus_2_and_above_every_earlier_record(self):
        self.write_records(SET[:5])
        self.assertTrue(self.run_check(e=with_record(setId=3))["ok"])
        for low in (2, 1):
            self.assertRefused(self.run_check(e=with_record(setId=low)), "set_id_below_sequence_plus_2")
        self.assertTrue(self.run_check(e=with_record(setId=9), f=facts(sequence=7))["ok"])
        self.assertRefused(self.run_check(e=with_record(setId=8), f=facts(sequence=7)), "set_id_below_sequence_plus_2")
        self.assertTrue(self.run_check(f=facts(earlierRecords=[[3, 2]]))["ok"])
        self.assertRefused(self.run_check(f=facts(earlierRecords=[[7, 1]])), "recovery_not_increasing")
        self.assertRefused(self.run_check(f=facts(earlierRecords=[[3, 3]])), "recovery_not_increasing")

    def test_a_listed_account_must_be_registered_when_the_registered_set_is_given(self):
        self.write_records(SET[:5])
        self.assertTrue(self.run_check(f=facts(registered=ACCOUNTS))["ok"])
        self.assertRefused(self.run_check(f=facts(registered=SET[1:])), "listed_not_registered")

    def test_the_protocol_entry_is_the_next_version_above_the_tip_and_reached_before_the_round(self):
        self.write_records(SET[:5])
        # tip 100 in slot 2 of round 4 of 7 slots, 5 blocks a round: 3 blocks to the end of round 4 (4 * 5 // 7 = 2
        # more slots of the rate), then round 5 and 6 whole: the first slot of round 7 is 2 + 10 = 12 blocks on
        self.assertEqual(R.reachable_blocks(facts(), 7), 12)
        self.assertTrue(self.run_check(e=entry(height=112))["ok"])
        self.assertRefused(self.run_check(e=entry(height=113)), "protocol_height_not_reached")
        self.assertRefused(self.run_check(e=entry(height=100)), "protocol_height_not_above_tip")
        self.assertRefused(self.run_check(e=entry(protocolVersion=3)), "protocol_version_not_next")
        e = entry()
        del e["protocolVersion"]
        self.assertRefused(self.run_check(e=e), "protocol_version_not_next")

    def test_the_entry_stands_alone_but_for_the_network_scope_keys(self):
        self.write_records(SET[:5])
        e = entry()
        e["p2p.minimumVersions"] = [">=0.2.0"]
        report = self.run_check(e=e)
        self.assertTrue(report["ok"], report)
        self.assertNotIn("minimumVersions", report["entryText"])
        e["blockTime"] = 8
        self.assertRefused(self.run_check(e=e), "entry_not_alone")

    def test_the_records_members_are_held_to_config_md(self):
        self.write_records(SET[:5])
        for changes, member in (({"round": 1}, "round"), ({"setId": 0}, "setId"),
                                ({"round": 2 ** 32}, "round"), ({"setId": True}, "setId"),
                                ({"anchor": {"height": 0, "blockId": ANCHOR_ID}}, "anchor.height"),
                                ({"anchor": {"height": 2 ** 32 - 1, "blockId": ANCHOR_ID}}, "anchor.height"),
                                ({"anchor": {"height": 5, "blockId": "AB" * 32}}, "anchor.blockId"),
                                ({"validators": SET[:-1]}, "validators"),
                                ({"validators": list(reversed(SET))}, "validators"),
                                ({"validators": SET[:-1] + SET[-2:-1]}, "validators")):
            self.assertRefused(self.run_check(e=with_record(**changes)), "bad_value:" + member)
        e = entry()
        e["finality.recovery"]["extra"] = 1
        self.assertRefused(self.run_check(e=e), "bad_value:finality.recovery")
        self.assertRefused(self.run_check(e=entry(height=1)), "bad_value:height")

    def test_a_set_that_is_not_the_top_of_the_ranking_needs_t_counted_validators_among_the_top(self):
        # the election checks put the top eligible back one seat per check, lost or not; only a counted seat that is
        # among the top `seats` eligible stays, so T of them must be there
        self.write_records(SET[:5])
        report = self.run_check(f=facts(ranking=SET))
        self.assertEqual((report["ok"], report["advisories"]), (True, []))
        others = ACCOUNTS[SEATS:]
        report = self.run_check(f=facts(ranking=SET[:5] + others + SET[5:]))
        self.assertEqual((report["ok"], report["advisories"]), (True, ["set_differs_from_top_eligible"]))
        report = self.run_check(f=facts(ranking=SET[:4] + others + SET[4:]))
        self.assertRefused(report, "too_few_counted_in_top_eligible")
        self.assertEqual(report["advisories"], ["set_differs_from_top_eligible"])
        self.assertRefused(self.run_check(f=facts(ranking=others + SET)), "too_few_counted_in_top_eligible")
        # a counted validator that never forged is counted among the top as any other
        self.assertTrue(self.run_check(f=facts(ranking=SET[:5] + others), counted=SET[:5])["ok"])

    def test_at_53_seats_36_counted_among_the_top_53_pass_and_35_are_refused(self):
        accounts = sorted(account(100 + i) for i in range(60))
        seated = accounts[:53]
        e = entry()
        e["finality.recovery"]["validators"] = seated
        self.write_records(seated)
        f = facts(seats=53, stalledBlocksPerRound=40)
        counted = seated[:40]
        # the top 53 eligible: 36 counted validators, then seven that wait outside the set, then the rest
        top36 = counted[:36] + accounts[53:60] + seated[40:]
        self.assertTrue(R.run(e, dict(f, ranking=top36 + counted[36:]), counted, [self.dir])["ok"])
        top35 = counted[:35] + accounts[53:60] + seated[40:] + counted[35:36]
        report = R.run(e, dict(f, ranking=top35 + counted[36:]), counted, [self.dir])
        self.assertRefused(report, "too_few_counted_in_top_eligible")

    def test_an_anchor_below_the_expected_prevoted_height_or_the_safe_bound_is_named_beside_the_refusal(self):
        self.write_records(SET[:5])
        report = self.run_check(e=with_record(anchor={"height": 95, "blockId": ANCHOR_ID}),
                                f=facts(expectedMhp=96, safeBound=97))
        self.assertEqual(report["refusals"], ["anchor_below_tip"])
        self.assertEqual(report["advisories"], ["anchor_below_expected_mhp", "anchor_below_safe_bound"])
        report = self.run_check(f=facts(expectedMhp=100, safeBound=100))
        self.assertEqual((report["ok"], report["advisories"]), (True, []))

    def test_every_check_that_fails_is_listed_not_only_the_first(self):
        self.write_records(SET[:4], mhp=101)
        report = self.run_check(e=with_record(round=6, setId=1))
        codes = [c.split(":")[0] for c in report["refusals"]]
        for code in ("record_missing", "record_above_anchor", "round_too_early", "set_id_below_sequence_plus_2"):
            self.assertIn(code, codes)

    def test_facts_that_lack_a_member_or_hold_a_wrong_one_are_not_read(self):
        for broken in ({k: v for k, v in facts().items() if k != "tip"}, facts(tip=-1), facts(tipSlot=SEATS),
                       facts(genesisHash="zz"), facts(stalledBlocksPerRound=-1), facts(seats=0)):
            with self.assertRaises(R.InputError):
                R.run(entry(), broken, SET[:5], [self.dir])

    def test_a_counted_record_whose_height_bound_lies_above_the_tip_is_refused(self):
        # its forger skips every slot until the chain passes that height (the previous forged height is not below
        # the block's), so it is not a live signer at the record's round
        self.write_records(SET[:5], height=100, mhp=90)
        self.assertTrue(self.run_check()["ok"])
        self.write_records(SET[1:2], height=101, mhp=90)
        self.assertRefused(self.run_check(), "record_above_tip:" + SET[1])
        self.write_records(SET[1:2], height=5000, mhp=90)
        report = self.run_check()
        self.assertIn("record_above_tip:" + SET[1], report["refusals"])
        self.assertNotIn(SET[0], "".join(report["refusals"]))
        # a confirmed record holds its bound in maxHeightPreviouslyForged, above its block
        self.write_records(SET[1:2], height=96, mhpf=101, mhp=90, confirmed=99)
        self.assertRefused(self.run_check(), "record_above_tip:" + SET[1])
        self.write_records(SET[1:2], height=96, mhpf=100, mhp=90, confirmed=99)
        self.assertTrue(self.run_check()["ok"])

    def test_a_chain_that_makes_no_block_can_be_checked(self):
        # with no block before the record's round, the entry's height is the first block above the tip, the one that
        # opens the record's round
        self.write_records(SET[:5])
        halted = facts(stalledBlocksPerRound=0)
        self.assertEqual(R.reachable_blocks(halted, 7), 0)
        report = self.run_check(e=entry(height=101), f=halted)
        self.assertEqual((report["ok"], report["refusals"]), (True, []))
        self.assertRefused(self.run_check(e=entry(height=102), f=halted), "protocol_height_not_reached")
        self.assertRefused(self.run_check(e=entry(height=100), f=halted), "protocol_height_not_above_tip")

    def test_every_optional_fact_that_is_not_given_is_named_as_not_checked(self):
        self.write_records(SET[:5])
        report = self.run_check()
        self.assertTrue(report["ok"])
        self.assertEqual(report["notChecked"], ["releaseFinalizedHeight", "expectedMhp", "safeBound", "ranking",
                                                "registered", "earlierRecords"])
        given = facts(releaseFinalizedHeight=80, expectedMhp=95, safeBound=96, ranking=SET, registered=ACCOUNTS,
                      earlierRecords=[[3, 2]])
        self.assertEqual(self.run_check(f=given)["notChecked"], [])
        misspelt = dict(given)
        misspelt["registred"] = misspelt.pop("registered")
        self.assertEqual(self.run_check(f=misspelt)["notChecked"], ["registered"])
        # a record that is refused for its shape names them too
        self.assertEqual(self.run_check(e=with_record(round=1))["notChecked"], report["notChecked"])

    def test_a_null_or_malformed_optional_fact_is_an_input_error_not_a_traceback(self):
        for name, bad in (("releaseFinalizedHeight", None), ("expectedMhp", None), ("safeBound", None),
                          ("ranking", None), ("registered", None), ("earlierRecords", None),
                          ("expectedMhp", "95"), ("safeBound", -1), ("ranking", [1]), ("registered", ["AB" * 32]),
                          ("earlierRecords", [[3]]), ("earlierRecords", [3, 2]), ("earlierRecords", [[3, None]])):
            with self.assertRaises(R.InputError) as caught:
                R.run(entry(), facts(**{name: bad}), SET[:5], [self.dir])
            self.assertIn(name, str(caught.exception))
        for name in R.FACTS_REQUIRED:
            with self.assertRaises(R.InputError):
                R.run(entry(), facts(**{name: None}), SET[:5], [self.dir])

    def test_an_entry_without_a_height_is_refused_not_a_traceback(self):
        self.write_records(SET[:5])
        for e in ({k: v for k, v in entry().items() if k != "height"}, entry(height=None), entry(height="112")):
            report = self.run_check(e=e)
            self.assertRefused(report, "bad_value:height")
            self.assertNotIn("protocol_height_not_above_tip", report["refusals"])
        for e in (None, [], "entry"):
            self.assertRefused(R.run(e, facts(), SET[:5], [self.dir]), "bad_value:entry")
        self.assertRefused(R.run(entry(), facts(), None, [self.dir]), "bad_value:counted")


class TheCommand(Case):
    def files(self, e=None, f=None, counted=None):
        paths = {}
        for name, value in (("entry", e or entry()), ("facts", f or facts()),
                            ("counted", SET[:5] if counted is None else counted)):
            paths[name] = os.path.join(self.tmp.name, name + ".json")
            with open(paths[name], "w") as handle:
                json.dump(value, handle)
        return paths

    def main(self, paths, *extra):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = R.main(["--entry", paths["entry"], "--facts", paths["facts"], "--counted", paths["counted"],
                           "--records", self.dir, *extra])
        return code, out.getvalue(), err.getvalue()

    def test_exit_0_with_a_report_for_an_honest_release_and_the_report_is_written_to_the_file(self):
        self.write_records(SET[:5])
        out_path = os.path.join(self.tmp.name, "report.json")
        code, out, err = self.main(self.files(), "--out", out_path)
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(json.loads(out)["ok"])
        with open(out_path) as handle:
            self.assertEqual(handle.read(), out)

    def test_exit_2_when_a_check_refuses_and_the_report_says_which(self):
        self.write_records(SET[:5], mhp=101)
        code, out, _ = self.main(self.files())
        self.assertEqual(code, 2)
        self.assertTrue(json.loads(out)["refusals"][0].startswith("record_above_anchor:"))
        self.assertNotIn("checklist", json.loads(out).get("refusals", [""])[0])
        self.assertEqual(json.loads(out)["checklist"], [])

    def test_exit_1_when_an_input_cannot_be_read(self):
        paths = self.files()
        paths["facts"] = os.path.join(self.tmp.name, "missing.json")
        code, out, err = self.main(paths)
        self.assertEqual((code, out), (1, ""))
        self.assertIn("facts", err)
        paths = self.files(f={"tip": 1})
        code, out, err = self.main(paths)
        self.assertEqual((code, out), (1, ""))
        self.assertIn("lack", err)

    def test_null_facts_and_an_entry_without_a_height_end_with_a_message_not_a_traceback(self):
        self.write_records(SET[:5])
        code, out, err = self.main(self.files(f=facts(ranking=None)))
        self.assertEqual((code, out), (1, ""))
        self.assertIn("ranking", err)
        self.assertNotIn("Traceback", err)
        e = entry()
        del e["height"]
        code, out, err = self.main(self.files(e=e))
        self.assertEqual((code, err), (2, ""))
        self.assertIn("bad_value:height", json.loads(out)["refusals"])
        for name in ("entry", "counted"):
            paths = self.files()
            with open(paths[name], "w") as handle:
                handle.write("null")
            code, out, err = self.main(paths)
            self.assertEqual((code, err), (2, ""))
            self.assertIn("bad_value:" + name, json.loads(out)["refusals"])

    def test_the_fresh_and_lead_options(self):
        self.write_records(SET[:4])
        code, _, _ = self.main(self.files(), "--fresh", SET[4])
        self.assertEqual(code, 0)
        self.write_records(SET[:5])
        code, _, _ = self.main(self.files(e=with_record(round=6, height=107)))
        self.assertEqual(code, 2)
        code, _, _ = self.main(self.files(e=with_record(round=6, height=107)), "--lead-rounds", "1")
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
