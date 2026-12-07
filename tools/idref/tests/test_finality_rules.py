"""Tests of the tenth section of the digest, `finality-rules`, in the rules model (idref.finality, idref.model;
docs/spec/state.md "The finality-rules section", docs/finality.md sections 4, 9.1, 11 and 13).

Run from tools/idref:   python3 -m unittest discover -s tests -p 'test_finality_rules.py'

The worked examples of state.md are read from the specification's text and hashed through the model's own path
(its rules state, `finality.rules_record`, `finality.rules_payload_of`). The chains are the model's own, forged
and applied by it; their rules state after every block is checked against the finality reference's own state
machine (`finality_ref.rulesrecord.apply_block`), driven by what each block did as plain values. No test here
writes a tampered, invalid or missing signature, an altered block or a malformed record: the two cases the model
does not carry are judged on plain values (a kind, a ranking of a model state).
"""

import json
import os
import re
import sys
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
SPEC = os.path.normpath(os.path.join(HERE, "..", "..", "..", "docs", "spec"))
FIN_REF = os.path.normpath(os.path.join(HERE, "..", "..", "finality-ref"))
sys.path.insert(0, FIN_REF)

from finality_ref import rulesrecord as RR  # noqa: E402
from finality_ref.params import scaled  # noqa: E402
from idref import apiref, config as C, finality as F, genesis as G, model as M, tags as T  # noqa: E402
from idref.model import (  # noqa: E402
    ROOT, TRANSFER, VALIDATOR_REGISTER, VALIDATOR_RESIGN, VALIDATOR_UPDATE, Config, Entry, address_of, example_key,
    key_id,
)
from test_finality_lift import lift_net  # noqa: E402
from test_model import Net, ONE, acct  # noqa: E402


def worked_example(heading):
    """The `name = value` lines of the text block that follows `heading` in state.md."""
    with open(os.path.join(SPEC, "state.md"), encoding="utf-8") as f:
        text = f.read()
    part = text.split("### " + heading + "\n", 1)[1]
    block = re.search(r"```text\n(.*?)```", part, re.S).group(1)
    return dict(line.split(" = ", 1) for line in block.splitlines() if " = " in line)


def account(n):
    """An account written as the integer in its last four bytes, big-endian (state.md's examples)."""
    return bytes(28) + n.to_bytes(4, "big")


def fin_state(**kw):
    """A model FinState with only the rules state set (the tally is not read by the rules record)."""
    fs = F.FinState(tally=None)
    fs.stall = F.Stall(*kw.pop("stall", (1, 1)))
    for k, v in kw.items():
        setattr(fs, k, v)
    return fs


class TheWorkedExamplesThroughTheModel(unittest.TestCase):
    def check(self, fs, ex):
        record = F.rules_record(fs)
        self.assertEqual(len(record), int(ex["rules_record_length"]))
        self.assertEqual(record.hex(), ex["rules_record"])
        payload = F.rules_payload_of(fs)
        self.assertEqual(payload.hex(), ex["finality_rules_payload"])
        self.assertEqual(M.csd2_section_hash("finality-rules", payload).hex(), ex["finality_rules_section_hash"])

    def test_example_a_the_record_at_the_lift(self):
        ex = worked_example("Example: the rules record at the lift")
        self.check(fin_state(history={account(i): (1, []) for i in range(1, 5)}), ex)

    def test_example_b_a_set_change_a_penalty_and_a_key_history(self):
        ex = worked_example("Example: a rules record with a set change, a penalty and a key history")
        fs = fin_state(
            sequence=1, pending=(40, account(4), account(5)), stall=(7, 38),
            penalties={account(4): (15, 134, 33, 6)}, pairs={(account(4), b"\xaa" * 32, b"\xbb" * 32)},
            history={account(1): (1, []), account(2): (5, [(b"\x22" * 32, 1, 4)]), account(3): (1, []),
                     account(4): (1, []), account(5): (3, [])})
        self.check(fs, ex)

    def test_a_key_is_enacted_only_after_the_round_its_predecessor_came_into_force(self):
        a, old = account(1), b"\x11" * 32
        st = types.SimpleNamespace(fin=fin_state(history={a: (5, [])}))
        for number in (4, 5):
            with self.assertRaises(ValueError):
                F.enact_key(st, a, old, number)
        self.assertEqual(st.fin.history[a], (5, []))
        F.enact_key(st, a, old, 6)
        self.assertEqual(st.fin.history[a], (6, [(old, 5, 5)]))

    def test_the_payload_is_the_tagged_hash_of_the_registry_and_the_reference_s(self):
        fs = fin_state(history={account(i): (1, []) for i in range(1, 5)})
        self.assertEqual(F.rules_payload_of(fs), T.th(T.FINALITY_RULES, F.rules_record(fs)))
        self.assertEqual(F.rules_payload_of(fs), RR.rules_payload(F.rules_state(fs)))


def effect_of(before, after, opens):
    """What a block did to the rules state, read from the model's states before and after it as plain values:
    the round, whether it opened one, whether it advanced the finalized height, the accounts it registered and
    the consensus keys its round start replaced (the key id in force before)."""
    enacted = sorted((a, before.validators[a].consensus[0]) for a in before.validators
                     if after.validators[a].consensus[0] != before.validators[a].consensus[0])
    return RR.Effect(round=after.round.number, opens=opens,
                     advance=after.fin.tally.finalized > before.fin.tally.finalized,
                     registered=sorted(a for a in after.validators if a not in before.validators),
                     enacted=enacted)


class AChainThatEnforcesFinality(unittest.TestCase):
    """Four seats, a validator registered in round 2 and two consensus-key updates (one by a genesis validator,
    one by the registrant), enacted at later round starts; every block is the model's own."""

    @classmethod
    def setUpClass(cls):
        n = lift_net(4, alert=4, pause=24)
        cls.n = n
        funder = acct("a")[1]
        v0 = n.vals[0][0]
        a5 = address_of(example_key("r2-v5-acct"))
        n.keys[a5] = example_key("r2-v5-acct")
        cls.v0, cls.a5 = v0, a5
        plan = {
            1: [n.tx(funder, TRANSFER, {"asset": ROOT, "lines": [(ONE // 100, a5)]})],
            5: lambda: [n.tx(a5, VALIDATOR_REGISTER, {"name": b"validatorrb", "consensus_key": example_key("r2-v5-c"),
                                                      "node_key": example_key("r2-v5-n")})],
            6: lambda: [n.tx(v0, VALIDATOR_UPDATE, {"role": 2, "key": example_key("r2-v0-c2")}, nonce=2,
                             witness=[Entry(0)])],
            11: lambda: [n.tx(a5, VALIDATOR_UPDATE, {"role": 2, "key": example_key("r2-v5-c2")}, witness=[Entry(0)])],
            17: lambda: [n.tx(v0, VALIDATOR_UPDATE, {"role": 2, "key": example_key("r2-v0-c3")}, nonce=3,
                              witness=[Entry(0)])],
        }
        cls.steps = []     # (state before, state after)
        for slot in range(1, 31):
            txs = plan.get(slot, [])
            if callable(txs):
                txs = txs()
            before = n.state
            n.block(txs, slot=slot)
            cls.steps.append((before, n.state))

    def test_the_events_happened(self):
        last = self.n.state
        self.assertIn(self.a5, last.validators)
        self.assertEqual(last.validators[self.v0].consensus[0], key_id(example_key("r2-v0-c3")))
        self.assertEqual(last.validators[self.a5].consensus[0], key_id(example_key("r2-v5-c2")))
        self.assertGreater(last.fin.tally.finalized, 1)

    def test_height_1_has_eight_sections_and_every_later_height_ten(self):
        self.assertEqual([n for n, _ in M.csd2_payloads(self.steps[0][0])], M.CSD_SECTIONS)
        for _, after in self.steps:
            names = [n for n, _ in M.csd2_payloads(after)]
            self.assertEqual(names, M.CSD_SECTIONS + ["finality", "finality-rules"], after.height)

    def test_the_record_at_the_lift_is_the_empty_forms(self):
        lift = self.steps[0][1]
        self.assertEqual(lift.height, 2)
        want = RR.RulesState.at_lift(sorted(lift.validators))
        self.assertEqual(F.rules_record(lift.fin), RR.rules_record(want))
        self.assertEqual(len(F.rules_record(lift.fin)), 5 + 8 + 4 + 4 + 4 + 40 * 4)

    def test_after_every_block_the_rules_state_is_the_reference_s_state_machine(self):
        ref = RR.RulesState.at_lift(sorted(self.steps[0][0].validators))
        p = scaled(4)
        for before, after in self.steps:
            opens = after.round.number > before.round.number
            RR.apply_block(ref, effect_of(before, after, opens), after.height, p)
            self.assertEqual(F.rules_state(after.fin), ref, after.height)
            self.assertEqual(F.rules_payload(after), RR.rules_payload(ref), after.height)
        self.assertTrue(ref.history[self.v0][1], "no key of the genesis validator was replaced")
        self.assertTrue(ref.history[self.a5][1], "no key of the registrant was replaced")

    def test_the_key_histories(self):
        h = self.n.state.fin.history
        reg_round = next(after.round.number for before, after in self.steps
                         if self.a5 in after.validators and self.a5 not in before.validators)
        enactments = {}
        for before, after in self.steps:
            for a in (self.v0, self.a5):
                if a in before.validators and after.validators[a].consensus[0] != before.validators[a].consensus[0]:
                    enactments.setdefault(a, []).append((before.validators[a].consensus[0], after.round.number))
        v0_keys = enactments[self.v0]
        self.assertEqual(len(v0_keys), 2)
        self.assertEqual(v0_keys[0][0], key_id(example_key("vcons-0")))
        self.assertEqual(h[self.v0], (v0_keys[1][1], [(v0_keys[0][0], 1, v0_keys[0][1] - 1),
                                                       (v0_keys[1][0], v0_keys[0][1], v0_keys[1][1] - 1)]))
        (old, r), = enactments[self.a5]
        self.assertEqual(old, key_id(example_key("r2-v5-c")))
        self.assertEqual(h[self.a5], (r, [(old, reg_round, r - 1)]))
        self.assertGreater(reg_round, 1)
        for a, _, _, _, _ in self.n.vals[1:]:
            self.assertEqual(h[a], (1, []))
        self.assertEqual(set(h), set(self.n.state.validators))

    def test_the_height_digest_is_the_reference_s_ten_section_digest(self):
        for _, after in self.steps:
            secs = M.csd2_payloads(after)
            eight = [M.csd2_section_hash(n, p) for n, p in secs[:8]]
            self.assertEqual(M.csd2(after).height_digest,
                             RR.height_digest_rules(after.height, eight, secs[8][1], secs[9][1]), after.height)

    def test_the_set_change_and_penalty_parts_keep_their_empty_forms(self):
        for _, after in self.steps:
            fs = after.fin
            self.assertEqual((fs.sequence, fs.pending, fs.penalties, fs.pairs), (0, None, {}, set()), after.height)

    def test_a_replay_of_the_blocks_gives_the_same_digest(self):
        fresh = lift_net(4, alert=4, pause=24)
        state, digest = M.replay(fresh.m, fresh.state, self.n.blocks[1:])
        self.assertEqual(digest.value, self.n.digest.value)
        self.assertEqual(state.fin.history, self.n.state.fin.history)


class ChainsWithoutTheKeyAreUnchanged(unittest.TestCase):
    def run_chain(self, cfg):
        n = Net(seats=4, cfg=cfg, valfund=ONE, allocations={"a": 1000 * ONE})
        for slot in range(1, 10):
            n.block(slot=slot)
        return n

    def test_a_lifted_chain_without_the_enforcement_key_has_nine_sections_and_no_rules_state(self):
        n = self.run_chain(Config(active_validators=4, min_fee=1, revoke_delay=8, rounds_by_slot=True,
                                  fields_from=True))
        self.assertIsNone(n.state.fin.history)
        self.assertEqual([x for x, _ in M.csd2_payloads(n.state)], M.CSD_SECTIONS + ["finality"])
        self.assertFalse(F.rules_written(n.state))

    def test_a_chain_without_the_finality_keys_has_eight_sections(self):
        for by_slot in (False, True):
            n = self.run_chain(Config(active_validators=4, min_fee=1, revoke_delay=8, rounds_by_slot=by_slot))
            self.assertIsNone(n.state.fin)
            self.assertEqual([x for x, _ in M.csd2_payloads(n.state)], M.CSD_SECTIONS)

    def test_the_cadence_key_is_written_only_when_it_is_not_the_absent_value(self):
        base = dict(active_validators=7, revoke_delay=14, rounds_by_slot=True, fields_from=True, rules_from=True)
        entry = apiref.milestone_entry(Config(**base))
        self.assertNotIn("finality.electionCheckRounds", entry)
        self.assertNotIn("election_check_rounds", apiref.config_to_dict(Config(**base)))
        cfg = Config(election_check_rounds=1, **base)
        entry = apiref.milestone_entry(cfg)
        self.assertEqual(entry["finality.electionCheckRounds"], 1)
        entries = C.parse_milestones(json.dumps({"milestones": [entry]}))
        self.assertEqual(G.config_from_entry(cfg.chain_id, entries[0]).election_check_rounds, 1)
        self.assertEqual(apiref.config_from_dict(apiref.config_to_dict(cfg)).election_check_rounds, 1)

    def test_a_cadence_below_one_is_refused(self):
        with self.assertRaises(M.Refusal):
            Config(active_validators=7, revoke_delay=14, rounds_by_slot=True, fields_from=True, rules_from=True,
                   election_check_rounds=0).validate()


class WhatTheModelDoesNotCarryStopsIt(unittest.TestCase):
    def test_the_evidence_kind_on_a_chain_that_enforces(self):
        enforcing = Config(rounds_by_slot=True, fields_from=True, rules_from=True)
        with self.assertRaises(F.NotModelled):
            F.refuse_unmodelled_kind(enforcing, M.EVIDENCE)
        for kind in (M.TRANSFER, M.VALIDATOR_UPDATE, M.GENESIS_ISSUE):
            F.refuse_unmodelled_kind(enforcing, kind)

    def test_the_transaction_path_asks_the_evidence_guard(self):
        """The model's stateless check of every transaction goes through the kind guard; shown with a legal
        TRANSFER of an enforcing chain (no evidence object is built)."""
        n = lift_net(4, alert=4, pause=24)
        tx = n.tx(acct("a")[1], TRANSFER, {"asset": ROOT, "lines": [(ONE // 100, acct("b")[1])]})
        with mock.patch.object(F, "refuse_unmodelled_kind", wraps=F.refuse_unmodelled_kind) as spy:
            n.m.check_stateless(tx)
        spy.assert_called_once_with(n.m.cfg, TRANSFER)

    def test_the_evidence_kind_elsewhere_is_left_to_the_caller(self):
        for cfg in (Config(), Config(rounds_by_slot=True, fields_from=True)):
            F.refuse_unmodelled_kind(cfg, M.EVIDENCE)

    def resignation_chain(self, cadence):
        """Four seats, a fifth validator registered in round 1 and a seated one resigned (temporarily) in round 1:
        at a cadence of 1 the check of round 2 would record a change (the resigned leaves, the fifth enters)."""
        n = lift_net(4, alert=4, pause=24, election_check_rounds=cadence)
        funder = acct("a")[1]
        a5 = address_of(example_key("r2-check-acct"))
        n.keys[a5] = example_key("r2-check-acct")
        n.block([n.tx(funder, TRANSFER, {"asset": ROOT, "lines": [(ONE // 100, a5)]})], slot=1)
        n.block([n.tx(a5, VALIDATOR_REGISTER, {"name": b"validatorrc", "consensus_key": example_key("r2-check-c"),
                                               "node_key": example_key("r2-check-n")})], slot=2)
        n.block([n.tx(n.vals[0][0], VALIDATOR_RESIGN, {"kind": 0}, nonce=2, witness=[Entry(0)])], slot=3)
        return n

    def test_an_election_check_that_would_record_a_change(self):
        n = self.resignation_chain(1)
        with self.assertRaises(F.NotModelled) as e:
            n.block(slot=5)                         # the first block of round 2
        self.assertIn("round 2", str(e.exception))

    def test_the_same_chain_runs_where_no_check_round_comes(self):
        n = self.resignation_chain(24)
        for slot in range(5, 30):
            n.block(slot=slot)
        self.assertEqual(n.state.round.number, 8)
        self.assertEqual(len(M.csd2_payloads(n.state)), 10)

    def test_a_check_that_records_nothing_lets_the_chain_run(self):
        n = lift_net(4, alert=4, pause=24, election_check_rounds=1)
        for slot in range(1, 21):
            n.block(slot=slot)
        self.assertEqual(n.state.round.number, 6)

    def test_the_election_check_on_plain_values(self):
        n = self.resignation_chain(1)
        st = n.state
        weights = n.m.vote_weights(st)
        with self.assertRaises(F.NotModelled):
            F.refuse_unmodelled_change(n.cfg, st, 2, weights)
        F.refuse_unmodelled_change(n.cfg, st, 1, weights)            # the genesis block's round: no check
        relaxed = Config(active_validators=4, min_fee=1, revoke_delay=8, rounds_by_slot=True, fields_from=True,
                         rules_from=True, stall_alert_rounds=4, stall_pause_rounds=24, election_check_rounds=3)
        F.refuse_unmodelled_change(relaxed, st, 2, weights)          # round 2 is not a check round at 3
        with self.assertRaises(F.NotModelled):
            F.refuse_unmodelled_change(relaxed, st, 3, weights)

    def test_no_check_in_the_genesis_round_at_any_cadence(self):
        # docs/finality.md section 11: the first check is in the first multiple of the cadence above round 1
        n = self.resignation_chain(1)
        st = n.state
        weights = n.m.vote_weights(st)
        for cadence, first in ((1, 2), (2, 2), (53, 53)):
            cfg = Config(active_validators=4, min_fee=1, revoke_delay=8, rounds_by_slot=True, fields_from=True,
                         rules_from=True, stall_alert_rounds=4, stall_pause_rounds=24, election_check_rounds=cadence)
            F.refuse_unmodelled_change(cfg, st, 1, weights)          # the genesis block's round
            for number in range(2, first):
                F.refuse_unmodelled_change(cfg, st, number, weights)
            with self.assertRaises(F.NotModelled):
                F.refuse_unmodelled_change(cfg, st, first, weights)

    def late_registrant_chain(self, resign):
        """Four seats at a cadence of 1, nobody voting (every weight 0, so the ranking is by account), and a fifth
        validator registered in round 1 whose account sorts after every seated one: it ranks below the whole set.
        With `resign`, the first genesis validator resigns temporarily in round 1."""
        n = lift_net(4, alert=4, pause=24, election_check_rounds=1)
        funder = acct("a")[1]
        a5 = address_of(example_key("r2-low-acct-6"))
        n.keys[a5] = example_key("r2-low-acct-6")
        self.assertGreater(a5, max(n.state.round.seated))
        n.block([n.tx(funder, TRANSFER, {"asset": ROOT, "lines": [(ONE // 100, a5)]})], slot=1)
        n.block([n.tx(a5, VALIDATOR_REGISTER, {"name": b"validatorrd", "consensus_key": example_key("r2-low-c"),
                                               "node_key": example_key("r2-low-n")})], slot=2)
        if resign:
            n.block([n.tx(n.vals[0][0], VALIDATOR_RESIGN, {"kind": 0}, nonce=2, witness=[Entry(0)])], slot=3)
        self.assertIn(a5, n.state.validators)
        return n, a5

    def test_a_registrant_ranked_below_the_whole_set_changes_nothing(self):
        n, a5 = self.late_registrant_chain(resign=False)
        for slot in range(5, 21):
            n.block(slot=slot)
        self.assertEqual(n.state.round.number, 6)
        self.assertNotIn(a5, n.state.round.seated)
        self.assertEqual(len(M.csd2_payloads(n.state)), 10)

    def test_the_resignation_is_what_records_the_change(self):
        n, a5 = self.late_registrant_chain(resign=True)
        resigned = n.vals[0][0]
        self.assertEqual(n.state.validators[resigned].status, 1)
        with self.assertRaises(F.NotModelled) as e:
            n.block(slot=5)                         # the first block of round 2
        self.assertIn("round 2", str(e.exception))
        self.assertIn("(%s leaves, %s enters)" % (resigned.hex(), a5.hex()), str(e.exception))

    def test_ties_in_the_ranking_go_to_the_lower_account(self):
        n, a5 = self.late_registrant_chain(resign=False)
        st = n.state
        low, mid, high, last = sorted(st.round.seated)
        weights = {low: 10, mid: 10, high: 10, last: 5, a5: 5}    # `last` and the registrant tie at the boundary
        F.refuse_unmodelled_change(n.cfg, st, 2, weights)        # `last` (the lower account) stays inside
        weights[a5] = 6                                           # the registrant now outranks `last`
        with self.assertRaises(F.NotModelled) as e:
            F.refuse_unmodelled_change(n.cfg, st, 2, weights)
        self.assertIn("(%s leaves, %s enters)" % (last.hex(), a5.hex()), str(e.exception))


if __name__ == "__main__":
    unittest.main()
