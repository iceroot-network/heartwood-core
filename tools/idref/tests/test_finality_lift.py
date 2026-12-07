"""Tests of the finality lift and the stall rule in the rules model (idref.finality, `Config.fields_from`,
`Config.rules_from`; docs/finality.md sections 5, 6 and 13, docs/spec/state.md "The finality section").

Run from tools/idref:   python3 -m unittest discover -s tests -p 'test_finality_lift.py'

The expected values are read from the finality reference (tools/finality-ref): its tally for the finalized
height, its stall module for the levels and the pause list, and its stored vector records (V-F5
`stall_level` and `pause_filter`). Like the other tests of the model these write no tampered, invalid or
missing signature and no altered block: every block is the one the model forges, and a rule's refusal is
read on plain values (the pure rule functions) or on a valid transaction judged against a state.
"""

import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
FIN_REF = os.path.normpath(os.path.join(HERE, "..", "..", "finality-ref"))
sys.path.insert(0, FIN_REF)

from finality_ref import stall as REF_STALL  # noqa: E402
from finality_ref import statedigest as REF_DIGEST  # noqa: E402
from finality_ref.params import Params as RefParams  # noqa: E402
from finality_ref.tally import Tally as RefTally  # noqa: E402
from idref import apiref, config as C, enc as E, finality as F, genesis as G, model as M  # noqa: E402
from idref.model import (  # noqa: E402
    BURN, KEY_ROTATE, ROOT, TRANSFER, VALIDATOR_REGISTER, VALIDATOR_RESIGN, VALIDATOR_UPDATE, VOTE,
    Config, Entry, Refusal, example_key,
)
from idref.model import address_of  # noqa: E402
from test_model import Net, ONE, acct  # noqa: E402

VF5 = os.path.join(FIN_REF, "vectors", "vf5.jsonl")


def lift_net(seats=4, rules=True, alert=1, pause=2, **overrides):
    cfg = Config(active_validators=seats, min_fee=1, revoke_delay=2 * seats, rounds_by_slot=True,
                 fields_from=True, rules_from=rules, stall_alert_rounds=alert, stall_pause_rounds=pause, **overrides)
    return Net(seats=seats, cfg=cfg, valfund=ONE, allocations={"a": 1000 * ONE})


def vectors(op):
    with open(VF5) as f:
        return [json.loads(line) for line in f if json.loads(line)["op"] == op]


class StallRuleOnPlainValues(unittest.TestCase):
    def test_the_counter_is_the_block_s_round_minus_the_round_of_the_last_advance_and_never_below_zero(self):
        self.assertEqual(F.stall_rounds(5, 2), 3)
        self.assertEqual(F.stall_rounds(2, 2), 0)
        self.assertEqual(F.stall_rounds(1, 4), 0)

    def test_the_levels_at_the_two_thresholds(self):
        for alert, pause in ((1, 2), (4, 24), (3, 5), (1, 24)):
            for rounds in range(0, 30):
                want = "paused" if rounds >= pause else "stalled" if rounds >= alert else "ok"
                self.assertEqual(F.level(rounds, alert, pause), want, (alert, pause, rounds))

    def test_every_stored_stall_level_record_is_the_rule(self):
        records = vectors("stall_level")
        self.assertGreaterEqual(len(records), 30)
        for r in records:
            p = r["input"]["params"]
            self.assertEqual(F.level(r["input"]["rounds_since_progress"], p["stall_alert_rounds"],
                                     p["stall_pause_rounds"]), r["output"]["level"], r["note"])

    def test_every_stored_pause_filter_record_is_the_rule(self):
        records = vectors("pause_filter")
        self.assertGreaterEqual(len(records), 50)
        for r in records:
            i = r["input"]
            p = i["params"]
            self.assertEqual(F.block_allowed(i["kinds"], i["rounds_since_progress"], p["stall_alert_rounds"],
                                             p["stall_pause_rounds"]), r["output"]["valid"], r["note"])

    def test_the_pause_list_is_the_references(self):
        self.assertEqual(set(F.PAUSE_LIST), set(REF_STALL.PAUSE_ALLOWED))

    def test_the_kind_name_of_each_operation_of_the_model(self):
        tx = lambda pair, **body: M.Tx(pair[0], pair[1], 1, bytes(32), 0, body)  # noqa: E731
        self.assertEqual(F.pause_kind(tx(VALIDATOR_REGISTER)), "validator_registration")
        self.assertEqual(F.pause_kind(tx(VALIDATOR_RESIGN, kind=0)), "validator_resignation")
        self.assertEqual(F.pause_kind(tx(VALIDATOR_RESIGN, kind=1)), "validator_resignation")
        self.assertEqual(F.pause_kind(tx(VALIDATOR_RESIGN, kind=2)), "validator_resignation_revoke")
        self.assertEqual(F.pause_kind(tx(VALIDATOR_UPDATE)), "validator_update")
        for kind in (M.GENESIS_ISSUE, M.SECOND_KEY_REGISTER, TRANSFER, BURN, VOTE, KEY_ROTATE, M.MULTISIG_REGISTER,
                     M.NAME_REGISTER, M.NAME_CLAIM, M.SHARE_DECLARE):
            self.assertIsNone(F.pause_kind(tx(kind)), kind)


class HeaderRulesOnPlainValues(unittest.TestCase):
    """Rules 1 to 4 of docs/finality.md section 5 on plain integers, in the order of blocks.md row 5a."""

    def judge(self, **kw):
        base = dict(enforced=True, height=10, mhpf=0, mhp=5, set_hash=b"a" * 32, expected_mhp=5, latest_own=0,
                    reach=158, expected_set_hash=b"a" * 32)
        base.update(kw)
        return F.header_rule(**base)

    def test_an_honest_header_passes(self):
        self.assertIsNone(self.judge())
        self.assertIsNone(self.judge(mhpf=9, latest_own=9))

    def test_rule_1_the_previous_forged_height_is_below_the_height(self):
        self.assertEqual(self.judge(mhpf=10), "previous_forged_height_not_below_height")
        self.assertEqual(self.judge(mhpf=11, set_hash=b"b" * 32), "previous_forged_height_not_below_height")

    def test_rule_4_comes_after_rule_1_and_before_rules_2_and_3(self):
        self.assertEqual(self.judge(set_hash=b"b" * 32), "set_hash_mismatch")
        self.assertEqual(self.judge(set_hash=b"b" * 32, mhp=6), "set_hash_mismatch")
        self.assertEqual(self.judge(set_hash=b"b" * 32, mhpf=2, latest_own=7), "set_hash_mismatch")

    def test_rule_2_needs_enforcement(self):
        self.assertEqual(self.judge(mhp=6), "max_height_prevoted_unexpected")
        self.assertIsNone(self.judge(mhp=6, enforced=False))

    def test_rule_3_needs_enforcement_and_a_latest_block_within_the_reach(self):
        self.assertEqual(self.judge(mhpf=3, latest_own=7), "previous_forged_height_below_latest")
        self.assertIsNone(self.judge(mhpf=3, latest_own=7, enforced=False))
        self.assertIsNone(self.judge(mhpf=0, latest_own=0))
        self.assertEqual(self.judge(height=200, mhpf=41, latest_own=42), "previous_forged_height_below_latest")
        self.assertIsNone(self.judge(height=200, mhpf=0, latest_own=41, reach=158))      # 41 < 200 - 158
        self.assertEqual(self.judge(height=200, mhpf=0, latest_own=42, reach=158), "previous_forged_height_below_latest")

    def test_rule_2_comes_before_rule_3(self):
        self.assertEqual(self.judge(mhp=6, mhpf=3, latest_own=7), "max_height_prevoted_unexpected")


class TheConfig(unittest.TestCase):
    def test_the_defaults_leave_the_model_as_it_was(self):
        cfg = Config()
        self.assertEqual((cfg.fields_from, cfg.rules_from, cfg.stall_alert_rounds, cfg.stall_pause_rounds),
                         (False, False, 4, 24))

    def test_the_loader_s_keys_reach_the_config_through_the_entry(self):
        cfg = Config(active_validators=7, revoke_delay=14, rounds_by_slot=True, fields_from=True, rules_from=True,
                     stall_alert_rounds=1, stall_pause_rounds=2)
        entry = apiref.milestone_entry(cfg)
        self.assertTrue(entry["finality.fieldsFrom"] and entry["finality.rulesFrom"])
        self.assertEqual((entry["finality.stallAlertRounds"], entry["finality.stallPauseRounds"]), (1, 2))
        entries = C.parse_milestones(json.dumps({"milestones": [entry]}))    # the strict loader accepts it
        self.assertEqual(C.finality_parameters(entries)["finality.stallPauseRounds"], 2)
        back = G.config_from_entry(cfg.chain_id, entries[0])
        self.assertEqual((back.fields_from, back.rules_from, back.rounds_by_slot, back.stall_alert_rounds,
                          back.stall_pause_rounds), (True, True, True, 1, 2))

    def test_the_defaults_write_no_key(self):
        entry = apiref.milestone_entry(Config(active_validators=7, revoke_delay=14))
        self.assertFalse([k for k in entry if k.startswith("finality.")])

    def test_the_loader_refuses_the_keys_without_their_switches(self):
        cfg = Config(active_validators=7, revoke_delay=14, rounds_by_slot=True, rules_from=True)
        with self.assertRaises(E.Refusal) as e:
            C.parse_milestones(json.dumps({"milestones": [apiref.milestone_entry(cfg)]}))
        self.assertEqual(e.exception.code, "rules_from_without_fields_from")

    def test_a_stored_config_reads_back(self):
        cfg = Config(active_validators=7, revoke_delay=14, rounds_by_slot=True, fields_from=True, rules_from=True,
                     stall_alert_rounds=1, stall_pause_rounds=2)
        back = apiref.config_from_dict(apiref.config_to_dict(cfg))
        self.assertEqual(apiref.config_to_dict(back), apiref.config_to_dict(cfg))
        self.assertTrue(back.rules_from)
        self.assertNotIn("fields_from", apiref.config_to_dict(Config(active_validators=7, revoke_delay=14)))

    def test_the_model_refuses_a_config_its_loader_would_refuse(self):
        for kw in (dict(fields_from=True), dict(rounds_by_slot=True, rules_from=True),
                   dict(rounds_by_slot=True, fields_from=True, rules_from=True, stall_alert_rounds=5,
                        stall_pause_rounds=5)):
            with self.assertRaises(Refusal, msg=kw):
                Config(active_validators=7, revoke_delay=14, **kw).validate()


def run_chain(n, down, last_slot):
    """Forge a block in every slot from 1 to last_slot whose scheduled producer is not in `down` (a set of
    validator positions). Returns [(block, state before, state after)]."""
    out = []
    order = [v[0] for v in n.vals]
    for slot in range(1, last_slot + 1):
        work = n.state.copy()
        n.m._ensure_round(work, n.state.height + 1, slot)
        who = n.m.scheduled(work, slot)
        if order.index(who) in down:
            continue
        before = n.state
        n.block(slot=slot)
        out.append((n.blocks[-1], before, n.state))
    return out


def reference_record(blocks, seats, members):
    """The finalized height after each block and the stall record, from the reference's tally and the text of
    docs/finality.md section 13, reading the headers only."""
    t = RefTally.anchored(RefParams(seats=seats, reach=3 * seats - 1, round_slots=seats), 1, range(len(members)))
    lar = lah = None
    rows = []
    for blk, _, after in blocks:
        h = blk.header
        before = t.finalized
        t.apply(h.height, members.index(h.producer), h.max_height_previously_forged)
        rows.append((h.height, after.round.number, before, t.finalized, t.expected))
    return rows


class AChainWithTheFieldsLifted(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.n = lift_net(4, rules=False)
        cls.chain = run_chain(cls.n, set(), 30)
        cls.members = sorted(cls.n.state.validators)

    def test_the_headers_carry_the_honest_fields(self):
        last = {}
        n = self.n
        for blk, before, _ in self.chain:
            h = blk.header
            self.assertEqual(h.max_height_previously_forged, last.get(h.producer, 0), h.height)
            last[h.producer] = h.height
            work = before.copy()
            n.m._ensure_round(work, h.height, h.timestamp // n.cfg.block_time)
            self.assertEqual(h.validator_set_hash, F.set_hash(n.cfg, work), h.height)
            self.assertEqual(h.max_height_prevoted, before.fin.tally.expected, h.height)

    def test_the_genesis_block_carries_zero_fields_and_holds_the_anchored_tally(self):
        g = self.n.genesis.header
        self.assertEqual((g.max_height_previously_forged, g.max_height_prevoted, g.validator_set_hash),
                         (0, 0, bytes(32)))

    def test_the_finalized_height_is_the_references(self):
        rows = reference_record(self.chain, 4, self.members)
        for (blk, _, after), (height, rnd, fin_before, fin_after, expected) in zip(self.chain, rows):
            self.assertEqual(after.fin.tally.finalized, fin_after, height)
            self.assertEqual(after.fin.tally.expected, expected, height)
        self.assertGreater(rows[-1][3], 1, "the chain finalized nothing")

    def test_the_ninth_section_is_the_tally_s_and_the_digest_is_the_references_height_digest(self):
        for blk, _, after in self.chain:
            ids = after.fin.account_of
            payload = REF_DIGEST.tally_digest(after.fin.tally, ids)
            hashes = [M.csd2_section_hash(name, p) for name, p in M.csd2_payloads(after)]
            self.assertEqual(len(hashes), 9)
            self.assertEqual(hashes[8], REF_DIGEST.section_hash("finality", payload))
            self.assertEqual(M.csd2(after).height_digest,
                             REF_DIGEST.height_digest(after.height, hashes[:8], payload), after.height)

    def test_the_genesis_state_has_eight_sections_and_every_later_state_nine(self):
        self.assertEqual(len(M.csd2_payloads(self.chain[0][1])), 8)
        self.assertTrue(all(len(M.csd2_payloads(after)) == 9 for _, _, after in self.chain))

    def test_a_chain_without_the_key_has_eight_sections_and_zero_fields(self):
        n = Net(seats=4, cfg=Config(active_validators=4, min_fee=1, revoke_delay=8, rounds_by_slot=True),
                valfund=ONE, allocations={"a": 1000 * ONE})
        n.block(slot=1)
        h = n.blocks[-1].header
        self.assertEqual((h.max_height_previously_forged, h.max_height_prevoted, h.validator_set_hash),
                         (0, 0, bytes(32)))
        self.assertEqual(len(M.csd2_payloads(n.state)), 8)
        self.assertIsNone(n.state.fin)

    def test_a_state_copy_is_independent(self):
        n = lift_net(4, rules=False)
        n.block(slot=1)
        copy = n.state.copy()
        n.block(slot=2)
        self.assertEqual(copy.fin.tally.tip, 2)
        self.assertEqual(n.state.fin.tally.tip, 3)

    def test_replaying_the_blocks_gives_the_same_digest(self):
        fresh = lift_net(4, rules=False)
        state, digest = M.replay(fresh.m, fresh.state, self.n.blocks[1:])
        self.assertEqual(digest.value, self.n.digest.value)
        self.assertEqual(state.fin.tally.finalized, self.n.state.fin.tally.finalized)

    def test_no_stall_record_without_the_enforcement_key(self):
        self.assertIsNone(self.n.state.fin.stall)


class TheStallRuleOnAChain(unittest.TestCase):
    """Four seats (a quorum of three), alert after one round and pause after two. Two validators go down
    after the first two rounds, so no block finalizes; one returns later."""

    @classmethod
    def setUpClass(cls):
        n = lift_net(4)
        cls.n = n
        cls.log = []                       # (height, round, record before, paused before, state after)
        order = [v[0] for v in n.vals]
        cls.order = order
        down_from, back_at = 9, 30         # slots 1-8 are rounds 1 and 2; two validators are absent from slot 9
        for slot in range(1, 52):
            work = n.state.copy()
            n.m._ensure_round(work, n.state.height + 1, slot)
            who = order.index(n.m.scheduled(work, slot))
            if down_from <= slot < back_at and who in (2, 3):
                continue
            if slot >= back_at and who == 3:
                continue                   # one of the two stays away: three of four are live again
            before = n.state
            rnd = n.m.round_of_slot(slot)
            paused = F.paused(n.cfg, work)
            lar = (before.fin.stall.round, before.fin.stall.height)
            n.block(slot=slot)
            cls.log.append((n.state.height, n.state.round.number, lar, paused, n.state))

    def test_the_record_starts_at_the_genesis_block(self):
        n = lift_net(4)
        self.assertEqual((n.state.fin.stall.round, n.state.fin.stall.height), (1, 1))

    def test_the_record_after_every_block_is_the_last_advance_of_the_references_tally(self):
        members = sorted(self.n.state.validators)
        blocks = [(b, None, s) for b, s in zip(self.n.blocks[1:], [row[4] for row in self.log])]
        rows = reference_record(blocks, 4, members)
        lar = (1, 1)
        for (height, rnd, f_before, f_after, _), row in zip(rows, self.log):
            self.assertEqual(row[2], lar, height)             # the record the block was judged with
            if f_after > f_before:
                lar = (rnd, height)
            after = row[4]
            self.assertEqual((after.fin.stall.round, after.fin.stall.height), lar, height)

    def test_a_block_is_paused_when_its_round_is_two_rounds_past_the_last_advance(self):
        for height, rnd, lar, paused, _ in self.log:
            self.assertEqual(paused, REF_STALL.level(REF_STALL.stall_rounds(rnd, lar[0]),
                                                     RefParams(stall_alert_rounds=1, stall_pause_rounds=2)) == "paused",
                             height)

    def test_there_are_paused_blocks_and_free_blocks_and_the_block_that_advances_under_the_pause_is_judged_paused(self):
        flags = [row[3] for row in self.log]
        self.assertIn(True, flags)
        self.assertIn(False, flags)
        advancing = [i for i, row in enumerate(self.log)
                     if row[3] and row[4].fin.tally.finalized > (self.log[i - 1][4].fin.tally.finalized if i else 1)]
        self.assertTrue(advancing, "no block advanced the finalized height under the pause")
        for i in advancing:
            self.assertTrue(self.log[i][3])
            if i + 1 < len(self.log):
                self.assertFalse(self.log[i + 1][3], "the first block after an advance is free of the filter")

    def test_a_transfer_is_refused_with_paused_in_a_paused_block_and_taken_in_a_free_one(self):
        n = self.n
        tested = {True: 0, False: 0}
        replay_net = lift_net(4)
        for (height, rnd, lar, paused, _), blk in zip(self.log, n.blocks[1:]):
            slot = blk.header.timestamp // n.cfg.block_time
            st = replay_net.state
            work = st.copy()
            n.m._ensure_round(work, st.height + 1, slot)
            a = replay_net.vals[0][0]
            t = replay_net.tx(a, TRANSFER, {"asset": ROOT, "lines": [(1, bytes([9]) * 32)]}, state=st)
            trial = work.copy()
            if paused:
                with self.assertRaises(Refusal) as e:
                    n.m.apply_tx(trial, t, st.height + 1, st.genesis_hash)
                self.assertEqual(e.exception.code, "paused", height)
            else:
                n.m.apply_tx(trial, t, st.height + 1, st.genesis_hash)
            tested[paused] += 1
            replay_net.state, _ = n.m.apply_block(st, blk)
        self.assertTrue(all(tested.values()), tested)

    def test_the_kinds_of_the_pause_list_are_taken_in_a_paused_block(self):
        n = self.n
        i = next(i for i, r in enumerate(self.log) if r[3])
        st = self.log[i - 1][4]
        work = st.copy()
        slot = n.blocks[1 + i].header.timestamp // n.cfg.block_time
        n.m._ensure_round(work, st.height + 1, slot)
        self.assertTrue(F.paused(n.cfg, work))
        va = n.vals[0][0]
        upd = n.tx(va, VALIDATOR_UPDATE, {"role": 2, "key": example_key("vcons-pause-new")}, nonce=2,
                   witness=[Entry(0)], state=st)
        n.m.apply_tx(work.copy(), upd, st.height + 1, st.genesis_hash)        # taken under the pause
        resign = n.tx(va, VALIDATOR_RESIGN, {"kind": 0}, nonce=2, witness=[Entry(0)], state=st)
        # four seats of four registered: the resignation is refused by its own rule, not by the pause
        with self.assertRaises(Refusal) as e:
            n.m.apply_tx(work.copy(), resign, st.height + 1, st.genesis_hash)
        self.assertEqual(e.exception.code, "too_few_validators")


    def _judged_at(self, wanted_paused):
        """The state before a block of the chain, with the block's round started (what its transactions are judged over),
        for the first block (not the first of the log) whose pause verdict is `wanted_paused`."""
        i = next(i for i, r in enumerate(self.log) if i and r[3] == wanted_paused)
        st = self.log[i - 1][4]
        work = st.copy()
        slot = self.n.blocks[1 + i].header.timestamp // self.n.cfg.block_time
        self.n.m._ensure_round(work, st.height + 1, slot)
        self.assertEqual(F.paused(self.n.cfg, work), wanted_paused)
        return st, work

    def _refusal(self, work, st, tx):
        with self.assertRaises(Refusal) as e:
            self.n.m.apply_tx(work.copy(), tx, st.height + 1, st.genesis_hash)
        return e.exception.code

    def test_the_pause_is_judged_after_the_witness_and_before_the_rules_of_the_operation(self):
        # a BURN below the minimum, valid in every other way: its own rule is stage 3 too, so it is the pause that decides
        # in a paused block and the rule of the burn in a free one
        n = self.n
        key, a = acct("a")
        for wanted, code in ((True, "paused"), (False, "burn_below_minimum")):
            st, work = self._judged_at(wanted)
            burn = n.tx(a, BURN, {"asset": ROOT, "amount": 1}, state=st)
            self.assertLess(1, n.cfg.burn_minimum)
            self.assertEqual(self._refusal(work, st, burn), code, wanted)

    def test_the_witness_rules_of_stage_2_come_before_the_pause(self):
        # a transfer of nonce 2 from an account that was credited at the genesis and never sent has no authentication
        # record: operations.md 3 refuses it with bad_nonce in stage 2, before the pause of stage 3 is looked at.  It
        # carries the account's own key (a well-formed transaction signed in the normal way).
        n = self.n
        key, a = acct("a")
        self.assertNotIn(a, n.state.validators)
        for wanted in (True, False):
            st, work = self._judged_at(wanted)
            self.assertIsNone(st.accounts[a].auth)
            xfer = n.tx(a, TRANSFER, {"asset": ROOT, "lines": [(1, bytes([9]) * 32)]}, nonce=2,
                        witness=[Entry(0, key)], state=st)
            self.assertEqual(self._refusal(work, st, xfer), "bad_nonce", wanted)


class TheSeatedSetUnderEnforcement(unittest.TestCase):
    """finality.md section 4: on a network that enforces finality the seated set is sequence 0 and changes only
    through the gated set change, which this model does not carry; a round start only ranks the seated set."""

    def seats_after_a_resignation(self, rules):
        n = lift_net(4, rules=rules, alert=4, pause=24)
        funder = acct("a")[1]
        a5 = address_of(example_key("v5-acct"))
        n.keys[a5] = example_key("v5-acct")
        n.block([n.tx(funder, TRANSFER, {"asset": ROOT, "lines": [(ONE // 100, a5)]})], slot=1)
        n.block([n.tx(a5, VALIDATOR_REGISTER, {"name": b"validatorda", "consensus_key": example_key("v5-cons"),
                                               "node_key": example_key("v5-node")})], slot=2)
        self.assertEqual(len(n.state.validators), 5)
        v0 = n.vals[0][0]
        n.block([n.tx(v0, VALIDATOR_RESIGN, {"kind": 0}, nonce=2, witness=[Entry(0)])], slot=3)
        self.assertEqual(n.state.validators[v0].status, 1)
        slot = 4
        while n.state.round.number == 1:
            n.block(slot=slot)
            slot += 1
        return n, v0, a5

    def test_a_resigned_seated_validator_keeps_its_seat_and_nobody_enters(self):
        n, v0, a5 = self.seats_after_a_resignation(True)
        self.assertIn(v0, n.state.round.seated)
        self.assertNotIn(a5, n.state.round.seated)
        self.assertEqual(len(n.state.round.seated), 4)

    def test_without_the_enforcement_key_the_round_start_seats_the_top_of_the_active_validators(self):
        n, v0, a5 = self.seats_after_a_resignation(False)
        self.assertNotIn(v0, n.state.round.seated)
        self.assertIn(a5, n.state.round.seated)


if __name__ == "__main__":
    unittest.main()
