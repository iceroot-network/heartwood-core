"""Tests of the finality rules in the rules model on chains with and without the finality keys of the first
milestone entry (`finality.fieldsFrom`, `finality.rulesFrom`; docs/finality.md sections 5, 6 and 13,
docs/spec/blocks.md row 5a, docs/spec/operations.md stage 3, docs/spec/state.md "The finality section").

Run from tools/idref:   python3 -m unittest discover -s tests -p 'test_finality_header_rules.py'

The expected values come from the finality reference (tools/finality-ref) and are computed there from the
headers alone: its tally for the expected prevoted height, `validity.latest_own_on_chain` for the previous
forged height, `recovery.set_hash` for the set hash, `validity.header_validity` for the verdict of row 5a,
`statedigest` for the ninth section and `rulesrecord` for the tenth section and the ten-section digest. The
companion file test_finality_lift.py holds the stall record after every block, the transfer refused with `paused`
and the advancing block judged under the pause; test_finality_rules.py holds the tenth section. Every block
here is one the model forges; every transaction is a legal one signed in the model's normal way; a rule's
refusal is read on plain values or on a legal transaction judged against a state.
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
FIN_REF = os.path.normpath(os.path.join(HERE, "..", "..", "finality-ref"))
sys.path.insert(0, FIN_REF)

from finality_ref import params as REF_PARAMS  # noqa: E402
from finality_ref import recovery as REF_RECOVERY  # noqa: E402
from finality_ref import rulesrecord as REF_RULES  # noqa: E402
from finality_ref import stall as REF_STALL  # noqa: E402
from finality_ref import statedigest as REF_DIGEST  # noqa: E402
from finality_ref import validity as REF_VALIDITY  # noqa: E402
from finality_ref.tally import Tally as RefTally  # noqa: E402
from idref import finality as F, model as M  # noqa: E402
from idref.model import (  # noqa: E402
    BURN, KEY_ROTATE, MULTISIG_REGISTER, NAME_CLAIM, NAME_REGISTER, ROOT, SECOND_KEY_REGISTER, SHARE_DECLARE,
    TRANSFER, VALIDATOR_REGISTER, VALIDATOR_RESIGN, VALIDATOR_UPDATE, VOTE, Config, Entry, Refusal, example_key,
)
from test_finality_lift import lift_net  # noqa: E402
from test_model import Net, ONE, acct, vname  # noqa: E402

SEATS = 4


def outage(slot):
    """The positions of the genesis validators that miss their slots: none in rounds 1 and 2 (slots 1 to 8), two
    of four from slot 9 (no quorum, so nothing finalizes), one of them back from slot 30."""
    if slot < 9:
        return set()
    return {2, 3} if slot < 30 else {3}


def forge_through(n, last_slot, down=outage, txs_for=None):
    """Forge a block in every slot from 1 to `last_slot` whose scheduled producer is not down. `txs_for(n, slot)`
    gives the block's transactions. Returns [(block, state before, state after)]."""
    out = []
    order = [v[0] for v in n.vals]
    for slot in range(1, last_slot + 1):
        work = n.state.copy()
        n.m._ensure_round(work, n.state.height + 1, slot)
        if order.index(n.m.scheduled(work, slot)) in down(slot):
            continue
        before = n.state
        n.block(list(txs_for(n, slot)) if txs_for else [], slot=slot)
        out.append((n.blocks[-1], before, n.state))
    return out


def a_long_outage(slot):
    """Two of four genesis validators miss every slot from slot 9 on: nothing finalizes after the first rounds."""
    return set() if slot < 9 else {2, 3}


def stalled_rounds(chain):
    """The most rounds that passed between two blocks with the same finalized height."""
    first = {}
    most = 0
    for _, _, after in chain:
        f = after.fin.tally.finalized
        first.setdefault(f, after.round.number)
        most = max(most, after.round.number - first[f])
    return most


def a_transfer(n, slot):
    """One legal transfer of one unit from the funded account `a`."""
    return [n.tx(acct("a")[1], TRANSFER, {"asset": ROOT, "lines": [(1, bytes([slot % 251 + 1]) * 32)]})]


class AChainWithoutTheKeys(unittest.TestCase):
    def test_a_chain_without_the_keys_is_unchanged(self):
        # a chain by slot with no finality key: through an outage of more rounds than any pause threshold every block
        # takes its transfer, the headers carry zero fields, the state keeps no finality part and has eight sections,
        # and replaying the blocks gives the same digest
        cfg = Config(active_validators=SEATS, min_fee=1, revoke_delay=2 * SEATS, rounds_by_slot=True)
        n = Net(seats=SEATS, cfg=cfg, valfund=ONE, allocations={"a": 1000 * ONE})
        chain = forge_through(n, 4 * 30, down=a_long_outage, txs_for=a_transfer)
        self.assertGreater(n.state.round.number, 2 + 24, "the outage is shorter than the default pause threshold")
        for blk, _, after in chain:
            h = blk.header
            self.assertEqual(len(blk.txs), 1, h.height)
            self.assertEqual((h.max_height_previously_forged, h.max_height_prevoted, h.validator_set_hash),
                             (0, 0, bytes(32)), h.height)
            self.assertIsNone(after.fin, h.height)
            self.assertEqual(len(M.csd2_payloads(after)), 8, h.height)
        fresh = Net(seats=SEATS, cfg=Config(active_validators=SEATS, min_fee=1, revoke_delay=2 * SEATS,
                                            rounds_by_slot=True), valfund=ONE, allocations={"a": 1000 * ONE})
        state, digest = M.replay(fresh.m, fresh.state, n.blocks[1:])
        self.assertEqual(digest.value, n.digest.value)

    def test_a_chain_with_the_fields_and_without_the_enforcement_key_never_pauses(self):
        # finality.fieldsFrom alone: the tally runs and the ninth section is written, but there is no stall record and
        # no block is paused however long nothing finalizes
        n = lift_net(SEATS, rules=False)
        chain = forge_through(n, 4 * 30, down=a_long_outage, txs_for=a_transfer)
        self.assertGreater(stalled_rounds(chain), 24, "nothing stalled longer than the default pause threshold")
        for blk, _, after in chain:
            self.assertEqual(len(blk.txs), 1, blk.header.height)
            self.assertIsNone(after.fin.stall, blk.header.height)
            self.assertEqual(len(M.csd2_payloads(after)), 9, blk.header.height)


class TheHeadersOfAnEnforcedChain(unittest.TestCase):
    """Four seats, alert 1 and pause 2, with the outage above: rule 3 has a latest block within the reach for most
    headers, and the expected prevoted height stays where it was while nothing is prevoted."""

    @classmethod
    def setUpClass(cls):
        cls.n = lift_net(SEATS)
        cls.chain = forge_through(cls.n, 60)
        cls.members = sorted(cls.n.state.validators)
        cls.cons = {v[0]: M.key_id(v[3]) for v in cls.n.vals}

    def test_the_header_fields_are_the_honest_values(self):
        n = self.n
        params = REF_PARAMS.scaled(SEATS)
        tally = RefTally.anchored(params, 1, range(SEATS))
        seats = [(a, self.cons[a]) for a in self.members]
        expected_set_hash = REF_VALIDITY.header_set_hash(n.cfg.chain_id, n.state.genesis_hash, REF_VALIDITY.ENFORCED,
                                                         0, seats)
        self.assertEqual(expected_set_hash, REF_RECOVERY.set_hash(n.cfg.chain_id, n.state.genesis_hash, 0, seats))
        on_chain = []                      # (height, producer id) of the blocks above the genesis block
        within_reach = sticky = 0
        for blk, _, _ in self.chain:
            h = blk.header
            pid = self.members.index(h.producer)
            latest = REF_VALIDITY.latest_own_on_chain(on_chain, pid)
            self.assertEqual(h.max_height_previously_forged, latest, h.height)
            self.assertEqual(h.max_height_prevoted, tally.expected, h.height)
            self.assertEqual(h.validator_set_hash, expected_set_hash, h.height)
            verdict = REF_VALIDITY.header_validity(
                phase=REF_VALIDITY.ENFORCED, height=h.height, mhpf=h.max_height_previously_forged,
                mhp=h.max_height_prevoted, set_hash=h.validator_set_hash, expected_mhp=tally.expected,
                chain_latest_own=latest, expected_set_hash=expected_set_hash, reach=params.reach)
            self.assertEqual(verdict, {"invalid": [], "counted_only": []}, h.height)
            within_reach += latest > 0 and latest >= h.height - params.reach
            before = tally.expected
            tally.apply(h.height, pid, h.max_height_previously_forged)
            sticky += tally.expected == before
            on_chain.append((h.height, pid))
        self.assertGreater(within_reach, len(self.chain) // 2, "rule 3 was hardly ever in play")
        self.assertGreater(sticky, 0, "the expected prevoted height never stood still")
        self.assertEqual(tally.finalized, n.state.fin.tally.finalized)

    def test_the_ninth_section_enters_the_digest_from_the_lift(self):
        genesis_state = self.chain[0][1]
        self.assertEqual(genesis_state.height, 1)
        self.assertEqual(len(M.csd2_payloads(genesis_state)), 8)
        for blk, _, after in self.chain:
            payloads = M.csd2_payloads(after)
            # the ninth section from the lift, and on this chain, which enforces finality, the tenth (finality-rules)
            self.assertEqual([name for name, _ in payloads][8:], ["finality", "finality-rules"], after.height)
            payload = REF_DIGEST.tally_digest(after.fin.tally, after.fin.account_of)
            self.assertEqual(payloads[8][1], payload, after.height)
            rules = REF_RULES.rules_payload(F.rules_state(after.fin))
            self.assertEqual(payloads[9][1], rules, after.height)
            hashes = [M.csd2_section_hash(name, p) for name, p in payloads]
            self.assertEqual(M.csd2(after).height_digest,
                             REF_RULES.height_digest_rules(after.height, hashes[:8], payload, rules), after.height)
        self.assertEqual(self.chain[0][0].header.height, 2, "the lift is the first block above the genesis block")


class HeaderRuleAgainstTheReference(unittest.TestCase):
    CODES = {1: "previous_forged_height_not_below_height", 4: "set_hash_mismatch",
             2: "max_height_prevoted_unexpected", 3: "previous_forged_height_below_latest"}
    ORDER = (1, 4, 2, 3)                   # blocks.md row 5a

    def test_the_verdict_of_row_5a_is_the_references_on_plain_values(self):
        ours, other = b"\x01" * 32, b"\x02" * 32
        cases = refused = 0
        for enforced in (True, False):
            phase = REF_VALIDITY.ENFORCED if enforced else REF_VALIDITY.SHADOW
            for height in range(2, 12):
                for mhpf in range(0, 13):
                    for latest in range(0, height):
                        for reach in (2, 5, 158):
                            for mhp, expected in ((5, 5), (4, 5), (0, 0), (6, 5)):
                                for given in (ours, other):
                                    got = F.header_rule(enforced=enforced, height=height, mhpf=mhpf, mhp=mhp,
                                                        set_hash=given, expected_mhp=expected, latest_own=latest,
                                                        reach=reach, expected_set_hash=ours)
                                    ref = REF_VALIDITY.header_validity(
                                        phase=phase, height=height, mhpf=mhpf, mhp=mhp, set_hash=given,
                                        expected_mhp=expected, chain_latest_own=latest, expected_set_hash=ours,
                                        reach=reach)["invalid"]
                                    first = next((self.CODES[r] for r in self.ORDER if r in ref), None)
                                    self.assertEqual(got, first, (enforced, height, mhpf, latest, reach, mhp,
                                                                  expected, given == ours))
                                    cases += 1
                                    refused += first is not None
        self.assertGreater(refused, 0)
        self.assertGreater(cases - refused, 0)


class ThePauseList(unittest.TestCase):
    """Four seats and six registered validators (two spares that never take a seat: the seated set is kept under
    finality.rulesFrom), one of the spares resigned in round 1; alert 1, pause 2, and the outage above. Each
    transaction is judged against a copy of the state of a free block and of a paused block of the same chain."""

    @classmethod
    def setUpClass(cls):
        # one vote entry is enough here (the count rule of a vote is not what is judged; six validators could not
        # fill the twenty entries of the default)
        n = lift_net(SEATS, vote_min_entries=1, vote_max_bp=10000)
        cls.n = n
        funder = acct("a")[1]
        cls.spare = [M.address_of(example_key("spare-%d" % i)) for i in range(2)]
        for i, a in enumerate(cls.spare):
            n.keys[a] = example_key("spare-%d" % i)
        cls.users = {}
        for label in ("transfer", "burn", "vote", "rotate", "second", "multi", "name", "holder", "claimer", "late"):
            key, a = acct("pause-" + label)
            n.keys[a] = key
            cls.users[label] = a
        lines = sorted([(ONE, a) for a in cls.spare] + [(ONE, a) for a in cls.users.values()], key=lambda x: x[1])
        n.block([n.tx(funder, TRANSFER, {"asset": ROOT, "lines": lines})], slot=1)
        n.block([n.tx(a, VALIDATOR_REGISTER, {"name": b"validatorsp%c" % (97 + i),
                                              "consensus_key": example_key("spare-cons-%d" % i),
                                              "node_key": example_key("spare-node-%d" % i)})
                 for i, a in enumerate(cls.spare)]
                + [n.tx(cls.users["holder"], NAME_REGISTER, {"name": b"heldname"})], slot=2)
        n.block([n.tx(cls.spare[1], VALIDATOR_RESIGN, {"kind": 0})], slot=3)
        cls.states = []                    # (state after the parent, state with the block's round started, paused)
        order = [v[0] for v in n.vals]
        for slot in range(4, 70):
            work = n.state.copy()
            n.m._ensure_round(work, n.state.height + 1, slot)
            if order.index(n.m.scheduled(work, slot)) in outage(slot):
                continue
            cls.states.append((n.state, work, F.paused(n.cfg, work)))
            n.block(slot=slot)
        cls.resigned_at = n.state.validators[cls.spare[1]].resigned_at
        cls.free = [s for s in cls.states if not s[2]][-1]          # after the finalized height moves again
        cls.paused = next(s for s in cls.states if s[2] and cls.revocable(s))

    @classmethod
    def revocable(cls, judged):
        """Whether the revoke delay of the resigned spare has passed for a block over `judged`."""
        return judged[0].height - cls.resigned_at >= cls.n.cfg.revoke_delay

    def taken_or_code(self, judged, make):
        st, work, _ = judged
        tx = make(st)
        try:
            self.n.m.apply_tx(work.copy(), tx, st.height + 1, st.genesis_hash)
        except Refusal as e:
            return e.code
        return None

    def list_kinds(self):
        n, users, spare = self.n, self.users, self.spare
        return {
            "validator_registration": lambda st: n.tx(
                users["late"], VALIDATOR_REGISTER, {"name": b"validatorlt", "consensus_key": example_key("late-cons"),
                                                    "node_key": example_key("late-node")}, state=st),
            "validator_resignation (temporary)": lambda st: n.tx(spare[0], VALIDATOR_RESIGN, {"kind": 0}, state=st),
            "validator_resignation (permanent)": lambda st: n.tx(spare[0], VALIDATOR_RESIGN, {"kind": 1}, state=st),
            "validator_resignation_revoke": lambda st: n.tx(spare[1], VALIDATOR_RESIGN, {"kind": 2}, state=st),
            "validator_update": lambda st: n.tx(spare[0], VALIDATOR_UPDATE,
                                                {"role": 2, "key": example_key("spare-cons-new")}, state=st),
        }

    def off_list_kinds(self):
        n, u = self.n, self.users
        return {
            "transfer": lambda st: n.tx(u["transfer"], TRANSFER, {"asset": ROOT, "lines": [(1, bytes([7]) * 32)]},
                                        state=st),
            "burn": lambda st: n.tx(u["burn"], BURN, {"asset": ROOT, "amount": n.cfg.burn_minimum}, state=st),
            "vote": lambda st: n.tx(u["vote"], VOTE, {"entries": [(vname(0), 10000)]}, state=st),
            "key_rotate": lambda st: n.tx(u["rotate"], KEY_ROTATE, {"target": 0, "key": example_key("rotate-new")},
                                          state=st),
            "second_key_register": lambda st: n.tx(u["second"], SECOND_KEY_REGISTER,
                                                   {"key": example_key("second-new")}, state=st),
            "multisig_register": lambda st: n.tx(u["multi"], MULTISIG_REGISTER,
                                                 {"threshold": 1, "keys": [example_key("multi-1"),
                                                                           example_key("multi-2")]}, state=st),
            "name_register": lambda st: n.tx(u["name"], NAME_REGISTER, {"name": b"pausename"}, state=st),
            "name_claim": lambda st: n.tx(u["claimer"], NAME_CLAIM, {
                "name": b"heldname", "holder": u["holder"], "holder_nonce": st.accounts[u["holder"]].nonce,
                "expiry": 10**6, "authorization": [Entry(0)]}, state=st),
            "share_declare": lambda st: n.tx(self.spare[0], SHARE_DECLARE,
                                             {"share_bp": 1000, "days": 7, "payout": bytes([0xC3]) * 32}, state=st),
        }

    def test_the_two_judged_states(self):
        self.assertFalse(self.free[2])
        self.assertTrue(self.paused[2])
        self.assertEqual(self.paused[1].validators[self.spare[1]].status, 1)
        self.assertNotIn(self.spare[0], self.paused[1].round.seated)

    def test_the_pause_admits_the_kinds_of_the_list(self):
        for name, make in self.list_kinds().items():
            self.assertIsNone(self.taken_or_code(self.free, make), name)
            self.assertIsNone(self.taken_or_code(self.paused, make), name)

    def test_every_other_kind_of_the_model_is_refused_with_paused_and_taken_in_a_free_block(self):
        for name, make in self.off_list_kinds().items():
            self.assertIsNone(self.taken_or_code(self.free, make), name)
            self.assertEqual(self.taken_or_code(self.paused, make), "paused", name)

    def test_a_revoke_inside_its_delay_is_refused_by_its_own_rule_and_not_by_the_pause(self):
        n = self.n
        early = [s for s in self.states if not self.revocable(s)]
        self.assertTrue(early)
        for judged in (early[0], next((s for s in early if s[2]), early[-1])):
            code = self.taken_or_code(judged, lambda st: n.tx(self.spare[1], VALIDATOR_RESIGN, {"kind": 2}, state=st))
            self.assertEqual(code, "revoke_too_early", judged[2])

    def test_the_model_s_kinds_and_the_three_it_has_no_operation_for_make_the_references_list(self):
        names = {F.pause_kind(make(self.free[0])) for make in self.list_kinds().values()}
        self.assertEqual(names, {"validator_registration", "validator_resignation", "validator_resignation_revoke",
                                 "validator_update"})
        self.assertEqual(names | {"evidence", "htlc_claim", "htlc_refund"}, set(REF_STALL.PAUSE_ALLOWED))
        self.assertTrue(all(F.pause_kind(make(self.free[0])) is None for make in self.off_list_kinds().values()))


if __name__ == "__main__":
    unittest.main()
