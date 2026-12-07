"""Tests of the distribution part of idref.genesis (DRAFT: not approved for a public network).

Run from tools/idref:   python3 -m unittest discover -s tests -p 'test_genesis_distribution.py'

Every value is synthetic.  The tests are rule tests on plain values and on transactions built by the
model with stand-in witnesses: they carry no real signature and no altered byte.  The rebuild of a whole
block from Rust-signed inputs is the Rust test `idref_rebuilds_the_distribution_genesis_to_the_same_bytes`
(packages/crypto/tests/genesis_distribution.rs).
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from idref import address as A  # noqa: E402
from idref import config as C  # noqa: E402
from idref import genesis as G  # noqa: E402
from idref.enc import Refusal as ConfigRefusal  # noqa: E402
from idref.enc import parse_amount_text  # noqa: E402
from idref import model as M  # noqa: E402
from idref.model import Entry, Refusal, Tx  # noqa: E402

ONE = 10**18
ACCOUNT_POOLS = ("security", "team", "developer", "campaigns", "reserve", "community")


def addr(label):
    return M.address_of(M.example_key("addr-" + label))


def accounts():
    return {p: addr("pool-" + p) for p in ACCOUNT_POOLS}


def conversion(sender_label, threshold=2, members=3, sender=None):
    key = M.example_key(sender_label + "-account")
    keys = [M.example_key("%s-member-%d" % (sender_label, i)) for i in range(members)]
    return Tx(2, 5, 1, sender or M.address_of(key), 0, {"threshold": threshold, "keys": keys},
              witness=[Entry(0, key)])


def validator(i, consensus=None):
    ak = M.example_key("val-%d-account" % i)
    return Tx(1, 2, 1, M.address_of(ak), 0,
              {"name": b"validator%s" % bytes([97 + i // 26, 97 + i % 26]),
               "consensus_key": consensus or M.example_key("val-%d-consensus" % i),
               "node_key": M.example_key("val-%d-node" % i)},
              witness=[Entry(0, ak)])


def world():
    acc = accounts()
    donations = sorted([M.address_of(M.example_key("don-%d-account" % i)) for i in range(2)])
    conv = [conversion("pool-" + p, sender=acc[p]) for p in ACCOUNT_POOLS]
    conv += [conversion("don-%d" % i) for i in range(2)]
    vals = [validator(i) for i in range(53)]
    return acc, donations, conv, vals


FIXTURE = (set(), set())


class PoolsTest(unittest.TestCase):
    def test_the_figures_are_the_seven_pools_of_the_specification(self):
        self.assertEqual([p[0] for p in G.POOLS],
                         ["security", "team", "developer", "participation", "campaigns", "reserve", "community"])
        self.assertEqual(sum(p[2] for p in G.POOLS), 100_000_000)
        self.assertEqual(sum(p[2] for p in G.POOLS) * ONE, 10**26)
        self.assertTrue(G.DRAFT.startswith("DRAFT"))

    def test_nothing_bound_sends_the_whole_participation_pool_to_the_reserve(self):
        acc = accounts()
        lines = G.distribution_issuance(acc, [])
        self.assertEqual(sum(a for _, a in lines), 10**26)
        self.assertEqual(dict(lines)[acc["reserve"]], 20_000_000 * ONE)

    def test_lines_are_charged_to_their_pool(self):
        acc = accounts()
        bound = [("participation", addr("p0"), 1_000_000 * ONE), ("participation", addr("p1"), 2_000_000 * ONE),
                 ("security", addr("h0"), 25_000 * ONE), ("developer", addr("c0"), 10_000 * ONE)]
        out = dict(G.distribution_issuance(acc, bound))
        self.assertEqual(sum(out.values()), 10**26)
        self.assertEqual(out[acc["security"]], (30_000_000 - 25_000) * ONE)
        self.assertEqual(out[acc["developer"]], (15_000_000 - 10_000) * ONE)
        self.assertEqual(out[acc["reserve"]], (10_000_000 + 7_000_000) * ONE)
        self.assertEqual(out[acc["team"]], 20_000_000 * ONE)

    def test_the_refusals_of_the_plan(self):
        acc = accounts()
        cases = [
            ("pool_overdrawn", acc, [("participation", addr("x"), 10_000_001 * ONE)]),
            ("pool_not_chargeable", acc, [("team", addr("x"), ONE)]),
            ("amount_zero", acc, [("security", addr("x"), 0)]),
            ("pool_account_missing", {k: v for k, v in acc.items() if k != "team"}, []),
            ("pool_account_unexpected", dict(acc, participation=addr("q")), []),
            ("pool_account_duplicate", dict(acc, team=acc["security"]), []),
            # More than one defect: the order is unexpected, then duplicate, then missing.
            ("pool_account_duplicate", {k: v for k, v in dict(acc, team=acc["security"]).items()
                                        if k != "community"}, []),
            ("pool_account_unexpected", dict(acc, team=acc["security"], participation=addr("q")), []),
            # Two lines of 2^127 base units each, written as plain digits, sum beyond a u128.
            ("amount_overflow", acc, [("participation", addr("x"), 2**127), ("participation", addr("y"), 2**127)]),
        ]
        for code, plan, lines in cases:
            with self.assertRaises(Refusal, msg=code) as raised:
                G.distribution_issuance(plan, lines)
            self.assertEqual(raised.exception.code, code)


class PolicyTest(unittest.TestCase):
    def check(self, acc, donations, conv, vals, issuance=None, names=(), seats=53, fixture=FIXTURE, exclusion=None):
        issuance = issuance if issuance is not None else G.distribution_issuance(acc, [])
        G.distribution_policy(donations, acc, issuance, seats, conv, list(names), vals, fixture, exclusion)

    def refused(self, code, *args, **kw):
        with self.assertRaises(Refusal, msg=code) as raised:
            self.check(*args, **kw)
        self.assertEqual(raised.exception.code, code)

    def test_a_complete_set_passes(self):
        self.check(*world())

    def test_the_conversions_are_exactly_the_eight_accounts_each_two_of_three(self):
        acc, don, conv, vals = world()
        self.refused("conversion_missing", acc, don, conv[:-1], vals)
        self.refused("conversion_extra", acc, don, conv + [conversion("stranger")], vals)
        self.refused("conversion_duplicate", acc, don, conv + [conv[0]], vals)
        for threshold, members in ((1, 3), (3, 3), (2, 2), (2, 4)):
            wrong = conv[:-1] + [conversion("don-1", threshold, members)]
            self.refused("conversion_threshold", acc, don, wrong, vals)

    def test_the_donation_accounts(self):
        acc, don, conv, vals = world()
        self.refused("distribution_donations", acc, don[:1], conv, vals)
        self.refused("donation_not_distinct", dict(acc, team=don[0]), don, conv, vals)
        paid = G.distribution_issuance(acc, [("security", don[1], ONE)])
        self.refused("donation_allocated", acc, don, conv, vals, issuance=paid)

    def test_a_pool_or_donation_account_does_not_register(self):
        # PROVISIONAL (pool-account-registrations): a name or a validator sent by one of the eight accounts.
        acc, don, conv, vals = world()
        member = [M.example_key("pool-team-member-%d" % i) for i in range(3)]
        named = Tx(4, 0, 2, acc["team"], 0, {"name": b"treasuryname"}, witness=[Entry(0, member[0]), Entry(2, member[2])])
        self.refused("protocol_account_registration", acc, don, conv, vals, names=[named])
        registered = Tx(1, 2, 2, don[0], 0, {"name": b"treasuryone", "consensus_key": M.example_key("extra-c"),
                                            "node_key": M.example_key("extra-n")},
                        witness=[Entry(0, member[0]), Entry(2, member[2])])
        self.refused("protocol_account_registration", acc, don, conv, vals + [registered])

    def test_the_seat_count(self):
        acc, don, conv, vals = world()
        self.refused("distribution_validators", acc, don, conv, vals, seats=3)

    def test_a_key_of_the_public_development_seed_fixture(self):
        acc, don, conv, vals = world()
        banned = G.devnet_key_sets()
        self.assertEqual(len(banned[0]), 3 + 53 * 3)
        ids = {M.key_id(M.example_key("val-7-consensus"))}
        # The same check with a fixture set that holds one of the keys (or addresses) in use.
        self.refused("devnet_fixture_key", acc, don, conv, vals, fixture=(ids, set()))
        self.refused("devnet_fixture_key", acc, don, conv, vals, fixture=(set(), {M.address_of(M.example_key("val-9-account"))}))

    def test_an_allocation_to_the_address_of_any_fixture_key_is_refused(self):
        # The fixture holds 162 keys (3 accounts, and an account, a consensus and a node key for each of
        # 53 validators): the address of every one of them is banned, whatever its role.
        import json
        acc, don, conv, vals = world()
        banned = G.devnet_key_sets()
        self.assertEqual((len(banned[0]), len(banned[1])), (162, 162))
        with open(os.path.join(HERE, "..", "..", "..", G.DEVNET_KEYS_FILE)) as f:
            fixture = json.load(f)
        for role in ("consensusKey", "nodeKey"):
            address = M.address_of(bytes.fromhex(fixture["validators"][0][role]))
            paid = G.distribution_issuance(acc, [("participation", address, ONE)])
            self.refused("devnet_fixture_key", acc, don, conv, vals, issuance=paid, fixture=banned)

    def test_a_validator_key_that_is_an_account_key(self):
        acc, don, conv, vals = world()
        own = vals[:3] + [validator(3, consensus=M.example_key("val-3-account"))] + vals[4:]
        self.refused("key_equals_account_key", acc, don, conv, own)
        paid = G.distribution_issuance(acc, [("participation", M.address_of(M.example_key("val-4-node")), ONE)])
        self.refused("key_equals_account_key", acc, don, conv, vals, issuance=paid)

    def test_the_exclusion_list(self):
        acc, don, conv, vals = world()
        key = M.example_key("val-5-consensus")
        self.refused("excluded_key", acc, don, conv, vals, exclusion={"keyIds": [M.key_id(key).hex()], "addresses": []})
        self.refused("excluded_key", acc, don, conv, vals, exclusion={"keyIds": [], "addresses": [acc["team"].hex()]})
        self.check(acc, don, conv, vals, exclusion={"keyIds": [M.key_id(M.example_key("nobody")).hex()], "addresses": []})


class ConvertedKeyTest(unittest.TestCase):
    """A conversion removes the account's key from the key index (operations.md, section 6), so a
    later request of the same block may name that key; the rows the conversion does not touch stay."""

    @staticmethod
    def conversion(key, members):
        return Tx(2, 5, 1, M.address_of(key), 0, {"threshold": 2, "keys": members}, witness=[Entry(0, key)])

    @staticmethod
    def validator(label, consensus=None, node=None):
        key = M.example_key(label + "-account")
        return Tx(1, 2, 1, M.address_of(key), 0,
                  {"name": b"validator" + label.encode("ascii"), "consensus_key": consensus or M.example_key(label + "-consensus"),
                   "node_key": node or M.example_key(label + "-node")}, witness=[Entry(0, key)])

    @staticmethod
    def build(conversions, validators):
        """The genesis of the block, with the groups in ascending order of sender."""
        by_sender = lambda txs: sorted(txs, key=lambda t: t.sender)
        issuance = [(M.address_of(M.example_key("holder")), 10**26)]
        signed = [M.encode_t(t, None) for t in by_sender(conversions) + by_sender(validators)]
        inputs = G.GenesisInputs(27668, "rehearsal", 0, b"\x01" * 32, len(validators), issuance, signed, {}, False)
        return G.rebuild(inputs, M.Config(chain_id=27668, active_validators=len(validators)))

    def accounts(self):
        """Two account keys, the first of which sorts before the second, and three member keys of the first."""
        keys = sorted((M.example_key(label + "-account") for label in ("a", "b")), key=M.address_of)
        return keys[0], keys[1], [M.example_key("first-member-%d" % i) for i in range(3)]

    def refused(self, code, conversions, validators):
        with self.assertRaises(Refusal, msg=code) as raised:
            self.build(conversions, validators)
        self.assertEqual(raised.exception.code, code)

    def test_a_member_may_be_the_key_of_an_account_converted_before_it(self):
        first_key, second_key, members = self.accounts()
        first = self.conversion(first_key, members)
        second = self.conversion(second_key, [first_key] + [M.example_key("second-member-%d" % i) for i in range(2)])
        self.build([first, second], [self.validator("va")])

    def test_a_key_converted_away_may_be_a_consensus_key_or_a_node_key(self):
        first_key, _, members = self.accounts()
        first = self.conversion(first_key, members)
        self.build([first], [self.validator("va", consensus=first_key)])
        self.build([first], [self.validator("va", node=first_key)])

    def test_a_member_key_and_a_held_account_key_stay_in_use(self):
        first_key, _, members = self.accounts()
        first = self.conversion(first_key, members)
        self.refused("key_in_use", [first], [self.validator("va", consensus=members[0])])
        self.refused("key_in_use", [first], [self.validator("va", node=members[0])])
        # The account key of a validator that is not converted, named by the validator after it.
        keys = sorted((M.example_key(label + "-account") for label in ("va", "vb")), key=M.address_of)
        later = "va" if M.example_key("va-account") == keys[1] else "vb"
        earlier = "vb" if later == "va" else "va"
        self.refused("key_in_use", [first], [self.validator(earlier), self.validator(later, consensus=keys[0])])

    def test_a_key_converted_away_and_named_again_as_a_member_stays_in_use_as_a_validator_key(self):
        first_key, second_key, members = self.accounts()
        first = self.conversion(first_key, members)
        second = self.conversion(second_key, [first_key] + [M.example_key("second-member-%d" % i) for i in range(2)])
        self.build([first, second], [self.validator("va")])
        self.refused("key_in_use", [first, second], [self.validator("va", consensus=first_key)])
        self.refused("key_in_use", [first, second], [self.validator("va", node=first_key)])

    def test_two_accounts_naming_each_others_keys_convert_and_their_keys_stay_in_use(self):
        first_key, second_key, members = self.accounts()
        # the first names the second's key before the second has been introduced
        first = self.conversion(first_key, [second_key] + members[1:])
        second = self.conversion(second_key, [first_key] + [M.example_key("second-member-%d" % i) for i in range(2)])
        self.build([first, second], [self.validator("va")])
        for held in (first_key, second_key):
            self.refused("key_in_use", [first, second], [self.validator("va", consensus=held)])
            self.refused("key_in_use", [first, second], [self.validator("va", node=held)])


class PoolVotesTest(unittest.TestCase):
    """Votes of the pool accounts at the snapshot (votes.md sections 2 to 4; the Community pool of
    5,000,000 ROOT is not above floor(S x 500 / 10,000) and counts, every larger pool counts nothing).

    The state is the one the reference rebuilds from the distribution genesis; the votes are ordinary
    VOTE requests of the six pool accounts (two members of three) with the model's stand-in witnesses,
    applied by the model's blocks.  No real key, signature or altered byte.

    The Team pool is taken as it is in the genesis block: 20,000,000 liquid ROOT, so it carries no
    weight.  The team lock is not part of the genesis block; once the time-locked transfer type has
    placed 18,000,000 ROOT in the lock, 2,000,000 liquid ROOT stay in the Team account, under the
    threshold, and its vote counts.  The Team entry of BIG changes then and is to be rewritten."""

    CAN = ("community",)
    # "team" is a genesis balance here (see the class text); it leaves this list with the team lock.
    BIG = ("security", "team", "developer", "campaigns", "reserve")

    @classmethod
    def setUpClass(cls):
        # The pool accounts carry the address of their own account key (the conversion carries that key).
        acc = {p: M.address_of(M.example_key("pool-%s-account" % p)) for p in ACCOUNT_POOLS}
        _, donations, _, vals = world()
        conv = [conversion("pool-" + p) for p in ACCOUNT_POOLS] + [conversion("don-%d" % i) for i in range(2)]
        cls.acc = acc
        cls.donations = donations
        bundle = {
            "chainId": 27668, "networkName": "rehearsal", "epoch": 0, "nonce": "01" * 32,
            "donations": [d.hex() for d in donations],
            "pools": {k: v.hex() for k, v in acc.items()},
            "lines": [],
            "conversions": [M.encode_t(t, None).hex() for t in conv],
            "names": [],
            "validators": [M.encode_t(t, None).hex() for t in vals],
        }
        cls.genesis = G.rebuild_distribution(bundle, FIXTURE)
        cls.cfg = M.Config(chain_id=27668, active_validators=53, revoke_delay=106,
                           donations=[(d, 500) for d in donations])
        cls.model = M.ChainModel(cls.cfg)

    def fresh(self):
        return self.genesis.state.copy()

    def picks(self, st, first, count=20):
        """The names of `count` validators, in ascending order of name, taken in ascending order of address."""
        ranked = sorted(st.validators)
        return sorted(st.validators[a].name for a in ranked[first:first + count])

    def vote(self, st, pool, names):
        a = self.acc[pool]
        t = Tx(2, 2, st.accounts[a].nonce + 1, a, 0, {"entries": [(n, 500) for n in names]},
               witness=[Entry(0), Entry(1)])
        t.fee = self.model.fee_floor(t, st.height + 1)
        return t

    def by_name(self, st, weights):
        return {st.validators[a].name: w for a, w in weights.items()}

    def test_the_genesis_holds_the_pools_and_the_community_pool_is_exactly_at_the_threshold(self):
        st = self.fresh()
        self.assertEqual(st.accounts[self.acc["community"]].root(), 5_000_000 * ONE)
        self.assertEqual(st.accounts[self.acc["security"]].root(), 30_000_000 * ONE)
        self.assertEqual(M.supply_now(st), 10**26)
        threshold = M.mul_div(M.supply_now(st), 500, 10_000)
        self.assertEqual(threshold, 5_000_000 * ONE)
        for pool in self.BIG:
            self.assertGreaterEqual(st.accounts[self.acc[pool]].root(), 10_000_000 * ONE)

    def test_the_community_vote_counts_and_a_larger_pool_changes_nothing(self):
        st = self.fresh()
        names = self.picks(st, 0)
        self.assertEqual(self.model.vote_weights(st), {})
        st.accounts[self.acc["community"]].vote = [(n, 500) for n in names]
        weights = self.by_name(st, self.model.vote_weights(st))
        self.assertEqual(sorted(weights), names)
        # exactly at the threshold: the whole pool is shared, 5% of 5,000,000 ROOT to each of the twenty
        self.assertEqual(sum(weights.values()), 5_000_000 * ONE)
        self.assertEqual(set(weights.values()), {250_000 * ONE})
        before = self.model.vote_weights(st)
        for pool in self.BIG:
            st.accounts[self.acc[pool]].vote = [(n, 500) for n in names]
            self.assertEqual(self.model.vote_weights(st), before, pool)

    def test_one_unit_above_the_threshold_counts_nothing(self):
        st = self.fresh()
        names = self.picks(st, 0)
        community = st.accounts[self.acc["community"]]
        community.vote = [(n, 500) for n in names]
        # one more base unit issued to the pool: S = 10^26 + 1, floor(S x 500 / 10,000) is unchanged
        community.balances[M.ROOT] += 1
        st.supply[M.ROOT]["issued"] += 1
        st.supply[M.ROOT]["hosted"] += 1
        self.assertEqual(M.mul_div(M.supply_now(st), 500, 10_000), 5_000_000 * ONE)
        self.assertEqual(self.model.vote_weights(st), {})

    def test_the_votes_of_the_pools_in_a_block_rank_the_validators_of_the_community_vote_first(self):
        st = self.fresh()
        m = self.model
        by_address = sorted(st.validators)
        community_names = self.picks(st, 33)  # the twenty validators with the highest addresses
        other_names = self.picks(st, 0)
        # without a vote the round-2 ranking is by address: the community's picks are not among the first twenty
        control = st.copy()
        m.start_round(control, 2)
        self.assertEqual(control.round.seated[:20], by_address[:20])
        txs = [self.vote(st, "community", community_names)] + [self.vote(st, p, other_names) for p in self.BIG]
        timestamp = lambda s: s.last_timestamp + self.cfg.block_time  # noqa: E731
        blk = m.forge_block(st, txs, timestamp(st))
        st, _ = m.apply_block(st, blk)
        while st.height < 53:
            st, _ = m.apply_block(st, m.forge_block(st, [], timestamp(st)))
        self.assertEqual(st.round.number, 2)
        paid = st.accounts[self.acc["community"]].root()
        self.assertEqual(5_000_000 * ONE - paid, txs[0].fee)
        # the supply has grown by the rewards, the threshold with it; the pool is still not above it
        self.assertLessEqual(paid, M.mul_div(M.supply_now(st), 500, 10_000))
        weights = self.by_name(st, m.vote_weights(st))
        self.assertEqual(sorted(weights), community_names)
        self.assertEqual(sum(weights.values()), paid)
        by_weight = sorted(st.validators, key=lambda a: (-m.vote_weights(st).get(a, 0), a))
        self.assertEqual(st.round.seated, by_weight[:53])
        self.assertEqual(sorted(st.validators[a].name for a in st.round.seated[:20]), community_names)
        # the votes of the larger pools are recorded and carry no weight
        for pool in self.BIG:
            self.assertEqual([n for n, _ in st.accounts[self.acc[pool]].vote], other_names)


class InputsTest(unittest.TestCase):
    """Plain-value rules of the reader of the published inputs."""

    def test_an_address_is_64_digits_or_the_text_of_the_network(self):
        raw = addr("reader")
        self.assertEqual(G._address_input(raw.hex(), "tice"), raw)
        self.assertEqual(G._address_input(A.address_text(raw, "tice"), "tice"), raw)
        with self.assertRaises(Refusal) as raised:
            G._address_input(A.address_text(raw, "ice"), "tice")
        self.assertEqual(raised.exception.code, "bad_input")

    def test_an_amount_is_plain_digits(self):
        self.assertEqual(parse_amount_text("1000"), 1000)
        for text in ("+5", " 5", "5_0", "05", "", "-1", "5.0"):
            with self.assertRaises(ConfigRefusal, msg=repr(text)):
                parse_amount_text(text)


class ConfigFromEntryTest(unittest.TestCase):
    """The reference reads the whole milestone entry of height 1, not three of its values."""

    @staticmethod
    def complete(**changes):
        """An entry that sets every key a genesis needs (plain values; the reference reads only some)."""
        entry = {"height": 1, "block.headerVersions": [1], "transaction.formats": [1], "activeValidators": 53,
                 "blockTime": 8, "reward.tiers": [[1, 2_000_000_000]], "reward.secondary": 0,
                 "feeBasisPoints": 100, "dynamicFees.minFee": 25_000_000_000_000, "dynamicFees.witnessAllowance": 2,
                 "dynamicFees.addonBytes": {}, "burn.minimumAmount": 1_000_000_000_000, "validator.revokeDelay": 106,
                 "vote": {"minEntries": 1, "maxEntries": 53, "maxBasisPointsPerValidator": 500,
                          "maxContentBytes": 64},
                 "voteWeight.supplyThresholdBasisPoints": 100, "names.listVersion": 1,
                 "block.maxTransactions": 150, "block.maxPayload": 6_000_000, "block.maxTransactionBytes": 32768,
                 "multisig.maxKeys": 5}
        entry.update(changes)
        return entry

    def test_the_values_of_the_entry_replace_the_defaults(self):
        entry = self.complete(**{"multisig.maxKeys": 2, "blockTime": 5, "dynamicFees.minFee": 40_000_000_000_000,
                                 "block.maxTransactionBytes": 40_000,
                                 "vote": {"minEntries": 1, "maxEntries": 9, "maxBasisPointsPerValidator": 700,
                                          "maxContentBytes": 64},
                                 "dynamicFees.addonBytes": {"transfer": 90, "assetCreate": 7},
                                 "donations": [[bytes([1] * 32).hex(), 500]]})
        cfg = G.config_from_entry(27668, entry)
        self.assertEqual((cfg.multisig_max_keys, cfg.block_time, cfg.min_fee, cfg.max_tx_bytes),
                         (2, 5, 40_000_000_000_000, 40_000))
        self.assertEqual((cfg.vote_min_entries, cfg.vote_max_entries, cfg.vote_max_bp, cfg.vote_max_content),
                         (1, 9, 700, 64))
        self.assertEqual(cfg.addon_bytes[M.TRANSFER], 90)
        self.assertEqual(cfg.addon_bytes[M.VALIDATOR_REGISTER], M.DEFAULT_ADDON_BYTES[M.VALIDATOR_REGISTER])
        self.assertEqual(cfg.donations, [(bytes([1] * 32), 500)])
        self.assertEqual(cfg.revoke_delay, 106)
        self.assertTrue(cfg.banned_roots)

    def test_an_entry_without_a_key_a_genesis_needs_is_missing_key(self):
        for key in C.REQUIRED_AT_START:
            entry = self.complete()
            del entry[key]
            with self.assertRaises(Refusal, msg=key) as raised:
                G.config_from_entry(27668, entry)
            self.assertEqual((raised.exception.code, raised.exception.detail), ("missing_key", key))

    def test_the_first_missing_key_of_the_table_is_named(self):
        entry = self.complete()
        del entry["multisig.maxKeys"], entry["blockTime"], entry["names.listVersion"]
        with self.assertRaises(Refusal) as raised:
            G.config_from_entry(27668, entry)
        self.assertEqual((raised.exception.code, raised.exception.detail), ("missing_key", "blockTime"))

    def test_donations_are_not_required(self):
        self.assertEqual(G.config_from_entry(27668, self.complete()).multisig_max_keys, 5)

    def test_what_the_model_does_not_carry_is_refused(self):
        for entry, code in ((self.complete(**{"names.listVersion": 2}), "unknown_version"),
                            (self.complete(**{"names.listVersion": 65535}), "unknown_version"),
                            (self.complete(**{"names.listVersion": 0}), "bad_input"),
                            (self.complete(**{"names.listVersion": 65536}), "bad_input"),
                            (self.complete(**{"seedbed.assets": True}), "bad_input")):
            with self.assertRaises(Refusal, msg=repr(entry)) as raised:
                G.config_from_entry(27668, entry)
            self.assertEqual(raised.exception.code, code, repr(entry))


if __name__ == "__main__":
    unittest.main()
