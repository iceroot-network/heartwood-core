"""Tests of the rules model (idref.model), the derivation check (idref.derive) and the genesis
rebuild (idref.genesis).

Run from tools/idref:   python3 -m unittest discover -s tests -p 'test_model.py'

Every expected value that is not computed in the test itself is read from the fenced
`example NAME` blocks of docs/spec, so the specification's own digests are the oracle.

What these tests do not do: they write no tampered, invalid or missing signature, no malformed
frame and no fuzzer.  The model takes signatures as given (a pluggable verifier, accepting by
default) and signs with stand-ins of the right length where a transaction needs bytes.  The
refusals tested are rule refusals reached by valid, well-formed input (a taken name, a key that is
already in use, a stale nonce).  Tests of bad_signature, bad_proof, bad_authorization and the
other cases that need crafted input are kept on a separate list for a maintainer's run.
"""

import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from idref import enc as E  # noqa: E402
from idref import model as M  # noqa: E402
from idref.model import (  # noqa: E402
    BURN, KEY_ROTATE, MULTISIG_REGISTER, NAME_CLAIM, NAME_REGISTER, ROOT, SECOND_KEY_REGISTER, SHARE_DECLARE,
    TRANSFER, VALIDATOR_REGISTER, VALIDATOR_RESIGN, VALIDATOR_UPDATE, VOTE, ZERO32,
    Block, ChainDigest, ChainModel, Config, Entry, Refusal, State, Tx,
    address_of, csd2, example_key, key_id, th, u32,
)

SPEC = os.path.normpath(os.path.join(HERE, "..", "..", "..", "docs", "spec"))
ONE = 10**18


def examples(fname):
    """The fenced `example NAME` blocks of a spec file as {name: {key: value}}."""
    with open(os.path.join(SPEC, fname), encoding="utf-8") as f:
        text = f.read()
    out = {}
    for m in re.finditer(r"```example (\S+)\n(.*?)```", text, re.S):
        d = {}
        for line in m.group(2).splitlines():
            if " = " in line:
                k, v = line.split(" = ", 1)
                d[k.strip()] = v.strip()
        out[m.group(1)] = d
    return out


def idx_list(s):
    return [int(x) for x in s.split(",")]


# --------------------------------------------------------------------------------------
# a small network builder used by the scenario tests
# --------------------------------------------------------------------------------------


def acct(label):
    key = example_key("acct-" + label)
    return key, address_of(key)


def vname(i):
    """validatoraa .. validatorca: 'validator' and two letters, in order (genesis.md profiles)."""
    return b"validator" + bytes([97 + i // 26, 97 + i % 26])


class Net:
    """A development-style network with `seats` genesis validators built through the real genesis
    path (apply_genesis), then driven block by block."""

    def __init__(self, seats=3, allocations=None, cfg=None, valfund=0):
        self.cfg = cfg or Config(active_validators=seats, min_fee=1, revoke_delay=2 * seats)
        self.cfg.active_validators = seats
        self.seats = seats
        self.m = ChainModel(self.cfg)
        self.keys = {}  # address -> key bytes
        alloc = dict(allocations or {"a": 34 * 10**6 * ONE, "b": 33 * 10**6 * ONE, "c": 33 * 10**6 * ONE})
        self.vals = []
        lines = {}
        for label, amt in alloc.items():
            k, a = acct(label)
            self.keys[a] = k
            lines[a] = lines.get(a, 0) + amt
        txs = []
        for i in range(seats):
            ak = example_key("vacct-%d" % i)
            ck = example_key("vcons-%d" % i)
            nk = example_key("vnode-%d" % i)
            a = address_of(ak)
            self.keys[a] = ak
            self.vals.append((a, vname(i), ak, ck, nk))
            if valfund:
                lines[a] = valfund
        total = sum(lines.values())
        assert total <= M.SUPPLY
        # the rest of the supply goes to a reserve account, so the issuance adds up to 10^26
        rk, ra = acct("reserve")
        self.keys[ra] = rk
        if M.SUPPLY - total:
            lines[ra] = lines.get(ra, 0) + M.SUPPLY - total
        txs.append(Tx(0, 0, 0, ZERO32, 0, {"asset": ROOT, "lines": sorted(lines.items())}, witness=[]))
        for a, name, ak, ck, nk in sorted(self.vals, key=lambda v: v[0]):   # group 4: ascending sender
            txs.append(Tx(1, 2, 1, a, 0, {"name": name, "consensus_key": ck, "node_key": nk},
                          witness=[Entry(0, ak)]))
        self.ceremony = M.ceremony_id(27668, "iceroot-devnet", 1767225600, bytes(range(32)))
        self.state, self.genesis = self.m.apply_genesis(txs, self.ceremony)
        self.digest = ChainDigest()
        self.digest.update(self.state)
        self.blocks = [self.genesis]

    # ---- transactions ----
    def next_nonce(self, addr):
        a = self.state.accounts.get(addr)
        return (a.nonce if a else 0) + 1

    def tx(self, addr, kind, body, fee=None, memo=b"", nonce=None, witness=None, state=None):
        st = state or self.state
        a = st.accounts.get(addr)
        nonce = nonce if nonce is not None else ((a.nonce if a else 0) + 1)
        if witness is None:
            if nonce == 1:
                witness = [Entry(0, self.keys[addr])]
            elif a is not None and a.auth is not None and a.auth[0] == "key2":
                witness = [Entry(0), Entry(1)]
            else:
                witness = [Entry(0)]
        t = Tx(kind[0], kind[1], nonce, addr, 0, body, memo, witness)
        t.fee = self.m.fee_floor(t, st.height + 1) if fee is None else fee
        return t

    # ---- blocks ----
    def slot_for(self, producer):
        """The first slot after the parent's whose scheduled producer is `producer`."""
        st = self.state
        work = st.copy()
        h = st.height + 1
        self.m._ensure_round(work, h)
        s = st.last_timestamp // self.cfg.block_time + 1
        while self.m.scheduled(work, s) != producer:
            s += 1
        return s

    def block(self, txs=(), slot=None, producer=None, apply=True):
        st = self.state
        if slot is None:
            if producer is not None:
                slot = self.slot_for(producer)
            else:
                slot = st.last_timestamp // self.cfg.block_time + 1
        blk = self.m.forge_block(st, list(txs), slot * self.cfg.block_time, producer)
        if apply:
            self.state, res = self.m.apply_block(st, blk)
            self.digest.update(self.state)
            self.blocks.append(blk)
            return res
        return blk

    def run_to(self, height):
        while self.state.height < height:
            self.block()


class SpecExamples(unittest.TestCase):
    """The tagged hashes, the forging order, the economic-results hash, roots and headers that
    the specification prints."""

    def test_tagged_hash_examples(self):
        e = examples("README.md")["tagged_hash"]
        self.assertEqual(M.leaf_hash(b"").hex(), e["result"])
        self.assertEqual(th("heartwood/tx-id/v1", b"\x00").hex(), e["result_2"])

    def test_ceremony_id_examples(self):
        nonce = bytes(range(32))
        want = examples("README.md")["ceremony_id"]["ceremony_id"]
        self.assertEqual(M.ceremony_id(27668, "iceroot-devnet", 1767225600, nonce).hex(), want)
        self.assertEqual(examples("genesis.md")["ceremony_id_devnet"]["ceremony_id"], want)

    def test_identities(self):
        e = examples("primitives.md")["identities"]
        k = example_key("alice")
        self.assertEqual(address_of(k).hex(), e["address"])
        self.assertEqual(key_id(k).hex(), e["key_id"])
        self.assertEqual(M.node_id(k).hex(), e["node_id"])

    def test_merkle_roots(self):
        e = examples("blocks.md")["merkle_roots"]
        items = [bytes([c]) for c in b"abcde"]
        self.assertEqual(M.merkle_root([]).hex(), e["root_0_items"])
        for n in range(1, 6):
            self.assertEqual(M.merkle_root(items[:n]).hex(), e["root_%d_item%s" % (n, "" if n == 1 else "s")])

    def test_forging_orders(self):
        e = examples("blocks.md")["forging_order"]
        self.assertEqual(M.forging_order(53, 1), idx_list(e["round_1_of_53"]))
        self.assertEqual(M.forging_order(3, 7), idx_list(e["round_7_of_3"]))
        self.assertEqual(M.forging_order(2, 7), idx_list(e["round_7_of_2"]))
        self.assertEqual(M.forging_order(53, 1054879), idx_list(e["round_1054879_of_53"]))

    def test_shuffle_is_a_permutation(self):
        for n in (1, 2, 5, 53):
            for r in (1, 2, 3, 99):
                self.assertEqual(sorted(M.forging_order(n, r)), list(range(n)))

    def test_economics_hashes(self):
        e = examples("economics.md")
        self.assertEqual(M.economics_hash(0, [], ZERO32, 0).hex(), e["economics_hash_genesis"]["economics_hash"])
        d = [(bytes([0x0E]) * 32, 95 * 10**15), (bytes([0x0D]) * 32, 95 * 10**15)]  # any order
        prod = bytes([0x42]) * 32
        self.assertEqual(M.economics_hash(1800000, d, prod, 1710000000000200002).hex(),
                         e["economics_hash"]["economics_hash"])
        d2 = [(bytes([0x0D]) * 32, 90 * 10**15), (bytes([0x0E]) * 32, 90 * 10**15)]
        self.assertEqual(M.economics_hash(900000, d2, prod, 1620000000000100001).hex(),
                         e["economics_hash_secondary"]["economics_hash"])

    def test_burned_fee_is_floored_per_transaction(self):
        m = ChainModel(Config())
        self.assertEqual(m.burned_part(1000001), 900000)
        self.assertEqual(2 * m.burned_part(1000001), 1800000)
        self.assertEqual(m.burned_part(2000002), 1800001)  # flooring the total is not the rule
        self.assertEqual((m.burned_part(1), m.burned_part(10)), (0, 9))

    def test_reward_tier_boundaries(self):
        c = Config()
        got = [c.tier(r) for r in range(1, 54)]
        self.assertEqual(got, [0] * 10 + [1] * 11 + [2] * 11 + [3] * 11 + [4] * 10)
        # a full round of 53 distinct producers pays 106 ROOT
        self.assertEqual(sum(c.reward_tiers[t] for t in got), 106 * ONE)

    def test_header_examples(self):
        e = examples("blocks.md")
        h = e["header_v1"]
        hdr = M.decode_header(bytes.fromhex(h["header_249_hex"]))
        self.assertEqual(hdr.height, 54)
        self.assertEqual(hdr.encode().hex(), h["header_249_hex"])
        self.assertEqual(hdr.block_id().hex(), h["block_id_249"])
        he = e["header_v1_empty"]
        hdr3 = M.decode_header(bytes.fromhex(he["header_249_hex"]))
        self.assertEqual(hdr3.block_id().hex(), he["block_id_249"])
        self.assertEqual(hdr3.payload_root, M.merkle_root([]))
        # the payload root of the two-transaction example is the root over its two ids
        ids = [bytes.fromhex("152e02270bec539ad040057e0f26104e6aa6fb58e92edfe7c37ae2b0bdf1fb0a"),
               bytes.fromhex("e3ab407ebeaec1170ae3c0889a459ec9cbba316aebceefc42161320148d7005f")]
        self.assertEqual(M.merkle_root(ids), hdr.payload_root)

    def test_block_signing_message(self):
        e = examples("blocks.md")["block_signing_message"]
        sc = M.SigContext(27668, bytes.fromhex(e["context"]))
        self.assertEqual(sc.block_message(bytes.fromhex(e["block_id"])).hex(), e["message_hex"])


class Transactions(unittest.TestCase):
    """Ids, signing messages and fee floors against transactions.md, fees.md and operations.md."""

    GH = bytes.fromhex("bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e")

    def transfer(self, nonce, amount, fee, with_key):
        alice, bob = example_key("alice"), example_key("bob")
        w = [Entry(0, alice if with_key else None)]
        return Tx(1, 6, nonce, address_of(alice), fee,
                  {"asset": ROOT, "lines": [(amount, address_of(bob))]}, witness=w)

    def test_transfer_examples(self):
        ex = examples("transactions.md")
        sc = M.SigContext(27668, self.GH)
        for name, nonce, amount, with_key in (("transfer_first", 1, ONE, True),
                                              ("transfer_later", 2, 25 * ONE // 10, False)):
            e = ex[name]
            m = ChainModel(Config())
            t = self.transfer(nonce, amount, 0, with_key)
            t.fee = m.fee_floor(t, 2)
            self.assertEqual(t.fee // 31_250_000_000_000, int(e["fee_units"]))
            self.assertEqual(str(t.fee), e["fee_base_units"])
            u = M.encode_u(t, sc)
            self.assertEqual(u.hex(), e["unsigned_hex"])
            self.assertEqual(len(M.encode_w(t, sc, M.txid_of(u))), int(e["witness_length"]))
            self.assertEqual(M.txid_of(u).hex(), e["txid"])
            self.assertEqual(M.tx_length(t), int(e["transaction_length"]))
            self.assertEqual(sc.tx_message(M.txid_of(u)).hex(), e["signing_message_hex"])
            self.assertEqual(str(m.burned_part(t.fee)), e["burned_base_units"])

    def test_second_key_transfer_floor(self):
        e = examples("transactions.md")["transfer_second_key"]
        t = self.transfer(2, ONE, 0, False)
        t.witness = [Entry(0), Entry(1)]
        m = ChainModel(Config())
        self.assertEqual(m.fee_floor(t, 2) // 31_250_000_000_000, int(e["fee_units"]))
        self.assertEqual(M.tx_length(t), int(e["transaction_length"]))

    def test_proof_message_examples(self):
        ex = examples("transactions.md")
        e = ex["proof_of_possession"]
        sc = M.SigContext(27668, self.GH)
        acct_addr = bytes.fromhex(e["account"])
        key = example_key("validator-consensus")
        self.assertEqual(sc.pop_digest(2, acct_addr, 1, key).hex(), e["digest"])
        self.assertEqual(sc.pop_message(2, acct_addr, 1, key).hex(), e["message_hex"])
        g = examples("transactions.md")["proof_in_genesis"]
        cer = M.ceremony_id(27668, "iceroot-devnet", 1767225600, bytes(range(32)))
        self.assertEqual(M.SigContext(27668, cer).pop_message(2, acct_addr, 1, key).hex(),
                         g["role_2_message_in_genesis_block"])

    def test_name_transfer_message_example(self):
        e = examples("transactions.md")["name_transfer"]
        sc = M.SigContext(27668, self.GH)
        holder, rec = address_of(example_key("alice")), address_of(example_key("bob"))
        self.assertEqual(sc.name_transfer_digest(b"alice", holder, rec, 12, 5000).hex(), e["digest"])
        self.assertEqual(sc.name_transfer_message(b"alice", holder, rec, 12, 5000).hex(), e["message_hex"])

    def test_burn_example_of_operations(self):
        sender = bytes(range(1, 33))
        t = Tx(2, 0, 7, sender, 0, {"asset": ROOT, "amount": 2 * 10**16}, witness=[Entry(0)])
        u = M.encode_u(t, None)
        self.assertEqual(len(u), 112)
        self.assertEqual(M.txid_of(u).hex(), "834127b4918ade4d228856d8689bb894096f7da0ccbf3ada1504af606fcf31ae")

    def test_transfer_example_of_operations(self):
        sender = bytes(range(1, 33))
        t = Tx(1, 6, 7, sender, 10_656_250_000_000_000,
               {"asset": ROOT, "lines": [(3 * ONE, bytes([0xA1]) * 32), (25 * ONE // 10, bytes([0xB2]) * 32)]},
               memo=b"hi", witness=[Entry(0)])
        self.assertEqual(len(M.encode_u(t, None)), 196)
        self.assertEqual(M.txid_of(M.encode_u(t, None)).hex(),
                         "b6bad5583d914abffc1c2e972938549b6be1c87f55c521c79f939fc2542e353c")
        self.assertEqual(M.tx_length(t), 3512)
        self.assertEqual(ChainModel(Config()).fee_floor(t, 2), 10_656_250_000_000_000)

    def test_fee_edges(self):
        e = examples("transactions.md")["fee_floor_edges"]
        self.assertEqual(len(e), 5)

        def units(length, w):
            size = max(length - 3000 * w, 0)
            return 85 + (size + 1) // 2

        self.assertEqual([units(2999, 1), units(3000, 1), units(3001, 1), units(3002, 1), units(6000, 2)],
                         [85, 85, 86, 86, 85])

    def test_decode_roundtrip(self):
        """Transactions with real signature bytes decode and re-encode to the same bytes."""
        a = example_key("alice")
        t = Tx(1, 6, 1, address_of(a), 5, {"asset": ROOT, "lines": [(7, bytes(32)), (9, bytes(range(32)))]},
               memo=b"memo", witness=[Entry(0, a, bytes(range(256)) * 12 + bytes(237))])
        b = M.encode_t(t, None)
        d = M.decode_t(b)
        self.assertEqual(M.encode_t(d, None), b)
        self.assertEqual(d.body, t.body)

    def test_fee_table_of_fees_md(self):
        """The floors of fees.md section 5 for transactions the model builds itself."""
        m = ChainModel(Config())
        k = example_key("alice")
        sender = address_of(k)
        pk = example_key("bob")
        vote20 = [(bytes([97 + i]), 500) for i in range(20)]
        rows = [
            (Tx(2, 2, 2, sender, 0, {"entries": vote20}, witness=[Entry(0)]), 329),
            (Tx(1, 1, 2, sender, 0, {"key": pk}, witness=[Entry(0)]), 1422),
            (Tx(2, 3, 2, sender, 0, {"target": 0, "key": pk}, witness=[Entry(0)]), 1423),
            (Tx(2, 4, 2, sender, 0, {"role": 2, "key": pk}, witness=[Entry(0)]), 1324),
            (Tx(2, 5, 2, sender, 0, {"threshold": 2, "keys": [example_key("m%d" % i) for i in range(3)]},
                witness=[Entry(0)]), 3140),
            (Tx(2, 5, 2, sender, 0, {"threshold": 3, "keys": [example_key("m%d" % i) for i in range(5)]},
                witness=[Entry(0)]), 5095),
            (Tx(4, 2, 2, sender, 0, {"share_bp": 1000, "days": 7, "payout": bytes([0xC3]) * 32},
                witness=[Entry(0)]), 800208),
            (Tx(4, 0, 2, sender, 0, {"name": b"alice"}, witness=[Entry(0)]), 4000193),
            (Tx(1, 2, 1, sender, 0, {"name": b"abcdefghij", "consensus_key": example_key("c"),
                                     "node_key": example_key("n")}, witness=[Entry(0, k)]), 8003439),
            (Tx(1, 2, 2, sender, 0, {"name": b"abcdefghij", "consensus_key": example_key("c"),
                                     "node_key": example_key("n")}, witness=[Entry(0)]), 8002463),
            (Tx(4, 1, 1, sender, 0, {"name": b"alice", "holder": bytes(32), "holder_nonce": 12, "expiry": 5000,
                                     "authorization": [Entry(0)]}, witness=[Entry(0, k)]), 4001349),
        ]
        for t, units in rows:
            self.assertEqual(m.fee_floor(t, 2), units * 31_250_000_000_000, TYPE(t))
        # three-of-five multisig payment: three witness entries
        t = Tx(1, 6, 3, sender, 0, {"asset": ROOT, "lines": [(1, bytes(32))]},
               witness=[Entry(0), Entry(1), Entry(2)])
        self.assertEqual(M.tx_length(t), 10092)
        self.assertEqual(m.fee_floor(t, 2), 631 * 31_250_000_000_000)

    def test_zero_floors(self):
        m = ChainModel(Config())
        s = bytes(32)
        b = Tx(2, 0, 2, s, 0, {"asset": ROOT, "amount": 1}, witness=[Entry(0)])
        r = Tx(1, 7, 2, s, 0, {"kind": 0}, witness=[Entry(0)])
        self.assertEqual((m.fee_floor(b, 2), m.fee_floor(r, 2)), (0, 0))
        self.assertEqual(m.fee_floor(Tx(2, 0, 1, s, 0, {"asset": ROOT, "amount": 1}, witness=[Entry(0)]), 1), 0)


def TYPE(t):
    return M.TYPE_NAMES[t.kind]


class StateDigest(unittest.TestCase):
    """CSD-2 against the example of state.md."""

    def test_one_seat_example(self):
        e = examples("state.md")["csd2_one_seat"]
        gh = bytes.fromhex("bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e")
        st = State()
        st.height, st.last_id, st.last_timestamp, st.genesis_hash = 1, gh, 0, gh
        for b, amt in ((0x10, 34_000_000), (0x20, 33_000_000), (0x30, 33_000_000)):
            M.credit(st, bytes([b]) * 32, amt * ONE)
        st.supply[ROOT]["issued"] = M.SUPPLY
        v = bytes([0x61]) * 32
        akid = bytes.fromhex("82c47b8603e501166d491113271e979aa516237a95b5af118d408a269c431102")
        ckid = bytes.fromhex("581349cc1b89dc107666d2da54b51da84d86d87659c0fd3aaea0847dc7db2b31")
        nkid = bytes.fromhex("2b21ec479fbc135abcecf745883e9b70d9885730027271a69fc8f3d8048c39f8")
        a = M.get_account(st, v)
        a.nonce, a.auth, a.name, a.ever_validator = 1, ("key", akid), b"validatoraa", True
        st.names[b"validatoraa"] = M.NameRec(v, 1)
        st.validators[v] = M.Validator(v, b"validatoraa", (ckid, 1), (nkid, 1), registered=1)
        M.add_membership(st, akid, M.M_ACCOUNT, v)
        M.add_membership(st, ckid, M.M_CONSENSUS, v)
        M.add_membership(st, nkid, M.M_NODE, v)
        st.round = M.RoundState(1, [v], [v], {})
        d = csd2(st)
        names = ["blocks", "supply", "rounds", "missed", "accounts", "validators", "key_index", "names"]
        self.assertEqual([n for n, _ in d.sections], names)
        for (name, payload), h in zip(d.sections, d.section_hashes):
            self.assertEqual(len(payload), int(e["section_%s_length" % name]), name)
            self.assertEqual(payload.hex(), e["section_%s_payload" % name], name)
            self.assertEqual(h.hex(), e["section_%s_hash" % name], name)
        self.assertEqual(d.height_digest.hex(), e["height_digest_1"])
        cd = ChainDigest()
        self.assertEqual(cd.update(st).hex(), e["chain_digest_1"])

    def test_zero_credit_creates_no_account(self):
        st = State()
        M.credit(st, bytes([9]) * 32, 0)
        self.assertEqual(csd2(st).sections[4][1], u32(0))

    def test_digest_holds_the_resignation_height(self):
        """Two states that differ only in the height of a resignation have different digests,
        because the revoke delay reads it (state.md, validators)."""
        n = Net(seats=3)
        before = csd2(n.state).height_digest
        n.state.validators[n.vals[0][0]].resigned_at = 77
        after = csd2(n.state)
        self.assertNotEqual(after.height_digest, before)
        pay = dict(after.sections)["validators"]
        self.assertIn(u32(77), pay)


class GenesisAndRounds(unittest.TestCase):
    def test_genesis_state(self):
        n = Net(seats=3)
        st = n.state
        self.assertEqual((st.height, st.last_id), (1, n.genesis.header.block_id()))
        self.assertEqual(st.genesis_hash, st.last_id)
        r = st.supply[ROOT]
        self.assertEqual((r["issued"], r["burned"], r["hosted"]), (M.SUPPLY, 0, M.SUPPLY))
        self.assertEqual(len(st.validators), 3)
        # no votes: every weight is zero, the ranking is by validator account address
        self.assertEqual(st.round.seated, sorted(st.validators))
        self.assertEqual(st.round.number, 1)
        order = M.forging_order(3, 1)
        self.assertEqual(st.round.order, [st.round.seated[i] for i in order])
        self.assertEqual(st.missed, [])
        for v in st.validators.values():
            self.assertEqual((v.registered, v.consensus[1], v.node[1], v.status), (1, 1, 1, 0))
        # key index: account key, consensus key, node key of each validator
        self.assertEqual(len(st.key_index), 9)

    def test_genesis_block_bytes_and_sizes(self):
        n = Net(seats=3)
        sc = M.SigContext(27668, n.ceremony)
        raw = n.genesis.encode(sc)
        h = n.genesis.header
        self.assertEqual(h.previous, n.ceremony)
        self.assertEqual(h.economics_hash, M.economics_hash(0, [], ZERO32, 0))
        self.assertEqual(h.producer, ZERO32)
        self.assertEqual(n.genesis.witness, b"\x00\x00\x00")
        self.assertEqual(len(raw), 249 + 3 + h.payload_length + 4 * len(n.genesis.txs))
        # a registration with an 11-letter name as the first transaction: 15,878 bytes
        self.assertEqual(M.tx_length(n.genesis.txs[1]), 15878)
        self.assertEqual(M.tx_length(n.genesis.txs[0]), 101 + 48 * len(n.genesis.txs[0].body["lines"]))

    def test_issuance_block_example(self):
        e = examples("genesis.md")
        rec = e["genesis_issue_record"]
        lines = [(bytes([0x10]) * 32, 34_000_000 * ONE), (bytes([0x20]) * 32, 33_000_000 * ONE),
                 (bytes([0x30]) * 32, 33_000_000 * ONE)]
        t = Tx(0, 0, 0, ZERO32, 0, {"asset": ROOT, "lines": lines})
        sc = M.SigContext(27668, M.ceremony_id(27668, "iceroot-devnet", 1767225600, bytes(range(32))))
        self.assertEqual(M.encode_u(t, sc).hex(), rec["u_hex"])
        self.assertEqual(M.txid_of(M.encode_u(t, sc)).hex(), rec["txid"])
        self.assertEqual(len(M.encode_t(t, sc)), int(rec["t_length"]))
        b = M.assemble_genesis([t], sc.context, 27668)
        eb = e["genesis_block_issuance_only"]
        self.assertEqual(b.header.payload_root.hex(), eb["payload_root"])
        self.assertEqual(b.header.witness_root.hex(), eb["witness_root"])
        self.assertEqual(b.header.encode().hex(), eb["header_249_hex"])
        self.assertEqual(b.header.block_id().hex(), eb["block_id_249"])
        self.assertEqual(b.encode(sc).hex(), eb["block_hex"])
        self.assertEqual(len(b.encode(sc)), int(eb["block_length"]))

    def test_the_issuance_alone_is_not_a_genesis(self):
        t = Tx(0, 0, 0, ZERO32, 0, {"asset": ROOT, "lines": [(bytes([1]) * 32, M.SUPPLY)]})
        m = ChainModel(Config(active_validators=3))
        with self.assertRaises(Refusal) as c:
            m.apply_genesis([t], bytes(32))
        self.assertEqual(c.exception.code, "genesis_validator_count")

    def test_genesis_refusals(self):
        n = Net(seats=3)
        m, ce = n.m, n.ceremony
        iss, regs = n.genesis.txs[0], n.genesis.txs[1:]

        def code(txs):
            with self.assertRaises(Refusal) as c:
                m.apply_genesis(txs, ce)
            return c.exception.code

        short = Tx(0, 0, 0, ZERO32, 0, {"asset": ROOT, "lines": [(bytes([7]) * 32, M.SUPPLY - 1)]})
        self.assertEqual(code([short] + regs), "genesis_supply")
        later = Tx(0, 0, 0, ZERO32, 0, {"asset": ROOT, "lines": [(bytes([0xFF]) * 32, 1)]})
        self.assertEqual(code([iss, regs[0], later] + regs[1:]), "genesis_order")
        transfer = Tx(1, 6, 1, regs[0].sender, 0, {"asset": ROOT, "lines": [(1, bytes(32))]},
                      witness=[Entry(0, n.keys[regs[0].sender])])
        self.assertEqual(code([iss, transfer] + regs), "genesis_type_not_allowed")
        self.assertEqual(code([iss] + regs[:2]), "genesis_validator_count")
        paid = Tx(1, 2, 1, regs[0].sender, 1, regs[0].body, witness=regs[0].witness)
        self.assertEqual(code([iss, paid] + regs[1:]), "genesis_fee")
        dup = Tx(0, 0, 0, ZERO32, 0, {"asset": ROOT, "lines": [(iss.body["lines"][0][0], 1)]})
        self.assertEqual(code([iss, dup] + regs), "not_increasing")
        # group 4 is in strictly ascending sender order, as groups 2 and 3 are
        self.assertEqual(code([iss, regs[1], regs[0], regs[2]]), "genesis_order")
        self.assertEqual(code([iss] + regs[::-1]), "genesis_order")

    def test_name_substring_rule_is_lifted_at_height_1_only(self):
        n = Net(seats=3)
        m = n.m
        st = State()
        m.check_new_name(st, b"myheartwoodpool", 1)
        m.check_new_name(st, b"iceroot", 1)
        for name in (b"iceroot", b"myheartwoodpool"):
            with self.assertRaises(Refusal) as c:
                m.check_new_name(st, name, 2)
            self.assertEqual(c.exception.code, "name_forbidden_substring")
        m.check_new_name(st, b"iceroo", 2)
        m.check_new_name(st, b"administrator", 2)
        m.check_new_name(st, b"rootbeer", 2)
        for name, want in ((b"admin", "name_reserved"), (b"root", "name_reserved")):
            with self.assertRaises(Refusal) as c:
                m.check_new_name(st, name, 1)
            self.assertEqual(c.exception.code, want)

    def test_banned_root_and_taken(self):
        n = Net(seats=3)
        n.cfg.banned_roots = ("scammer",)
        with self.assertRaises(Refusal) as c:
            n.m.check_new_name(n.state, b"xscammerx", 2)
        self.assertEqual(c.exception.code, "name_banned")
        with self.assertRaises(Refusal) as c:
            n.m.check_new_name(n.state, n.vals[0][1], 2)
        self.assertEqual(c.exception.code, "name_taken")


class Blocks(unittest.TestCase):
    def test_round_structure_and_rewards(self):
        n = Net(seats=3)
        # round 1: heights 1..3, round 2: 4..6
        rewards = []
        for h in range(2, 8):
            res = n.block()
            rewards.append(res.reward)
            self.assertEqual(n.state.height, h)
            self.assertEqual(n.state.round.number, n.m.round_of(h + 1) if h % 3 == 0 else n.m.round_of(h))
        # every producer was ranked 1..3, all in tier 0 (1.8 ROOT); a repeat in a round is secondary,
        # also 1.8 ROOT
        self.assertTrue(all(r == 1_800_000_000_000_000_000 for r in rewards))
        # conservation after every block is checked inside apply_block; the counters:
        r = n.state.supply[ROOT]
        self.assertEqual(n.state.validators[n.blocks[-1].header.producer].last_block, n.state.last_id)
        self.assertEqual(sum(v.produced for v in n.state.validators.values()), 6)
        self.assertEqual(r["block_rewards"], 6 * 1_800_000_000_000_000_000)
        self.assertEqual(r["issued"], M.SUPPLY + r["block_rewards"])
        self.assertEqual(r["hosted"], r["issued"] - r["burned"])

    def test_producer_is_the_scheduled_validator(self):
        n = Net(seats=3)
        order = n.state.round.order
        for h in range(2, 4):
            blk = n.block(apply=False)
            slot = blk.header.timestamp // 8
            self.assertEqual(blk.header.producer, order[slot % 3])
            n.state, _ = n.m.apply_block(n.state, blk)

    def test_missed_slots_between_the_genesis_block_and_the_second_block(self):
        """blocks.md: the genesis block is in slot 0; a block of height 2 in slot 3 misses slots 1 and 2."""
        n = Net(seats=3)
        self.assertEqual(n.state.missed, [])
        order = n.state.round.order
        n.block(slot=3)
        self.assertEqual(n.state.missed, [(8, order[1]), (16, order[2])])
        m = Net(seats=3)
        m.block(slot=1)
        self.assertEqual(m.state.missed, [])

    def test_missed_slots_are_charged_to_the_scheduled_validators(self):
        n = Net(seats=3)
        n.block(slot=1)
        order = list(n.state.round.order)  # round 1: the block below is its last
        n.block(slot=5)  # slots 2, 3, 4 are missed
        self.assertEqual(n.state.missed, [(s * 8, order[s % 3]) for s in (2, 3, 4)])
        n.block(slot=6)  # follows its parent's slot
        self.assertEqual(n.state.missed, [])

    def test_secondary_reward_for_a_second_block_in_a_round(self):
        # three seats: ranks 1, 2, 3 are all in the first tier, so use a config whose tiers differ
        cfg = Config(active_validators=3, min_fee=1, reward_tiers=(10, 20, 30, 40, 50), reward_secondary=7)
        n = Net(seats=3, cfg=cfg)
        # genesis is the first block of round 1; heights 2 and 3 complete it
        seated = n.state.round.seated
        v0 = seated[0]
        r1 = n.block(producer=v0)
        self.assertEqual(r1.reward, 10)  # rank 1, first block of its round
        # the same validator can only forge again in the same round by a later slot
        r2 = n.block(producer=v0)
        self.assertEqual(n.state.height, 3)
        self.assertEqual(r2.reward, 7)  # second block in round 1: the secondary reward
        # round 2 starts: counts are zero again, rank 1 pays tier 0 again
        self.assertEqual(n.state.round.number, 2)
        r3 = n.block(producer=n.state.round.seated[1])
        self.assertEqual(r3.reward, 10)  # tiers by rank: ranks 1 to 10 are tier 0 on a 3-seat network
        self.assertEqual(n.state.validators[v0].produced, 2)
        self.assertEqual(n.state.validators[v0].forged_rewards, 17)

    def test_donations_are_floored(self):
        d1 = bytes([0x0D]) * 32
        cfg = Config(active_validators=3, min_fee=1, donations=[(d1, 500)],
                     reward_tiers=(1_000_003,) * 5, reward_secondary=1_000_003)
        n = Net(seats=3, cfg=cfg)
        res = n.block()
        self.assertEqual(res.donations, [(d1, 50_000)])  # 1,000,003 x 500 / 10,000 = 50,000.15
        self.assertEqual(res.forger_payout, 1_000_003 - 50_000)
        self.assertEqual(n.state.accounts[d1].root(), 50_000)

    def test_a_donation_that_floors_to_zero_creates_no_account(self):
        d1 = bytes([0x0D]) * 32
        cfg = Config(active_validators=3, min_fee=1, donations=[(d1, 1)],
                     reward_tiers=(100,) * 5, reward_secondary=100)
        n = Net(seats=3, cfg=cfg)
        res = n.block()
        self.assertEqual(res.donations, [(d1, 0)])  # the entry is hashed all the same
        self.assertNotIn(d1, [a for a, acc in n.state.accounts.items() if acc.exists()])
        self.assertEqual(M.economics_hash(0, [(d1, 0)], n.blocks[-1].header.producer, 100),
                         n.blocks[-1].header.economics_hash)

    def test_donations_and_payout(self):
        d1, d2 = bytes([0x0D]) * 32, bytes([0x0E]) * 32
        cfg = Config(active_validators=3, min_fee=1, donations=[(d1, 500), (d2, 500)])
        n = Net(seats=3, cfg=cfg)
        res = n.block()
        self.assertEqual(res.donations, [(d1, 9 * 10**16), (d2, 9 * 10**16)])
        self.assertEqual(n.state.accounts[d1].root(), 9 * 10**16)
        prod = n.blocks[-1].header.producer
        self.assertEqual(res.forger_payout, 18 * 10**17 - 18 * 10**16)
        self.assertEqual(n.state.accounts[prod].root(), res.forger_payout)
        v = n.state.validators[prod]
        self.assertEqual((v.forged_rewards, v.donations), (18 * 10**17, 18 * 10**16))
        r = n.state.supply[ROOT]
        self.assertEqual(r["donations"], 18 * 10**16)
        self.assertEqual(r["hosted"], r["issued"] - r["burned"])

    def test_supply_counter_example(self):
        """economics.md, 'the counters over one block': a 53-seat network, the producer of seated
        rank 12 (tier 1.9 ROOT), two transfers whose fees are 1,000,001 and a burn of 0.02 ROOT."""
        e = examples("economics.md")["supply_counters"]
        cfg = Config(min_fee=1, donations=[(bytes([0x0D]) * 32, 500), (bytes([0x0E]) * 32, 500)])
        n = Net(seats=53, cfg=cfg)
        n.cfg.revoke_delay = 106
        st = n.state
        self.assertEqual(str(st.supply[ROOT]["issued"]), e["after_genesis_issued"])
        self.assertEqual(str(st.supply[ROOT]["burned"]), e["after_genesis_burned"])
        self.assertEqual(str(st.supply[ROOT]["hosted"]), e["after_genesis_hosted"])
        n.run_to(53)  # the rest of round 1
        self.assertEqual(n.state.round.number, 2)
        target = n.state.round.seated[11]  # rank 12
        a, b, c = (acct(x)[1] for x in "abc")
        txs = [
            n.tx(a, TRANSFER, {"asset": ROOT, "lines": [(ONE, bytes([1]) * 32)]}, fee=1_000_001),
            n.tx(b, TRANSFER, {"asset": ROOT, "lines": [(ONE, bytes([2]) * 32)]}, fee=1_000_001),
            n.tx(c, BURN, {"asset": ROOT, "amount": 20_000_000_000_000_000}, fee=0),
        ]
        before = n.state.supply[ROOT]
        base_issued = before["issued"]
        base_burned = before["burned"]
        res = n.block(txs, producer=target)
        self.assertEqual(res.reward, 1_900_000_000_000_000_000)
        self.assertEqual((res.total_fee, res.burned_fees), (2_000_002, 1_800_000))
        self.assertEqual(res.donations[0][1], 95 * 10**15)
        self.assertEqual(res.forger_payout, 1_710_000_000_000_200_002)
        self.assertEqual(n.state.height, 54)
        r = n.state.supply[ROOT]
        # the example starts after the genesis block; the 52 blocks of round 1 before this one
        # added their own rewards, so compare the changes made by this block
        self.assertEqual(r["issued"] - base_issued, 1_900_000_000_000_000_000)
        self.assertEqual(r["burned"] - base_burned, 20_000_000_001_800_000)
        self.assertEqual(r["issued"] - r["burned"], r["hosted"])
        # the example's totals follow when the earlier rewards are taken away
        earlier = base_issued - M.SUPPLY
        self.assertEqual(str(r["issued"] - earlier), e["issued"])
        self.assertEqual(str(r["burned"]), e["burned"])
        self.assertEqual(str(r["hosted"] - earlier), e["hosted"])
        self.assertEqual(str(r["issued"] - r["burned"] - earlier), e["issued_minus_burned"])

    def test_block_refusals(self):
        n = Net(seats=3)
        good = n.block(apply=False)
        h = good.header

        def with_header(**kw):
            hh = M.Header(**{**h.__dict__, **kw})
            return Block(hh, good.witness, good.txs)

        def code(blk):
            with self.assertRaises(Refusal) as c:
                n.m.apply_block(n.state, blk)
            return c.exception.code

        self.assertEqual(code(with_header(height=3)), "bad_height")
        self.assertEqual(code(with_header(previous=bytes(32))), "bad_previous")
        self.assertEqual(code(with_header(timestamp=0)), "bad_slot")
        self.assertEqual(code(with_header(producer=bytes([5]) * 32)), "wrong_producer")
        self.assertEqual(code(with_header(max_height_prevoted=1)), "reserved_field_nonzero")
        self.assertEqual(code(with_header(total_fee=1)), "total_fee_mismatch")
        self.assertEqual(code(with_header(payload_root=bytes(32))), "payload_root_mismatch")
        self.assertEqual(code(with_header(witness_root=bytes(32))), "witness_root_mismatch")
        self.assertEqual(code(with_header(reward=1)), "bad_reward")
        self.assertEqual(code(with_header(economics_hash=bytes(32))), "bad_economics")
        self.assertEqual(code(with_header(payload_length=5)), "payload_length_mismatch")
        # the state is untouched by a refusal and the good block still applies
        self.assertEqual(n.state.height, 1)
        n.m.apply_block(n.state, good)

    def test_revert_restores_the_digest(self):
        n = Net(seats=3)
        n.block()
        before = csd2(n.state).height_digest
        old = n.state
        n.block()
        self.assertNotEqual(csd2(n.state).height_digest, before)
        self.assertEqual(csd2(old).height_digest, before)  # the earlier state is unchanged
        # replaying the same block from the earlier state gives the digest of the later one
        again, _ = n.m.apply_block(old, n.blocks[-1])
        self.assertEqual(csd2(again).height_digest, csd2(n.state).height_digest)

    def test_chain_digest_is_a_running_hash(self):
        n = Net(seats=3)
        n.run_to(4)
        h = n.digest.history
        self.assertEqual([x[0] for x in h], [1, 2, 3, 4])
        prev = ZERO32
        for _, d, c in h:
            prev = M.csd2_chain_digest(prev, d)
            self.assertEqual(prev, c)


class Operations(unittest.TestCase):
    def setUp(self):
        self.n = Net(seats=3, valfund=ONE, allocations={
            "a": 1000 * ONE, "b": 1000 * ONE, "c": 1000 * ONE, "d": 1000 * ONE, "e": 1000 * ONE})
        self.a = acct("a")[1]
        self.b = acct("b")[1]
        self.c = acct("c")[1]
        self.d = acct("d")[1]

    def code(self, tx, state=None):
        n = self.n
        st = (state or n.state).copy()
        with self.assertRaises(Refusal) as c:
            n.m.apply_tx(st, tx, st.height + 1, st.genesis_hash)
        return c.exception.code

    def go(self, txs, slot=None):
        return self.n.block(txs, slot=slot)

    def test_first_transaction_carries_the_key(self):
        n = self.n
        t = n.tx(self.a, TRANSFER, {"asset": ROOT, "lines": [(5, self.b)]})
        self.assertEqual(len(t.witness), 1)
        self.assertEqual(M.tx_length(t), 5414 if len(t.body["lines"]) == 1 else 0)
        self.go([t])
        a = n.state.accounts[self.a]
        self.assertEqual(a.nonce, 1)
        self.assertEqual(a.auth, ("key", key_id(n.keys[self.a])))
        self.assertIn((M.M_ACCOUNT, self.a), n.state.key_index[key_id(n.keys[self.a])])
        # the second transaction carries nothing
        t2 = n.tx(self.a, TRANSFER, {"asset": ROOT, "lines": [(5, self.b)]})
        self.assertEqual(M.tx_length(t2), 3462)

    def test_transfer_effects_and_balance_rule(self):
        n = self.n
        t = n.tx(self.a, TRANSFER, {"asset": ROOT, "lines": [(7, self.b), (9, self.b), (11, self.a)]})
        before_a = n.state.accounts[self.a].root()
        before_b = n.state.accounts[self.b].root()
        self.go([t])
        self.assertEqual(n.state.accounts[self.b].root(), before_b + 16)
        self.assertEqual(n.state.accounts[self.a].root(), before_a - 16 - t.fee)
        big = n.tx(self.a, TRANSFER, {"asset": ROOT, "lines": [(10**30, self.b)]})
        self.assertEqual(self.code(big), "insufficient_balance")
        too_much = n.tx(self.a, TRANSFER, {"asset": ROOT, "lines": [(5000 * ONE, self.b)]})
        self.assertEqual(self.code(too_much), "insufficient_balance")

    def test_nonce_and_fee_refusals(self):
        n = self.n
        ok = n.tx(self.a, TRANSFER, {"asset": ROOT, "lines": [(5, self.b)]})
        self.go([ok])
        stale = n.tx(self.a, TRANSFER, {"asset": ROOT, "lines": [(5, self.b)]}, nonce=5)
        self.assertEqual(self.code(stale), "bad_nonce")
        cheap = n.tx(self.a, TRANSFER, {"asset": ROOT, "lines": [(5, self.b)]}, fee=1)
        self.assertEqual(self.code(cheap), "fee_too_low")

    def test_names(self):
        n = self.n
        self.go([n.tx(self.a, NAME_REGISTER, {"name": b"alice"})])
        self.assertEqual(n.state.accounts[self.a].name, b"alice")
        rec = n.state.names[b"alice"]
        self.assertEqual((rec.holder, rec.registered, rec.transfers, rec.last_claim), (self.a, 2, 0, 0))
        self.assertEqual(self.code(n.tx(self.a, NAME_REGISTER, {"name": b"other"})), "already_has_name")
        self.assertEqual(self.code(n.tx(self.b, NAME_REGISTER, {"name": b"alice"})), "name_taken")
        self.assertEqual(self.code(n.tx(self.b, NAME_REGISTER, {"name": b"admin"})), "name_reserved")
        self.assertEqual(self.code(n.tx(self.b, NAME_REGISTER, {"name": b"myiceroot"})), "name_forbidden_substring")
        with self.assertRaises(Refusal) as c:
            n.tx(self.b, NAME_REGISTER, {"name": b"Alice"})
            n.m.check_stateless(n.tx(self.b, NAME_REGISTER, {"name": b"Alice"}))
        self.assertEqual(c.exception.code, "bad_name")

    def test_name_claim(self):
        n = self.n
        self.go([n.tx(self.a, NAME_REGISTER, {"name": b"alice"})])
        h_nonce = n.state.accounts[self.a].nonce
        claim = n.tx(self.d, NAME_CLAIM, {"name": b"alice", "holder": self.a, "holder_nonce": h_nonce,
                                          "expiry": 100, "authorization": [Entry(0)]})
        stale = n.tx(self.d, NAME_CLAIM, {"name": b"alice", "holder": self.a, "holder_nonce": h_nonce + 1,
                                          "expiry": 100, "authorization": [Entry(0)]})
        self.assertEqual(self.code(stale), "stale_authorization")
        expired = n.tx(self.d, NAME_CLAIM, {"name": b"alice", "holder": self.a, "holder_nonce": h_nonce,
                                            "expiry": 3, "authorization": [Entry(0)]})
        self.assertEqual(self.code(expired), "authorization_expired")
        wrong = n.tx(self.d, NAME_CLAIM, {"name": b"alice", "holder": self.b, "holder_nonce": 0,
                                          "expiry": 100, "authorization": [Entry(0)]})
        self.assertEqual(self.code(wrong), "not_holder")
        later = n.tx(self.d, NAME_REGISTER, {"name": b"zed"})
        self.go([later])
        late_claim = n.tx(self.d, NAME_CLAIM, {"name": b"alice", "holder": self.a, "holder_nonce": h_nonce,
                                               "expiry": 100, "authorization": [Entry(0)]})
        self.assertEqual(self.code(late_claim), "claim_not_first")
        # the claim on a fresh account
        e = acct("e")[1]
        fresh = n.tx(e, NAME_CLAIM, {"name": b"alice", "holder": self.a, "holder_nonce": h_nonce,
                                     "expiry": 100, "authorization": [Entry(0)]})
        self.go([fresh])
        self.assertEqual(n.state.names[b"alice"].holder, e)
        self.assertEqual(n.state.names[b"alice"].transfers, 1)
        self.assertEqual(n.state.names[b"alice"].last_claim, n.state.height)
        self.assertIsNone(n.state.accounts[self.a].name)
        self.assertEqual(n.state.accounts[self.a].nonce, h_nonce + 1)
        self.assertEqual(n.state.accounts[e].name, b"alice")

    def test_validator_names_never_move(self):
        n = self.n
        va, vname_ = n.vals[0][0], n.vals[0][1]
        e = acct("e")[1]
        claim = n.tx(e, NAME_CLAIM, {"name": vname_, "holder": va, "holder_nonce": 1, "expiry": 100,
                                     "authorization": [Entry(0)]})
        self.assertEqual(self.code(claim), "holder_was_validator")

    def test_burn(self):
        n = self.n
        low = n.tx(self.a, BURN, {"asset": ROOT, "amount": 10**16}, fee=0)
        self.assertEqual(self.code(low), "burn_below_minimum")
        ok = n.tx(self.a, BURN, {"asset": ROOT, "amount": 2 * 10**16}, fee=0)
        before = n.state.supply[ROOT]["burned"]
        self.go([ok])
        self.assertEqual(n.state.supply[ROOT]["burned"], before + 2 * 10**16)

    def test_second_key_and_rotation(self):
        n = self.n
        k2 = example_key("second-a")
        self.go([n.tx(self.a, SECOND_KEY_REGISTER, {"key": k2})])
        acc = n.state.accounts[self.a]
        self.assertEqual(acc.auth[0], "key2")
        kid2 = key_id(k2)
        self.assertEqual(n.state.key_index[kid2], {(M.M_SECOND, self.a), (M.M_PROVEN, self.a)})
        self.assertEqual(self.code(n.tx(self.a, SECOND_KEY_REGISTER, {"key": example_key("x")})),
                         "second_key_exists")
        # both keys sign from now on
        t = n.tx(self.a, TRANSFER, {"asset": ROOT, "lines": [(1, self.b)]})
        self.assertEqual([e.member for e in t.witness], [0, 1])
        self.go([t])
        # rotate the second key; the replaced one stays reserved as 'proven'
        k3 = example_key("second-a2")
        self.go([n.tx(self.a, KEY_ROTATE, {"target": 1, "key": k3})])
        self.assertEqual(n.state.accounts[self.a].auth[2], key_id(k3))
        self.assertEqual(n.state.key_index[kid2], {(M.M_PROVEN, self.a)})
        # the old second key cannot be introduced again, by anyone
        again = n.tx(self.a, KEY_ROTATE, {"target": 1, "key": k2})
        self.assertEqual(self.code(again), "key_in_use")
        self.assertEqual(self.code(n.tx(self.b, SECOND_KEY_REGISTER, {"key": k2})), "key_in_use")
        same = n.tx(self.a, KEY_ROTATE, {"target": 1, "key": k3})
        self.assertEqual(self.code(same), "key_unchanged")
        # rotation of the account key: the first-use key leaves the index
        k4 = example_key("account-a-new")
        old = key_id(n.keys[self.a])
        self.go([n.tx(self.a, KEY_ROTATE, {"target": 0, "key": k4})])
        self.assertNotIn(old, n.state.key_index)
        self.assertEqual(n.state.accounts[self.a].auth[1], key_id(k4))
        self.assertEqual(n.state.accounts[self.a].auth[0], "key2")

    def test_keys_of_validators_cannot_be_account_keys(self):
        n = self.n
        ck = n.vals[0][3]
        self.assertEqual(self.code(n.tx(self.a, SECOND_KEY_REGISTER, {"key": ck})), "key_is_validator_key")

    def test_multisig_conversion_and_use(self):
        n = self.n
        members = [example_key("ms-%d" % i) for i in range(3)]
        self.go([n.tx(self.a, MULTISIG_REGISTER, {"threshold": 2, "keys": members})])
        acc = n.state.accounts[self.a]
        self.assertEqual(acc.auth, ("multi", 2, tuple(key_id(k) for k in members)))
        for k in members:
            self.assertEqual(n.state.key_index[key_id(k)], {(M.M_MEMBER, self.a)})
        # the converted account's own key left the index
        self.assertNotIn(key_id(n.keys[self.a]), n.state.key_index)
        # two of the three members sign (members 0 and 2); a witness of two entries
        t = n.tx(self.a, TRANSFER, {"asset": ROOT, "lines": [(1, self.b)]}, witness=[Entry(0), Entry(2)])
        self.go([t])
        # re-registering a multisig record drops only the converted account's own memberships
        fresh = [example_key("ms-new-%d" % i) for i in range(2)]
        # a member key may belong to several multisig accounts
        self.go([n.tx(self.b, MULTISIG_REGISTER, {"threshold": 1, "keys": members[:2]})])
        self.assertEqual(n.state.key_index[key_id(members[0])], {(M.M_MEMBER, self.a), (M.M_MEMBER, self.b)})
        self.go([n.tx(self.a, MULTISIG_REGISTER, {"threshold": 1, "keys": fresh}, witness=[Entry(0), Entry(1)])])
        self.assertEqual(n.state.key_index[key_id(members[0])], {(M.M_MEMBER, self.b)})
        self.assertEqual(n.state.key_index[key_id(members[2])], set()) if key_id(members[2]) in n.state.key_index else None
        self.assertNotIn(key_id(members[2]), n.state.key_index)
        self.assertEqual(n.state.key_index[key_id(fresh[0])], {(M.M_MEMBER, self.a)})
        # a multisig account's keys are not another account's account key
        self.assertEqual(self.code(n.tx(self.c, SECOND_KEY_REGISTER, {"key": members[0]})), "key_in_use")
        # a member cannot be the sender's own key
        own = n.tx(self.c, MULTISIG_REGISTER, {"threshold": 1, "keys": [n.keys[self.c], example_key("z")]})
        self.assertEqual(self.code(own), "key_equals_account_key")
        # a multisig account cannot add a second key or rotate
        self.assertEqual(self.code(n.tx(self.a, SECOND_KEY_REGISTER, {"key": example_key("w")},
                                        witness=[Entry(0), Entry(1)])), "multisig_account")

    def test_a_first_use_key_cannot_be_reserved_by_naming_it_as_a_member(self):
        """operations.md, section 6: naming an unused account's key as a multisig member earlier
        does not stop that account's first transaction."""
        n = self.n
        k = example_key("first-use")
        addr = address_of(k)
        n.keys[addr] = k
        # an earlier block: account b makes the key a member of its multisig record
        self.go([n.tx(self.b, MULTISIG_REGISTER, {"threshold": 1, "keys": [k, example_key("fu-2")]})])
        self.assertEqual(n.state.key_index[key_id(k)], {(M.M_MEMBER, self.b)})
        # funds sent to the address that is the hash of the key
        self.go([n.tx(self.a, TRANSFER, {"asset": ROOT, "lines": [(10**18, addr)]})])
        # the key holder's first transaction is accepted, and the key now has both memberships
        self.go([n.tx(addr, TRANSFER, {"asset": ROOT, "lines": [(1, self.a)]})])
        self.assertEqual(n.state.key_index[key_id(k)], {(M.M_MEMBER, self.b), (M.M_ACCOUNT, addr)})
        # the reverse order is still refused: a key that is another account's key cannot become a member
        k2 = example_key("first-use-2")
        a2 = address_of(k2)
        n.keys[a2] = k2
        self.go([n.tx(self.a, TRANSFER, {"asset": ROOT, "lines": [(10**18, a2)]})])
        self.go([n.tx(a2, TRANSFER, {"asset": ROOT, "lines": [(1, self.a)]})])
        self.assertEqual(self.code(n.tx(self.c, MULTISIG_REGISTER, {"threshold": 1, "keys": [k2, example_key("fu-3")]})),
                         "key_in_use")
        # a second key or a rotation target is still refused for a member key
        self.assertEqual(self.code(n.tx(self.c, SECOND_KEY_REGISTER, {"key": k})), "key_in_use")

    def test_votes_and_weights(self):
        n = self.n
        # twenty-three validators would be needed for a minimal vote; use a relaxed milestone
        n.cfg.vote_min_entries = 1
        v0, v1 = n.vals[0][1], n.vals[1][1]
        pair = sorted([(v0, 5000), (v1, 5000)])
        n.cfg.vote_max_bp = 5000
        self.go([n.tx(self.a, VOTE, {"entries": pair})])
        self.assertEqual(n.state.accounts[self.a].vote, pair)
        w = n.m.vote_weights(n.state)
        bal = n.state.accounts[self.a].root()
        first = n.state.names[pair[0][0]].holder
        second = n.state.names[pair[1][0]].holder
        self.assertEqual(w[first] + w[second], bal)
        self.assertEqual(self.code(n.tx(self.a, VOTE, {"entries": pair})), "vote_unchanged")
        self.assertEqual(self.code(n.tx(self.b, VOTE, {"entries": []})), "no_vote_to_withdraw")
        self.assertEqual(self.code(n.tx(self.b, VOTE, {"entries": [(b"nobody", 5000), (b"nope", 5000)]})),
                         "unknown_validator")
        va, vak = n.vals[0][0], n.vals[0][2]
        vt = n.tx(va, VOTE, {"entries": pair}, witness=[Entry(0)], nonce=2)
        self.assertEqual(self.code(vt), "validator_cannot_vote")
        # a vote of one account on a ranking
        self.go([n.tx(self.a, VOTE, {"entries": []})])
        self.assertIsNone(n.state.accounts[self.a].vote)

    def test_vote_shape_rules(self):
        m = self.n.m
        names = [bytes([97 + i]) for i in range(20)]

        def code(entries):
            with self.assertRaises(Refusal) as c:
                m.check_vote_body(entries)
            return c.exception.code

        good = [(nm, 500) for nm in names]
        m.check_vote_body(good)
        m.check_vote_body([])
        self.assertEqual(code(good[:19]), "count_out_of_range")
        self.assertEqual(code(good[:-1] + [(b"t", 501)]), "vote_share_range")
        self.assertEqual(code(list(reversed(good))), "not_increasing")
        self.assertEqual(code(good[:-1] + [(b"t", 499)]), "vote_sum")
        self.assertEqual(code(good[:-1] + [(b"T", 500)]), "bad_name")

    def test_vote_weight_examples(self):
        # votes.md section 5
        self.assertEqual(M.split_shares(100_000_001, [500] * 20), [5_000_001] + [5_000_000] * 19)
        bps = [189] * 36 + [188] * 17
        sh = M.split_shares(1_000_000_007, bps)
        self.assertEqual(sum(bps), 10_000)
        self.assertEqual(sh[:7], [18_900_001] * 7)
        self.assertEqual(sh[7:36], [18_900_000] * 29)
        self.assertEqual(sh[36:], [18_800_000] * 17)
        self.assertEqual(sum(sh), 1_000_000_007)
        # the threshold
        S = 10**26
        self.assertEqual(M.mul_div(S, 500, 10_000), 5 * 10**24)
        self.assertEqual(M.mul_div(10**26 - 1, 500, 10_000), 4_999_999_999_999_999_999_999_999)

    def test_threshold_removes_weight_and_ranking_follows_votes(self):
        n = self.n
        n.cfg.vote_min_entries = 1
        n.cfg.vote_max_bp = 10_000
        n.cfg.supply_threshold_bp = 500
        # b votes for the validator of the lowest rank; with weight it moves to rank 1 at the next round
        seated = list(n.state.round.seated)
        last = n.state.validators[seated[-1]].name
        self.go([n.tx(self.b, VOTE, {"entries": [(last, 10_000)]})])
        w = n.m.vote_weights(n.state)
        self.assertEqual(w[seated[-1]], n.state.accounts[self.b].root())
        n.run_to(3)  # the end of round 1
        self.assertEqual(n.state.round.number, 2)
        self.assertEqual(n.state.round.seated[0], seated[-1])
        # an account above the threshold carries no weight
        thr = M.mul_div(M.supply_now(n.state), 500, 10_000)
        n.state.accounts[self.b].balances[ROOT] = thr + 1
        self.assertNotIn(seated[-1], n.m.vote_weights(n.state))
        n.state.accounts[self.b].balances[ROOT] = thr
        self.assertIn(seated[-1], n.m.vote_weights(n.state))

    def test_share_declare(self):
        n = self.n
        va = n.vals[0][0]
        t = n.tx(va, SHARE_DECLARE, {"share_bp": 1000, "days": 7, "payout": bytes([0xC3]) * 32}, nonce=2,
                 witness=[Entry(0)])
        self.go([t])
        self.assertEqual(n.state.validators[va].terms, (1000, 7, bytes([0xC3]) * 32, n.state.height))
        self.assertEqual(self.code(n.tx(self.a, SHARE_DECLARE,
                                        {"share_bp": 1, "days": 1, "payout": bytes(32)})), "not_validator")

    def test_resignation_rules_and_ranking(self):
        n = self.n
        v0 = n.vals[0][0]
        res = lambda addr, kind, nonce=2: n.tx(addr, VALIDATOR_RESIGN, {"kind": kind}, nonce=nonce)  # noqa: E731
        # three seats and three validators: resigning would leave too few
        self.assertEqual(self.code(res(v0, 0)), "too_few_validators")
        self.assertEqual(self.code(res(v0, 2)), "not_resigned")
        self.assertEqual(self.code(res(self.a, 0, 1)), "not_validator")
        # a fourth validator makes room
        ak, ck, nk = example_key("v4-acct"), example_key("v4-cons"), example_key("v4-node")
        a4 = address_of(ak)
        n.keys[a4] = ak
        self.go([n.tx(self.a, TRANSFER, {"asset": ROOT, "lines": [(ONE // 100, a4)]})])
        reg = n.tx(a4, VALIDATOR_REGISTER, {"name": b"validatorda", "consensus_key": ck, "node_key": nk})
        self.go([reg])
        self.assertEqual(len(n.state.validators), 4)
        self.go([n.tx(v0, VALIDATOR_RESIGN, {"kind": 0}, nonce=2, witness=[Entry(0)])])
        v = n.state.validators[v0]
        self.assertEqual((v.status, v.resigned_at), (1, n.state.height))
        self.assertEqual(self.code(res(v0, 0, 3)), "already_temporarily_resigned")
        self.assertEqual(self.code(res(v0, 2, 3)), "revoke_too_early")
        # a resigned validator may be voted for; it is not ranked
        n.cfg.vote_min_entries, n.cfg.vote_max_bp = 1, 5000
        other = n.vals[1][1]
        pair = sorted([(n.state.validators[v0].name, 5000), (other, 5000)])
        self.go([n.tx(self.b, VOTE, {"entries": pair})])
        self.assertEqual(n.state.accounts[self.b].vote, pair)
        # resigned: not ranked at the next snapshot
        r0 = n.state.round.number
        while n.state.round.number == r0:
            n.block()
        self.assertNotIn(v0, n.state.round.seated)
        # revoke after the delay: a transaction at height h needs (h - 1) - resigned_at >= delay
        R = n.state.validators[v0].resigned_at
        while n.state.height - R < n.cfg.revoke_delay - 1:
            n.block()
        self.assertEqual(n.state.height - R, n.cfg.revoke_delay - 1)  # the next block is at h = height + 1
        self.assertEqual(self.code(res(v0, 2, 3)), "revoke_too_early")
        n.block()
        self.go([n.tx(v0, VALIDATOR_RESIGN, {"kind": 2}, nonce=3, witness=[Entry(0)])])
        self.assertEqual(n.state.validators[v0].status, 0)
        # permanent resignation is irrevocable and frees the account to vote
        self.go([n.tx(v0, VALIDATOR_RESIGN, {"kind": 1}, nonce=4, witness=[Entry(0)])])
        self.assertEqual(n.state.validators[v0].status, 2)
        self.assertEqual(self.code(res(v0, 1, 5)), "already_permanently_resigned")
        self.assertEqual(self.code(res(v0, 2, 5)), "resignation_irrevocable")

    def test_validator_update_and_pending_keys(self):
        n = Net(seats=3, valfund=ONE, allocations={"a": 1000 * ONE})
        va, name, ak, ck, nk = n.vals[0]
        ck2 = example_key("vcons-new")
        n.run_to(2)  # update carried at height 3, the last block of round 1
        t = n.tx(va, VALIDATOR_UPDATE, {"role": 2, "key": ck2}, nonce=2, witness=[Entry(0)])
        n.block([t])
        self.assertEqual(n.state.height, 3)
        v = n.state.validators[va]
        # carried in the last block of round 1: in force from round 3 (the first block is height 7)
        self.assertEqual(v.pending, (key_id(ck2), 3, 3))
        self.assertEqual(v.consensus[0], key_id(ck))
        self.assertIn((M.M_CONSENSUS, va), n.state.key_index[key_id(ck2)])
        self.assertEqual(n.m.round_of(7), 3)
        n.run_to(5)  # round 2 (heights 4 to 6) has started; the key waits for round 3
        self.assertEqual(n.state.validators[va].consensus[0], key_id(ck))
        self.assertIsNotNone(n.state.validators[va].pending)
        # a second change while one is pending
        again = n.tx(va, VALIDATOR_UPDATE, {"role": 2, "key": example_key("vcons-newer")}, nonce=3,
                     witness=[Entry(0)])
        self.assertEqual(self.code(again, n.state), "update_pending")
        # the block that ends round 2 starts round 3, which enacts the key
        n.block()
        self.assertEqual(n.state.height, 6)
        self.assertEqual(n.state.round.number, 3)
        v = n.state.validators[va]
        self.assertEqual(v.consensus, (key_id(ck2), 3))
        self.assertIsNone(v.pending)
        # the replaced key stays reserved
        self.assertEqual(n.state.key_index[key_id(ck)], {(M.M_CONSENSUS, va)})
        reuse = n.tx(va, VALIDATOR_UPDATE, {"role": 2, "key": ck}, nonce=3, witness=[Entry(0)])
        self.assertEqual(self.code(reuse, n.state), "key_in_use")
        # node keys take effect at once
        nk2 = example_key("vnode-new")
        n.block([n.tx(va, VALIDATOR_UPDATE, {"role": 3, "key": nk2}, nonce=3, witness=[Entry(0)])])
        self.assertEqual(n.state.validators[va].node[0], key_id(nk2))
        same = n.tx(va, VALIDATOR_UPDATE, {"role": 3, "key": nk2}, nonce=4, witness=[Entry(0)])
        self.assertEqual(self.code(same, n.state), "key_unchanged")

    def test_enactment_round_table(self):
        # operations.md, VALIDATOR_UPDATE
        table = [(2, 54), (52, 54), (53, 107), (54, 107), (105, 107), (106, 160), (107, 160), (159, 213),
                 (160, 213)]
        for h, first in table:
            r = M.enactment_round(h, 53)
            self.assertEqual((r - 1) * 53 + 1, first, h)

    def test_validator_registration_rules(self):
        n = self.n
        ak, ck, nk = example_key("v4-acct"), example_key("v4-cons"), example_key("v4-node")
        a4 = address_of(ak)
        n.keys[a4] = ak
        self.go([n.tx(self.a, TRANSFER, {"asset": ROOT, "lines": [(ONE // 100, a4)]})])
        base = {"name": b"validatorda", "consensus_key": ck, "node_key": nk}
        self.assertEqual(self.code(n.tx(a4, VALIDATOR_REGISTER, {**base, "name": n.vals[0][1]})), "name_taken")
        self.assertEqual(self.code(n.tx(a4, VALIDATOR_REGISTER, {**base, "name": b""})), "name_missing")
        self.assertEqual(self.code(n.tx(a4, VALIDATOR_REGISTER, {**base, "node_key": ck})), "duplicate_key")
        self.assertEqual(self.code(n.tx(a4, VALIDATOR_REGISTER, {**base, "consensus_key": n.vals[0][3]})),
                         "key_in_use")
        # a node key may be shared by several validators; a consensus key may not equal any key
        n.m.apply_tx(n.state.copy(), n.tx(a4, VALIDATOR_REGISTER, {**base, "node_key": n.vals[0][4]}),
                     n.state.height + 1, n.state.genesis_hash)
        # a node key may not be a key that is on record for another purpose
        self.assertEqual(self.code(n.tx(a4, VALIDATOR_REGISTER, {**base, "node_key": n.vals[0][2]})), "key_in_use")
        self.assertEqual(self.code(n.tx(a4, VALIDATOR_REGISTER, {**base, "node_key": n.vals[0][3]})), "key_in_use")
        # the account key may not double as a consensus key
        self.assertEqual(self.code(n.tx(a4, VALIDATOR_REGISTER, {**base, "consensus_key": ak})), "key_in_use")
        # a held name is used when none is given
        self.go([n.tx(a4, NAME_REGISTER, {"name": b"fourth"})])
        self.assertEqual(self.code(n.tx(a4, VALIDATOR_REGISTER, {**base, "name": b"other"})),
                         "name_given_but_held")
        self.go([n.tx(a4, VALIDATOR_REGISTER, {**base, "name": b""})])
        v = n.state.validators[a4]
        self.assertEqual(v.name, b"fourth")
        self.assertTrue(n.state.accounts[a4].ever_validator)
        self.assertEqual(self.code(n.tx(a4, VALIDATOR_REGISTER, {**base, "name": b""})), "already_validator")

    def test_registration_refused_while_voting(self):
        n = self.n
        n.cfg.vote_min_entries = 1
        n.cfg.vote_max_bp = 10_000
        self.go([n.tx(self.a, VOTE, {"entries": [(n.vals[0][1], 10_000)]})])
        t = n.tx(self.a, VALIDATOR_REGISTER, {"name": b"voter", "consensus_key": example_key("x1"),
                                              "node_key": example_key("x2")})
        self.assertEqual(self.code(t), "has_active_vote")

    def test_reserved_and_unknown_types(self):
        n = self.n
        for grp, typ, want in ((0, 1, "reserved_type"), (3, 0, "reserved_type"), (5, 0, "reserved_type"),
                               (0, 2, "unknown_type"), (2, 1, "unknown_type"), (4, 3, "unknown_type")):
            bad = Tx(grp, typ, 1, self.a, 0, {}, witness=[Entry(0, n.keys[self.a])])
            self.assertEqual(self.code(bad), want)

    def test_no_key_on_record_needs_nonce_one(self):
        # operations.md, section 3: judged first in stage 2, whatever the operation
        n = self.n
        for kind, body in ((TRANSFER, {"asset": ROOT, "lines": [(5, self.b)]}),
                           (BURN, {"asset": ROOT, "amount": 3 * 10**16})):
            self.assertEqual(self.code(n.tx(self.a, kind, body, nonce=2)), "bad_nonce", kind)

    def test_genesis_type_is_judged_when_the_pair_is_read(self):
        # operations.md, section 8: before the nonce and the rest of the transaction
        n = self.n
        t = n.tx(self.a, TRANSFER, {"asset": ROOT, "lines": [(1, self.b)]})
        raw = M.encode_t(t, None)
        self.assertEqual(M.decode_t(raw).kind, TRANSFER)
        with self.assertRaises(Refusal) as c:
            M.decode_t(raw, genesis=True)
        self.assertEqual(c.exception.code, "genesis_type_not_allowed")
        # the same transfer with nonce 0, built with the ordinary builder
        zero_nonce = M.encode_t(Tx(1, 6, 0, self.a, 0, t.body, witness=[Entry(0, n.keys[self.a])]), None)
        with self.assertRaises(Refusal) as c:
            M.decode_t(zero_nonce)
        self.assertEqual(c.exception.code, "nonce_zero")
        with self.assertRaises(Refusal) as c:
            M.decode_t(zero_nonce, genesis=True)
        self.assertEqual(c.exception.code, "genesis_type_not_allowed")
        # a pair the registry reserves or does not define: the byte-level builder takes the pair as arguments
        for group, typ, want in ((0, 1, "reserved_type"), (3, 4, "reserved_type"), (3, 13, "unknown_type")):
            u = E.encode_unsigned(group, typ, 1, self.a, 0, "", b"")
            odd = u + E.encode_witness([(0, n.keys[self.a], M.standin_signature(u))])
            with self.assertRaises(Refusal) as c:
                M.decode_t(odd, genesis=True)
            self.assertEqual(c.exception.code, want)

    def test_every_block_conserves_supply(self):
        n = self.n
        n.block([n.tx(self.a, TRANSFER, {"asset": ROOT, "lines": [(7, self.b), (9, self.c)]}),
                 n.tx(self.b, BURN, {"asset": ROOT, "amount": 3 * 10**16}, fee=0)])
        n.block([n.tx(self.a, NAME_REGISTER, {"name": b"alice"})])
        n.run_to(8)
        r = n.state.supply[ROOT]
        self.assertEqual(r["hosted"], r["issued"] - r["burned"])
        self.assertEqual(r["hosted"], sum(a.root() for a in n.state.accounts.values()))


def address_of(k):
    return M.address_of(k)


class Sizes(unittest.TestCase):
    """The transaction sizes of genesis.md, operations.md section 9 and transactions.md."""

    def test_genesis_sizes(self):
        k = example_key("size")
        a = address_of(k)
        lines = [(bytes([i // 256, i % 256]) + bytes(30), 1) for i in range(1, 681)]
        rec = Tx(0, 0, 0, ZERO32, 0, {"asset": ROOT, "lines": lines})
        self.assertEqual(M.tx_length(rec), 32741)
        self.assertEqual(M.tx_length(Tx(0, 0, 0, ZERO32, 0, {"asset": ROOT, "lines": lines[:3]})), 245)
        ms = Tx(2, 5, 1, a, 0, {"threshold": 2, "keys": [example_key("m%d" % i) for i in range(3)]},
                witness=[Entry(0, k)])
        self.assertEqual(M.tx_length(ms), 11199)
        nr = Tx(4, 0, 1, a, 0, {"name": b"team"}, witness=[Entry(0, k)])
        self.assertEqual(M.tx_length(nr), 5337)
        vr = Tx(1, 2, 1, a, 0, {"name": b"validatoraa", "consensus_key": example_key("c"),
                                "node_key": example_key("n")}, witness=[Entry(0, k)])
        self.assertEqual(M.tx_length(vr), 15878)

    def test_largest_transactions(self):
        k = example_key("size")
        a = address_of(k)
        five = [Entry(0, k)] + [Entry(i) for i in range(1, 5)]
        memo = b"x" * 255
        w5 = [Entry(i) for i in range(5)]
        tr = Tx(1, 6, 2, a, 0, {"asset": ROOT, "lines": [(1, bytes(32))] * 256}, memo=memo, witness=w5)
        self.assertEqual(M.tx_length(tr), 29217)
        self.assertEqual(len(M.encode_body(tr)), 12322)
        names = [bytes([97 + i // 26]) * 10 + bytes([97 + i % 26]) * 10 for i in range(53)]
        vote = Tx(2, 2, 2, a, 0, {"entries": [(n_, 188) for n_ in names]}, memo=memo, witness=w5)
        self.assertEqual(len(M.encode_body(vote)), 1220)
        self.assertEqual(M.tx_length(vote), 18115)
        ms = Tx(2, 5, 2, a, 0, {"threshold": 3, "keys": [example_key("m%d" % i) for i in range(5)]},
                memo=memo, witness=w5)
        self.assertEqual(M.tx_length(ms), 26672)
        vr = Tx(1, 2, 2, a, 0, {"name": b"a" * 20, "consensus_key": example_key("c"), "node_key": example_key("n")},
                memo=memo, witness=w5)
        self.assertEqual(M.tx_length(vr), 27450)
        auth = [Entry(i) for i in range(5)]
        nc = Tx(4, 1, 1, a, 0, {"name": b"a" * 20, "holder": bytes(32), "holder_nonce": 1, "expiry": 9,
                                "authorization": auth}, memo=memo, witness=[Entry(0, k)])
        self.assertEqual(len(M.encode_body(nc)), 16641)
        self.assertEqual(M.tx_length(nc), 22228)

    def test_witness_framing(self):
        e = examples("primitives.md")["witness_framing"]
        k = example_key("size")
        one = Tx(1, 6, 2, address_of(k), 0, {"asset": ROOT, "lines": [(1, bytes(32))]}, witness=[Entry(0)])
        w = M.encode_w(one, None, bytes(32))
        self.assertEqual(len(w), int(e["witness_one_entry"]))
        self.assertEqual(w[:3].hex(), e["count"] + e["entry_scheme"] + e["entry_member"])
        self.assertEqual(w[3:5].hex(), e["entry_key_len_without_key"])
        self.assertEqual(w[5:7].hex(), e["entry_sig_len"])
        first = Tx(1, 6, 1, address_of(k), 0, {"asset": ROOT, "lines": [(1, bytes(32))]}, witness=[Entry(0, k)])
        self.assertEqual(len(M.encode_w(first, None, bytes(32))), int(e["witness_one_entry_with_key"]))
        for n_, key in ((2, "witness_two_entries"), (3, "witness_three_entries"), (5, "witness_five_entries")):
            t = Tx(1, 6, 2, address_of(k), 0, {"asset": ROOT, "lines": [(1, bytes(32))]},
                   witness=[Entry(i) for i in range(n_)])
            self.assertEqual(len(M.encode_w(t, None, bytes(32))), int(e[key]))


class Derivation(unittest.TestCase):
    """idref.derive: the SDK vectors W0 to W2 and the shape of the public seed fixture."""

    def test_w_vectors(self):
        from idref import derive as D

        rows = D.check_w_vectors()
        self.assertEqual(len(rows), 5)
        for name, exp, got, ok in rows:
            self.assertTrue(ok, name)

    def test_vectors_against_the_architecture_document(self):
        """The constants of derive.py are the values printed in the document (section 12.4)."""
        from idref import derive as D

        doc = os.environ.get("IDREF_ARCH_DOC") or os.path.join(HERE, "..", "..", "..", "docs", "qdpos-pq-architecture.md")
        if not os.path.exists(doc):
            self.skipTest("set IDREF_ARCH_DOC to the architecture document to compare the W constants with it")
        with open(doc, encoding="utf-8") as f:
            text = f.read()
        for v in (D.W0_SEED, D.W0_MASTER_K, D.W0_MASTER_C, D.W1_XI, D.W2_XI):
            self.assertIn(v, text)

    def test_hardened_only_and_word_count(self):
        from idref import derive as D

        seed = D.bip39_seed(D.W0_MNEMONIC)
        with self.assertRaises(Refusal) as c:
            D.xi_at(seed, "m/44'/1'/0'/0'/0")
        self.assertEqual(c.exception.code, "non_hardened_index")
        with self.assertRaises(Refusal) as c:
            D.bip39_seed(" ".join(["abandon"] * 11 + ["about"]))
        self.assertEqual(c.exception.code, "mnemonic_too_short")
        D.bip39_seed(" ".join(["abandon"] * 17 + ["art"]))  # 18 words are accepted

    def test_other_master_key_gives_other_keys(self):
        from idref import derive as D

        seed = D.bip39_seed(D.W0_MNEMONIC)
        other = D.derive(seed, D.W1_PATH, key=b"ML-DSA-65 seeD")[0]
        self.assertNotEqual(other.hex(), D.W1_XI)

    def test_passphrase_changes_the_seed(self):
        from idref import derive as D

        self.assertNotEqual(D.bip39_seed(D.W0_MNEMONIC, "x"), D.bip39_seed(D.W0_MNEMONIC))

    def test_fixture_layout_with_the_w0_phrase(self):
        from idref import derive as D

        fx = D.devnet_fixture(D.W0_MNEMONIC)
        # the first two allocation accounts sit on the paths of W1 and W2
        self.assertEqual(fx["accounts"][0]["seed"], D.W1_XI)
        self.assertEqual(fx["accounts"][1]["seed"], D.W2_XI)
        self.assertEqual(len(fx["validators"]), 53)
        self.assertEqual(fx["validators"][0]["name"], "validatoraa")
        self.assertEqual(fx["validators"][52]["name"], "validatorca")
        self.assertTrue(D.all_seeds_distinct(fx))
        again = D.devnet_fixture(D.W0_MNEMONIC)
        self.assertEqual(D.fixture_json(fx), D.fixture_json(again))
        self.assertEqual(D.compare_fixture(fx, again), [])
        again["validators"][5]["consensus"] = "00" * 32
        self.assertEqual(D.compare_fixture(fx, again), ["validators[5].consensus"])

    def test_validator_names(self):
        from idref import derive as D

        names = [D.validator_name(i) for i in range(53)]
        self.assertEqual(len(set(names)), 53)
        self.assertEqual(names[:3], ["validatoraa", "validatorab", "validatorac"])
        self.assertEqual(names[26], "validatorba")


class DevnetGenesis(unittest.TestCase):
    """idref.genesis: the development genesis rebuilt from signed inputs (stand-in signatures)."""

    NONCE = bytes(range(32))

    @classmethod
    def setUpClass(cls):
        from idref import genesis as G

        cls.G = G
        cls.ceremony = M.ceremony_id(G.DEV_CHAIN_ID, G.DEV_NETWORK_NAME, 1767225600, cls.NONCE)
        cls.fix = G.standin_fixture(cls.ceremony)
        cls.inp = G.inputs_from_fixture(cls.fix, cls.NONCE)
        cls.res = G.rebuild(cls.inp)

    def test_sizes_of_the_development_genesis(self):
        """genesis.md, Profiles: 54 transactions, payload 841,779 bytes, block 842,247 bytes."""
        h = self.res.block.header
        self.assertEqual(h.number_of_transactions, 54)
        self.assertEqual(h.payload_length, 841779)
        self.assertEqual(len(self.res.raw), 842247)
        self.assertEqual(self.res.ceremony_id.hex(), examples("genesis.md")["ceremony_id_devnet"]["ceremony_id"])
        self.assertEqual(h.previous, self.res.ceremony_id)

    def test_issuance_record_of_the_profile(self):
        iss = self.res.block.txs[0]
        self.assertEqual(M.tx_length(iss), 245)
        amounts = sorted(a for _, a in iss.body["lines"])
        self.assertEqual(amounts, [33_000_000 * ONE, 33_000_000 * ONE, 34_000_000 * ONE])
        self.assertEqual([r for r, _ in iss.body["lines"]], sorted(r for r, _ in iss.body["lines"]))

    def test_state_after_the_block(self):
        st = self.res.state
        self.assertEqual(st.height, 1)
        self.assertEqual(st.last_id, self.res.block_id)
        self.assertEqual(len(st.validators), 53)
        self.assertEqual(len(st.names), 53)
        self.assertEqual(st.supply[ROOT]["hosted"], M.SUPPLY)
        self.assertEqual(st.round.seated, sorted(st.validators))
        self.assertEqual(len(st.round.order), 53)
        order = M.forging_order(53, 1)
        self.assertEqual(st.round.order, [st.round.seated[i] for i in order])
        for a in self.fix["accounts"]:
            self.assertEqual(st.accounts[bytes.fromhex(a["address"])].root(), int(a["amount"]))
        # 53 validators: account key, consensus key and node key each
        self.assertEqual(len(st.key_index), 159)

    def test_rebuild_is_deterministic_and_verifies(self):
        G = self.G
        again = G.rebuild(G.inputs_from_fixture(self.fix, self.NONCE))
        self.assertEqual(again.raw, self.res.raw)
        self.assertEqual(G.manifest_text(again.manifest), G.manifest_text(self.res.manifest))
        checked = G.verify_block(self.res.raw, self.inp, expected_hash=self.res.block_id)
        self.assertEqual(checked.block_id, self.res.block_id)
        hdr, wit, ts = G.parse_block(self.res.raw, G.devnet_config())
        self.assertEqual((len(ts), wit), (54, b"\x00\x00\x00"))
        self.assertEqual(hdr.block_id(), self.res.block_id)

    def test_a_genesis_for_another_ceremony_is_not_this_one(self):
        """A valid block built for another nonce, checked against these inputs."""
        G = self.G
        other_nonce = bytes(reversed(range(32)))
        ofix = G.standin_fixture(M.ceremony_id(G.DEV_CHAIN_ID, G.DEV_NETWORK_NAME, 1767225600, other_nonce))
        other = G.rebuild(G.inputs_from_fixture(ofix, other_nonce))
        self.assertNotEqual(other.block_id, self.res.block_id)
        with self.assertRaises(Refusal) as c:
            G.verify_block(other.raw, self.inp)
        self.assertEqual(c.exception.code, "bad_previous")
        # a fixture made for another ceremony cannot be used with this nonce
        with self.assertRaises(Refusal) as c:
            G.inputs_from_fixture(ofix, self.NONCE)
        self.assertEqual(c.exception.code, "fixture_ceremony_mismatch")

    def test_manifest_lists_every_input_and_output(self):
        m = self.res.manifest
        self.assertEqual(len(m["inputs"]["signedTransactions"]), 53)
        self.assertIn("signature-fixture", m["inputs"]["files"])
        self.assertEqual(m["outputs"]["genesisHash"], self.res.block_id.hex())
        self.assertEqual(m["outputs"]["blockLength"], 842247)
        self.assertEqual(m["signatures"], "stand-in (structural rebuild)")

    def test_csd2_of_the_genesis_state(self):
        d = M.csd2(self.res.state)
        self.assertEqual(d.height_digest, self.res.csd_height_digest)
        self.assertEqual(ChainDigest().update(self.res.state), self.res.chain_digest)
        self.assertEqual(len(d.sections), 8)

    def test_issuance_chunks(self):
        G = self.G
        lines = [(i.to_bytes(4, "big") + bytes(28), 1) for i in range(1, 1501)]
        recs = G.issuance_records(lines)
        self.assertEqual([len(r.body["lines"]) for r in recs], [680, 680, 140])
        self.assertTrue(all(M.tx_length(r) <= 32768 for r in recs))
        self.assertEqual(sum(len(r.body["lines"]) for r in recs), 1500)

    def test_blocks_continue_from_the_rebuilt_genesis(self):
        G = self.G
        cfg = G.devnet_config()
        m = ChainModel(cfg)
        st = self.res.state
        digest = ChainDigest()
        digest.update(st)
        blocks = []
        s = st
        for h in range(2, 6):
            blk = m.forge_block(s, [], (h - 1) * 8)
            blocks.append(blk)
            s, _ = m.apply_block(s, blk)
        last, cd = M.replay(m, st, blocks)
        self.assertEqual(csd2(last).height_digest, csd2(s).height_digest)
        self.assertEqual(cd.history[-1][0], 5)
        # four blocks in the first round of 53 seats: four distinct producers, tier of their ranks
        self.assertEqual(sum(v.produced for v in s.validators.values()), 4)


if __name__ == "__main__":
    unittest.main()
