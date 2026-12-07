"""Tests of the generated specification vectors (vectors/id/) read back from the files.

Run from tools/idref:   python3 -m unittest discover -s tests -p 'test_vectors.py'

The files are read as a consumer would read them: bytes in, state out.  Every record is judged again
through the codec and rules that did not produce it where two exist (enc against model), and the
scenario records are replayed from the genesis and chain files with a verifier that accepts only the
signatures of the signature fixture.  The tests make no tampered, invalid or missing signature.
"""

import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from idref import address as A  # noqa: E402
from idref import bech32m as B  # noqa: E402
from idref import config as CF  # noqa: E402
from idref import enc as E  # noqa: E402
from idref import merkle as MK  # noqa: E402
from idref import model as M  # noqa: E402
from idref import tags as T  # noqa: E402
from idref import vecref as R  # noqa: E402
from idref import vectors as V  # noqa: E402
from idref import vecworld as W  # noqa: E402
from idref.model import Config, Entry, Refusal, SigContext  # noqa: E402

VEC = W.VEC_DIR


def records(cls):
    with open(os.path.join(VEC, cls + ".jsonl"), encoding="ascii") as f:
        lines = f.read().splitlines()
    meta = json.loads(lines[0])["meta"]
    return meta, [json.loads(x) for x in lines[1:]]


def by_op(cls, op):
    return [r for r in records(cls)[1] if r["op"] == op]


def code_of(fn):
    try:
        fn()
    except (Refusal, E.Refusal, A.AddressError, B.Bech32Error) as e:
        return e.code
    return None


class FixtureVerifier:
    """Accepts a signature only if the signature fixture holds it for that key and message."""

    def __init__(self):
        with open(os.path.join(W.FIX_DIR, "signatures.json"), encoding="ascii") as f:
            fx = json.load(f)
        self.keys = {k: bytes.fromhex(v) for k, v in fx["keys"].items()}
        self.table = {}
        for s in fx["signatures"]:
            self.table[(W.sha(bytes.fromhex(s["message"])), bytes.fromhex(s["signature"]))] = self.keys[s["seed"]]

    def __call__(self, message, key, sig):
        return key is not None and self.table.get((W.sha(message), sig)) == key


class Manifest(unittest.TestCase):
    def test_hashes_counts_and_partition(self):
        with open(os.path.join(VEC, "manifest.json"), encoding="ascii") as f:
            man = json.load(f)
        for name, meta in man["files"].items():
            with open(os.path.join(VEC, name), "rb") as f:
                data = f.read()
            self.assertEqual(W.sha(data).hex(), meta["sha256"], name)
        self.assertGreaterEqual(man["records"]["total"], 1500)
        for i in range(1, 21):
            self.assertGreaterEqual(man["records"]["perClass"]["I%02d" % i], 20)
        for row in man["operations"]:
            self.assertGreater(row["records"], 0, row)
            self.assertTrue(row["subject"] and row["milestone"] and row["gate"], row)

    def test_judged_in_names_an_existing_test_for_exactly_four_operations(self):
        with open(os.path.join(VEC, "manifest.json"), encoding="ascii") as f:
            man = json.load(f)
        repo = os.path.abspath(os.path.join(VEC, "..", ".."))
        judged = [(r["class"], r["op"], r["judged_in"]) for r in man["operations"] if "judged_in" in r]
        # The length of the list is part of the rule: another operation comes to the chief of staff.
        self.assertEqual(len(V.JUDGED_ELSEWHERE), 4)
        self.assertEqual(sorted(judged), sorted(V.JUDGED_ELSEWHERE))
        for cls, name, path in judged:
            self.assertTrue(os.path.isfile(os.path.join(repo, path)), (cls, name, path))

    def test_no_other_operation_may_carry_judged_in(self):
        with self.assertRaises(AssertionError):
            V.op("I01", "an_operation_that_is_not_listed", "subject", "G-VEC", "doc", judged_in="packages/indexer/tests/x.rs")
        with self.assertRaises(AssertionError):
            V.op("I20", "another_operation", "subject", "G-API", "doc", judged_in="packages/indexer/tests/x.rs")
        # An operation of the list with the file of another is refused as well.
        with self.assertRaises(AssertionError):
            V.op("I19", "reliability", "subject", "G-MEASURE", "doc",
                 judged_in="packages/indexer/tests/received_vectors.rs")

    def test_negative_records_in_the_listed_classes(self):
        for cls in ("I01", "I02", "I07", "I08", "I13", "I16", "I17"):
            neg = [r for r in records(cls)[1] if "refusal" in r["output"]]
            self.assertTrue(neg, cls)

    def test_every_record_has_exactly_five_fields(self):
        for i in range(1, 21):
            for r in records("I%02d" % i)[1]:
                self.assertEqual(sorted(r), ["class", "input", "note", "op", "output"])


def json_objects(node):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from json_objects(v)
    elif isinstance(node, list):
        for v in node:
            yield from json_objects(v)


class Codec(unittest.TestCase):
    def test_bech32m_and_addresses(self):
        for r in by_op("I01", "bech32m_decode"):
            out = r["output"]
            if "refusal" in out:
                self.assertEqual(code_of(lambda: B.decode(r["input"]["text"])), out["refusal"])
            else:
                hrp, data = B.decode(r["input"]["text"])
                self.assertEqual((hrp, data), (out["hrp"], out["data"]))
        for r in by_op("I01", "address_from_key"):
            key = bytes.fromhex(r["input"]["public_key"])
            self.assertEqual(A.address(2, key).hex(), r["output"]["address"])
            self.assertEqual(A.key_id(2, key).hex(), r["output"]["key_id"])
            self.assertEqual(A.node_id(2, key).hex(), r["output"]["node_id"])
        for r in by_op("I01", "address_text_parse"):
            i, out = r["input"], r["output"]
            c = code_of(lambda: A.parse_address_text(i["text"], i["network_prefix"]))
            if "refusal" in out:
                self.assertEqual(c, out["refusal"], i["text"])
            else:
                self.assertEqual(A.parse_address_text(i["text"], i["network_prefix"]).hex(), out["address"])

    def test_transactions_through_both_codecs(self):
        for r in by_op("I02", "tx_decode") + by_op("I13", "tx_static_refusal"):
            t = bytes.fromhex(r["input"]["t"])
            out = r["output"]
            code = None
            try:
                tx = M.decode_t(t)
                M.Model(Config()).check_stateless(tx)
            except Refusal as e:
                code = e.code
            self.assertEqual(code, out.get("refusal"), r["note"])
            # the second reading refuses with the same code wherever the model refuses at decoding
            code2 = code_of(lambda: E.decode_tx(t))
            if code is not None and code2 is not None:
                self.assertEqual(code2, code, r["note"])
            if code is None:
                self.assertIsNone(code2, r["note"])
            if "refusal" not in out:
                self.assertEqual(M.encode_t(tx, None), t)
                self.assertEqual(M.txid_of(M.encode_u(tx, None)).hex(), out["txid"])
                d = E.decode_tx(t)    # the second reading covers every operation
                self.assertEqual(d.txid.hex(), out["txid"])
                self.assertEqual(d.signatures, M.signature_count(tx), r["note"])
        for r in by_op("I02", "tx_encode"):
            tx = R.tx_from_fields(r["input"]["fields"])
            t = M.encode_t(tx, None)
            self.assertEqual(t.hex(), r["output"]["t"], r["note"])
            self.assertEqual(M.txid_of(M.encode_u(tx, None)).hex(), r["output"]["txid"])
            self.assertEqual(len(t), r["output"]["length"])

    def test_json_forms(self):
        for r in by_op("I15", "tx_from_json"):
            out = r["output"]
            c = code_of(lambda: R.from_submit(r["input"]["json"], r["input"]["network_prefix"]))
            self.assertEqual(c, out.get("refusal"), r["note"])
            if c is None:
                _tx, raw = R.from_submit(r["input"]["json"], r["input"]["network_prefix"])
                self.assertEqual(raw.hex(), out["t"])
        for r in by_op("I15", "tx_to_json"):
            tx = M.decode_t(bytes.fromhex(r["input"]["t"]))
            self.assertEqual(R.to_submit(tx, r["input"]["network_prefix"]), r["output"]["json"])

    def test_signing_messages(self):
        for r in by_op("I03", "signing_message"):
            i = r["input"]
            m = T.sm(i["tag"], int(i["chain_id"]), bytes.fromhex(i["context"]), bytes.fromhex(i["digest"]))
            self.assertEqual(m.hex(), r["output"]["message"])
        for r in by_op("I03", "tx_signing_message"):
            i = r["input"]
            tx = M.decode_t(bytes.fromhex(i["t"]))
            txid = M.txid_of(M.encode_u(tx, None))
            self.assertEqual(E.tx_signing_message(txid, int(i["chain_id"]), bytes.fromhex(i["context"])).hex(), r["output"]["message"])
        fx = FixtureVerifier()
        for r in by_op("I03", "signature_verify"):
            i = r["input"]
            self.assertTrue(fx(bytes.fromhex(i["message"]), bytes.fromhex(i["public_key"]), bytes.fromhex(i["signature"])))
            self.assertEqual(r["output"], {"valid": True})

    def test_headers_and_blocks(self):
        for r in by_op("I04", "header_decode"):
            i = r["input"]
            raw = bytes.fromhex(i["header"])
            # blocks.md order: the version byte, the 249 bytes, the reserved fields, then bytes left over
            reader = E.Reader(raw)
            c = code_of(lambda: E.read_header(reader, tuple(i["listed_versions"])))
            if c is None and reader.left():
                c = "trailing_bytes"
            self.assertEqual(c, r["output"].get("refusal"), r["note"])
            if c is None:
                self.assertEqual(E.block_id(raw).hex(), r["output"]["block_id"])
        for r in by_op("I04", "block_decode"):
            raw = bytes.fromhex(r["input"]["block"])
            c = code_of(lambda: E.decode_block(raw))
            self.assertEqual(c, r["output"].get("refusal"), r["note"])
        for r in by_op("I04", "block_roots"):
            ts = [bytes.fromhex(t) for t in r["input"]["transactions"]]
            txs = [M.decode_t(t) for t in ts]
            ids = [M.txid_of(M.encode_u(x, None)) for x in txs]
            self.assertEqual(MK.payload_root(ids).hex(), r["output"]["payload_root"])
            self.assertEqual(MK.witness_root([t[len(M.encode_u(x, None)):] for t, x in zip(ts, txs)]).hex(), r["output"]["witness_root"])

    def test_hashes_roots_and_numbers(self):
        for r in by_op("I05", "economics_hash"):
            i = r["input"]
            ds = [(bytes.fromhex(d["address"]), int(d["amount"])) for d in i["donations"]]
            self.assertEqual(M.economics_hash(int(i["burned_fees"]), ds, bytes.fromhex(i["producer"]), int(i["forger_payout"])).hex(),
                             r["output"]["hash"])
        for r in by_op("I06", "merkle_root"):
            self.assertEqual(MK.root([bytes.fromhex(x) for x in r["input"]["items"]]).hex(), r["output"]["root"])
            self.assertEqual(M.merkle_root([bytes.fromhex(x) for x in r["input"]["items"]]).hex(), r["output"]["root"])
        for r in by_op("I06", "merkle_verify"):
            i = r["input"]
            proof = [(s, bytes.fromhex(h)) for s, h in i["proof"]]
            self.assertEqual(MK.verify_inclusion(bytes.fromhex(i["item"]), proof, bytes.fromhex(i["root"])), r["output"]["valid"])
        for r in by_op("I09", "fee_floor"):
            i = r["input"]
            c = code_of(lambda: E.fee_floor(i["length"], i["signatures"], i["addon_bytes"], int(i["min_fee"]), i["allowance"]))
            if "refusal" in r["output"]:
                self.assertEqual(c, r["output"]["refusal"])
            elif "operation" not in i:
                self.assertEqual(str(E.fee_floor(i["length"], i["signatures"], i["addon_bytes"], int(i["min_fee"]), i["allowance"])),
                                 r["output"]["fee"])
        for r in by_op("I14", "amount_text_parse"):
            c = code_of(lambda: E.parse_amount_text(r["input"]["text"]))
            self.assertEqual(c, r["output"].get("refusal"))
        for r in by_op("I10", "ceremony_id"):
            i = r["input"]
            c = code_of(lambda: E.ceremony_id(int(i["chain_id"]), i["network_name"], i["epoch"], bytes.fromhex(i["nonce"])))
            if c is None:
                self.assertEqual(E.ceremony_id(int(i["chain_id"]), i["network_name"], i["epoch"], bytes.fromhex(i["nonce"])).hex(),
                                 r["output"]["ceremony_id"])
            else:
                self.assertEqual(c, r["output"]["refusal"])

    def test_the_remaining_operations_are_read_back(self):
        """Operations that no other test of this file reads: each is judged again by code that did not make the
        record (the encoders of enc, tags and address, or the specification's own arithmetic)."""
        for r in by_op("I01", "address_text_encode"):
            i = r["input"]
            self.assertEqual(A.address_text(bytes.fromhex(i["address"]), i["prefix"]), r["output"]["text"])
        for r in by_op("I03", "pop_signing_message"):
            i = r["input"]
            key = bytes.fromhex(i["public_key"])
            self.assertEqual(E.pop_digest(i["role"], bytes.fromhex(i["account"]), int(i["nonce"]), 2, key).hex(), r["output"]["digest"])
            self.assertEqual(E.pop_signing_message(i["role"], bytes.fromhex(i["account"]), int(i["nonce"]), 2, key,
                                                   int(i["chain_id"]), bytes.fromhex(i["context"])).hex(), r["output"]["message"])
        for r in by_op("I03", "name_transfer_signing_message"):
            i = r["input"]
            m = E.name_transfer_signing_message(i["name"], bytes.fromhex(i["holder"]), bytes.fromhex(i["recipient"]),
                                                int(i["holder_nonce"]), i["expiry"], int(i["chain_id"]), bytes.fromhex(i["context"]))
            self.assertEqual(m.hex(), r["output"]["message"])
        for r in by_op("I03", "message_signing_message"):
            i = r["input"]
            self.assertEqual(E.message_digest(i["text"]).hex(), r["output"]["digest"])
            self.assertEqual(E.message_signing_message(i["text"], int(i["chain_id"]), bytes.fromhex(i["context"])).hex(), r["output"]["message"])
        for r in by_op("I03", "witness_encode"):
            ents = [(e["member"], bytes.fromhex(e["public_key"]) if e["public_key"] else None, bytes.fromhex(e["signature"]))
                    for e in r["input"]["entries"]]
            w = E.encode_witness(ents)
            self.assertEqual(w.hex(), r["output"]["witness"])
            self.assertEqual(len(w), r["output"]["length"])
        for r in by_op("I02", "tx_id"):
            self.assertEqual(E.txid(bytes.fromhex(r["input"]["u"])).hex(), r["output"]["txid"])
        for r in by_op("I04", "header_encode"):
            f = r["input"]["fields"]
            h = {k: (bytes.fromhex(v) if isinstance(v, str) and k in ("previous_block", "payload_root", "witness_root", "economics_hash",
                                                                         "producer", "validator_set_hash") else v) for k, v in f.items()}
            h.update({k: int(h[k]) for k in ("total_fee", "reward") if isinstance(h.get(k), str)})
            raw = E.encode_header(h)
            self.assertEqual(raw.hex(), r["output"]["header"])
            self.assertEqual(E.block_id(raw).hex(), r["output"]["block_id"])
            self.assertEqual(len(raw), r["output"]["length"])
        cfg = Config()
        for r in by_op("I05", "reward_tier"):
            i = r["input"]
            want = cfg.reward_secondary if i["produced_before"] else cfg.reward_tiers[cfg.tier(i["rank"])]
            self.assertEqual(str(want), r["output"]["reward"])
            # and from the text of economics.md: tiers of 10, 11, 11, 11 and 10 seats, 1.8 to 2.2 ROOT
            if not i["produced_before"]:
                tenths = 18 + sum(1 for edge in (10, 21, 32, 43) if i["rank"] > edge)
                self.assertEqual(r["output"]["reward"], str(tenths * 10 ** 17))
        for r in by_op("I06", "merkle_proof"):
            items = [bytes.fromhex(x) for x in r["input"]["items"]]
            proof = [(side, bytes.fromhex(h)) for side, h in r["output"]["proof"]]
            self.assertEqual(MK.root(items).hex(), r["output"]["root"])
            self.assertTrue(MK.verify_inclusion(items[r["input"]["index"]], proof, bytes.fromhex(r["output"]["root"])))
        for r in by_op("I08", "vote_split"):
            bal, bps = int(r["input"]["balance"]), r["input"]["basis_points"]
            floors = [bal * bp // 10_000 for bp in bps]
            left = bal - sum(floors)
            want = [f + (1 if i < left else 0) for i, f in enumerate(floors)]       # the leftover units go to the first entries
            self.assertEqual([int(x) for x in r["output"]["shares"]], want)
            self.assertEqual(sum(want), bal * sum(bps) // 10_000 if sum(bps) == 10_000 else sum(want))
        for r in by_op("I14", "amount_text_format"):
            v = int(r["input"]["amount"])
            self.assertEqual(E.amount_text(v), r["output"]["text"])
            self.assertEqual(E.u128(v).hex(), r["output"]["le16"])
        for r in by_op("I16", "version_listed"):
            i = r["input"]
            ok = i["version"] in i["listed"]
            self.assertEqual(r["output"], {"accepted": True} if ok else {"refusal": "header_version_unlisted" if i["kind"] == "header" else "format_unlisted"})
        for r in by_op("I16", "donations_load"):
            ds = [(bytes.fromhex(d["address"]), d["basis_points"]) for d in r["input"]["donations"]]
            c = code_of(lambda: Config(donations=ds).validate())
            self.assertEqual(c, r["output"].get("refusal"), r["note"])
        for r in by_op("I16", "milestones_load"):
            c = code_of(lambda: CF.parse_milestones(json.dumps({"milestones": r["input"]["milestones"]}), "tice"))
            self.assertEqual(c, r["output"].get("refusal"), r["note"])
        self.assertEqual(len(by_op("I16", "milestones_load")), 7)
        for r in by_op("I12", "forging_order"):
            order, rej = R.forging_order_ref(r["input"]["seats"], r["input"]["round"])
            self.assertEqual((order, rej), (r["output"]["order"], r["output"]["rejected_draws"]), r["note"])
        self.assertTrue(any(r["output"]["rejected_draws"] for r in by_op("I12", "forging_order")))

    def test_every_signature_belongs_to_its_key_and_its_message(self):
        """No record carries a signature that does not belong to the key beside it or to the bytes it covers
        (the fixture records, for every signature, the seed that made it and the message it covers)."""
        fx = json.load(open(os.path.join(VEC, "fixtures", "signatures.json"), encoding="ascii"))
        by_sig = {s["signature"]: s for s in fx["signatures"]}
        key_of = fx["keys"]
        seen = {"entries": 0, "messages": 0}

        def check_entry(member_key_hex, sig_hex, tail_hex, where):
            s = by_sig.get(sig_hex)
            self.assertIsNotNone(s, "signature not in the fixture: " + where)
            if member_key_hex:
                self.assertEqual(key_of[s["seed"]], member_key_hex, "key is not the signer's: " + where)
                seen["entries"] += 1
            if tail_hex is not None:
                self.assertTrue(s["message"].endswith(tail_hex), "signature is for another message: " + where)
                seen["messages"] += 1

        for cls, op in (("I02", "tx_decode"), ("I13", "tx_static_refusal")):
            for r in by_op(cls, op):
                t = bytes.fromhex(r["input"]["t"])
                try:
                    tx = M.decode_t(t)
                except Refusal:
                    continue
                if not tx.witness or tx.kind == M.GENESIS_ISSUE:
                    continue
                txid = M.txid_of(M.encode_u(tx, None)).hex()
                for e in tx.witness:
                    if e.sig is None:
                        continue
                    check_entry(e.key.hex() if e.key else None, e.sig.hex(), txid, cls + " " + r["note"])
        for cls in ("I04", "I13", "I07", "I08", "I17", "I18"):
            for r in records(cls)[1]:
                raw_hex = r["input"].get("block")
                if not raw_hex or "refusal" in r["output"] and r["op"] == "block_decode":
                    continue
                raw = bytes.fromhex(raw_hex)
                try:
                    d = E.decode_block(raw)
                except E.Refusal:
                    continue
                if d["signature"] is not None:
                    check_entry(None, d["signature"].hex(), d["block_id"].hex(), cls + " " + r["note"])
        # the genesis and chain files: every transaction's signatures and every block's signature
        for name in ("tour", "donations", "devnet-53", "gaps"):
            with open(os.path.join(VEC, "genesis", name + ".json"), encoding="ascii") as f:
                raws = [bytes.fromhex(json.load(f)["block"])]
            with open(os.path.join(VEC, "chains", name + ".json"), encoding="ascii") as f:
                raws += [bytes.fromhex(x) for x in json.load(f)["blocks"]]
            for n, raw in enumerate(raws):
                d = E.decode_block(raw)
                if d["signature"] is not None:
                    check_entry(None, d["signature"].hex(), d["block_id"].hex(), "%s block %d" % (name, n + 2))
                for frame in d["frames"]:
                    tx = M.decode_t(frame)
                    if tx.kind == M.GENESIS_ISSUE:
                        continue
                    txid = M.txid_of(M.encode_u(tx, None)).hex()
                    for e in tx.witness:
                        check_entry(e.key.hex() if e.key else None, e.sig.hex(), txid, "%s tx in block %d" % (name, n + 1))
        # the JSON forms: a key beside a signature
        for r in by_op("I15", "tx_from_json") + by_op("I15", "tx_to_json"):
            for doc in (r["input"], r["output"]):
                for obj in json_objects(doc):
                    if isinstance(obj.get("signature"), str) and obj["signature"] in by_sig:
                        s = by_sig[obj["signature"]]
                        if obj.get("public_key"):
                            self.assertEqual(key_of[s["seed"]], obj["public_key"], r["note"])
                            seen["entries"] += 1
        self.assertGreater(seen["entries"], 150)
        self.assertGreater(seen["messages"], 300)

    def test_memos_reliability_received(self):
        for r in by_op("I19", "declaration_memo"):
            self.assertEqual(R.memo_verdict(r["input"]["memo"]), r["output"])
        spec = by_op("I19", "reliability")[0]
        self.assertEqual(spec["output"]["ppm"], 999500)  # the specification's own worked figure
        self.assertEqual(by_op("I19", "reliability")[1]["output"]["reason"], "insufficient_history")
        for r in by_op("I19", "terms_effective"):
            self.assertEqual(R.terms_effective(r["input"]["declared_seconds"], r["input"]["interval_days"]),
                             r["output"]["effective_seconds"])


def parse_block(raw):
    """A block above height 1 as the model's object, read by the second implementation's framing
    (all lengths, then the transactions)."""
    d = E.decode_block(raw)
    h = M.decode_header(d["header_bytes"])
    return M.Block(h, M.block_witness(d["signature"]), [M.decode_t(f) for f in d["frames"]])


def config_from_dict(c):
    """The milestone values of a genesis file (World.config_dict of the generator) as a Config."""
    return Config(
        chain_id=c["chain_id"], active_validators=c["active_validators"], block_time=c["block_time"],
        max_transactions=c["max_transactions"], max_payload=c["max_payload"], max_tx_bytes=c["max_tx_bytes"],
        reward_tiers=tuple(int(x) for x in c["reward_tiers"]), reward_secondary=int(c["reward_secondary"]),
        donations=[(bytes.fromhex(a), bp) for a, bp in c["donations"]], fee_basis_points=c["fee_basis_points"],
        burn_minimum=int(c["burn_minimum"]), vote_min_entries=c["vote_min_entries"], vote_max_entries=c["vote_max_entries"],
        vote_max_bp=c["vote_max_bp"], vote_max_content=c["vote_max_content"], supply_threshold_bp=c["supply_threshold_bp"],
        multisig_max_keys=c["multisig_max_keys"], min_fee=int(c["min_fee"]), witness_allowance=c["witness_allowance"],
        addon_bytes={tuple(int(x) for x in k.split(",")): v for k, v in c["addon_bytes"].items()},
        revoke_delay=c["revoke_delay"], reserved_names=frozenset(c["reserved_names"]), banned_roots=tuple(c["banned_roots"]),
        genesis_supply=int(c["genesis_supply"]))


def load_chain(name):
    """The genesis and the chain files read back into a state and blocks, with the fixture verifier."""
    with open(os.path.join(VEC, "genesis", name + ".json"), encoding="ascii") as f:
        g = json.load(f)
    with open(os.path.join(VEC, "chains", name + ".json"), encoding="ascii") as f:
        c = json.load(f)
    cfg = config_from_dict(g["config"])
    model = M.ChainModel(cfg, FixtureVerifier())
    raw = bytes.fromhex(g["block"])
    txs = [M.decode_t(f) for f in E.decode_block(raw)["frames"]]
    ceremony = bytes.fromhex(g["ceremony_id"])
    st, block = model.apply_genesis(txs, ceremony)
    assert block.encode(SigContext(cfg.chain_id, ceremony)) == raw
    blocks = []
    for hx in c["blocks"]:
        raw_b = bytes.fromhex(hx)
        blocks.append(parse_block(raw_b))
    return model, st, blocks


class HexadecimalText(unittest.TestCase):
    """primitives.md, Hexadecimal text: characters first, then the length of a fixed-size field."""

    def code(self, text, length=None):
        try:
            R._hex(text, length)
        except R.Refusal as e:
            return e.code
        return None

    def test_fixed_size_fields(self):
        for text, want in (("00" * 32, None), ("0" * 63, "bad_length"), ("0" * 65, "bad_length"),
                           ("00" * 31, "bad_length"), ("", "bad_length"), ("00" * 33, "bad_length"),
                           ("0G" + "00" * 31, "bad_hex"), ("A0" + "00" * 31, "bad_hex"),
                           ("0" * 63 + "A", "bad_hex"), ("0" * 63 + "\n", "bad_hex"),
                           ("0x" + "0" * 62, "bad_hex"), ("0" * 63 + "g", "bad_hex")):
            self.assertEqual(self.code(text, 32), want, text)
        self.assertEqual(R._hex("ab" * 32, 32), bytes([0xAB]) * 32)

    def test_variable_size_fields(self):
        self.assertIsNone(self.code("", None))
        self.assertIsNone(self.code("00ff", None))
        self.assertEqual(self.code("0", None), "bad_hex")
        self.assertEqual(self.code("000", None), "bad_hex")
        self.assertEqual(self.code("0F", None), "bad_hex")

    def test_the_stored_asset_id_records_follow_the_rule(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "vectors", "id", "I14.jsonl")
        seen = 0
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                rec = json.loads(line)
                if rec.get("op") != "asset_id_parse":
                    continue
                seen += 1
                want = rec["output"].get("refusal")
                self.assertEqual(self.code(rec["input"]["text"], 32), want, rec["input"]["text"])
        self.assertGreaterEqual(seen, 12)


class Scenarios(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.chains = {n: load_chain(n) for n in ("tour", "donations", "devnet-53", "gaps")}

    def states(self, name):
        model, st, blocks = self.chains[name]
        out = [st]
        for b in blocks:
            st, _ = model.apply_block(st, b)
            out.append(st)
        return out

    def test_chain_replay_digests(self):
        for r in by_op("I12", "chain_replay"):
            name, n = r["input"]["chain"], r["input"]["heights"]
            model, st, blocks = self.chains[name]
            cd = M.ChainDigest()
            sts = [st]
            cd.update(st)
            for b in blocks[: n - 1]:
                st, _ = model.apply_block(st, b)
                sts.append(st)
                cd.update(st)
            for step, s_ in zip(r["output"]["steps"], sts):
                self.assertEqual(step["block_id"], s_.last_id.hex())
                self.assertEqual(step["csd2_height_digest"], M.csd2(s_).height_digest.hex())
            self.assertEqual(r["output"]["steps"][-1]["csd2_chain_digest"], cd.value.hex())
            self.assertEqual(r["output"]["steps"][-1]["supply"]["hosted"], str(sts[-1].supply[M.ROOT]["hosted"]))

    def test_block_apply_records(self):
        cache = {}
        for cls in ("I07", "I08", "I13", "I17", "I18"):
            for r in by_op(cls, "block_apply"):
                name, at = r["input"]["chain"], r["input"]["after_height"]
                if name not in cache:
                    cache[name] = self.states(name)
                st = cache[name][at - 1]
                model = self.chains[name][0]
                raw = bytes.fromhex(r["input"]["block"])
                blk = parse_block(raw)
                try:
                    new, res = model.apply_block(st, blk)
                    got = {"accepted": True, "block_id": res.block_id.hex(), "csd2_height_digest": M.csd2(new).height_digest.hex()}
                except Refusal as e:
                    got = {"refusal": e.code}
                self.assertEqual(got, r["output"], "%s: %s" % (cls, r["note"]))

    def test_the_supply_is_conserved_at_every_height(self):
        for name in self.chains:
            for st in self.states(name):
                self.assertEqual(st.supply[M.ROOT]["hosted"], sum(a.balances.get(M.ROOT, 0) for a in st.accounts.values()))
                self.assertEqual(st.supply[M.ROOT]["hosted"], st.supply[M.ROOT]["issued"] - st.supply[M.ROOT]["burned"])

    def test_the_devnet_genesis_is_rebuilt_from_the_signature_fixture(self):
        from idref import genesis as G
        with open(os.path.join(VEC, "genesis-devnet-signatures.json"), encoding="ascii") as f:
            fix = json.load(f)
        res = G.rebuild(G.inputs_from_fixture(fix, bytes.fromhex(fix["ceremonyNonce"]), epoch=fix["epoch"]))
        with open(os.path.join(VEC, "genesis", "devnet-53.json"), encoding="ascii") as f:
            g = json.load(f)
        self.assertEqual(res.raw.hex(), g["block"])
        self.assertEqual(res.block_id.hex(), g["genesis_hash"])
        self.assertEqual(len(res.block.txs), 54)
        self.assertEqual(g["ceremony_id"][:8], "73d16725")  # the specification's own ceremony id


class Fixtures(unittest.TestCase):
    def test_the_seed_fixture_is_recomputed_from_the_public_phrase(self):
        from idref import derive as D
        with open(os.path.join(W.DEVNET_DIR, "devnet-seeds.json"), encoding="ascii") as f:
            got = json.load(f)
        self.assertEqual(D.compare_fixture(D.devnet_fixture(W.DEVNET_PHRASE), got), [])
        self.assertTrue(D.all_seeds_distinct(got))
        self.assertEqual(len(got["validators"]), 53)

    def test_the_fixture_holds_a_key_for_every_seed_it_uses(self):
        with open(os.path.join(W.FIX_DIR, "signatures.json"), encoding="ascii") as f:
            fx = json.load(f)
        seeds = W.Seeds()
        for label, key in fx["keys"].items():
            self.assertEqual(len(key), 2 * 1952, label)
            seeds.get(label)
        labels = {s["seed"] for s in fx["signatures"]}
        self.assertTrue(labels <= set(fx["keys"]))


if __name__ == "__main__":
    unittest.main()
