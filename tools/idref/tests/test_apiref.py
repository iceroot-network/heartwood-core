"""Tests of the node API's reference (idref.apiref) and of the route corpus made from it (idref.apicorpus).

Run from tools/idref:   python3 -B -m unittest discover -s tests -p 'test_apiref.py'

The reference answers are computed from the rules model over three stored chains of vectors/id. Its
expected values here come from the specification text (the error table, the registry, the worked fee
example) or from the checks C1 to C6 of api.md section 7.3, computed over the answers of every block.
The tests write no tampered, invalid or missing signature and no malformed request: the refusals they
read are ordinary ones (an unknown name, a page over the limit, the wrong network).
"""

import json
import os
import re
import sys
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from idref import apicorpus as C  # noqa: E402
from idref import apiref as R  # noqa: E402
from idref import config as CF  # noqa: E402
from idref import model as M  # noqa: E402

SPEC = R.SPEC_DIR


class Specification(unittest.TestCase):
    def test_the_error_table_has_the_rows_of_section_3(self):
        self.assertEqual(len(R.ERRORS), 24)
        self.assertEqual(R.ERRORS["rate_limited"], (5000, 429, True))
        self.assertEqual(R.ERRORS["block_not_found"], (2000, 404, True))
        self.assertEqual(R.ERRORS["invalid_request"], (1000, 400, False))

    def test_the_operation_names_are_the_registry_of_operations_md(self):
        with open(os.path.join(SPEC, "operations.md"), encoding="utf-8") as f:
            text = f.read()
        rows = re.findall(r"^\| (\d+) / (\d+) \| `(\w+)` \|", text, re.M)
        # The asset release's operations (group 3, assets.md) are the named skip list: this model carries the
        # operations of the release before it, so they are left out until the model takes them in.
        asset_release = {(int(g), int(t)): n for g, t, n in rows if int(g) == 3}
        self.assertTrue(asset_release, "operations.md lists the asset operations of group 3")
        registry = {(int(g), int(t)): n for g, t, n in rows if int(g) != 3}
        self.assertEqual(registry, M.TYPE_NAMES)
        # EVIDENCE is listed only by a network that enforces finality; the model's never does.
        listed = [registry[k] for k in sorted(registry) if registry[k] != "EVIDENCE"]
        self.assertEqual(len(registry), 14)
        self.assertEqual(R.OPERATION_TYPES[:13], listed)
        self.assertEqual(R.OPERATION_TYPES[13:], ["FEE", "REWARD", "DONATION"])

    def test_the_fee_example_of_section_4_5(self):
        w = types.SimpleNamespace(cfg=M.Config())
        self.assertEqual(R.fee_floor_units(w, "TRANSFER", 5426, 1), 1298)
        self.assertEqual(1298 * w.cfg.min_fee, 40_562_500_000_000_000)
        self.assertEqual(R.fee_floor_units(w, "BURN", 300, 1), 0)
        self.assertEqual(R.fee_floor_units(w, "VALIDATOR_RESIGN", 300, 1), 0)

    def test_every_error_the_reference_returns_is_in_the_table(self):
        w = R.load_world("donations")
        h = R.Harness()
        net = R.network_identifier(w)
        for path, req in (("/block", {"block_identifier": {"index": 99}}), ("/name", {"name": "nobodyatall"}),
                          ("/asset", {"asset_id": C.OTHER_ASSET}), ("/mempool", {"limit": 101})):
            status, body = R.answer(w, h, path, dict(req, network_identifier=net))
            code, http, retriable = R.ERRORS[body["message"]]
            self.assertEqual((body["code"], status, body["retriable"]), (code, http, retriable))


class StoredChains(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.worlds = {name: R.load_world(name) for name in C.CHAINS}

    def test_the_checks_of_section_7_3_hold_on_every_block(self):
        for name, w in self.worlds.items():
            R.check_data_model(w)
            self.assertGreater(len(w.blocks), 10, name)

    def test_the_milestone_entry_is_one_the_loader_accepts(self):
        for name, w in self.worlds.items():
            entry = R.milestone_entry(w.cfg)
            CF.check_entry(entry, "tice")
            self.assertEqual(len(CF.fingerprint(entry, "tice")), 32, name)

    def test_a_transfer_is_a_debit_and_a_credit_that_names_it(self):
        w = self.worlds["tour"]
        blk = next(b for b in w.blocks if any(t.tx.kind == M.TRANSFER for t in b.txs))
        rec = next(t for t in blk.txs if t.tx.kind == M.TRANSFER)
        ops = R.operations_of(rec.tx)
        fee = 1 if rec.tx.fee > 0 else 0
        self.assertEqual(len(ops), fee + 2 * len(rec.tx.body["lines"]))
        for i in range(fee, len(ops), 2):
            self.assertEqual(ops[i]["type"], "TRANSFER")
            self.assertTrue(ops[i]["amount"]["value"].startswith("-"))
            self.assertEqual(ops[i + 1]["related_operations"], [{"index": i}])

    def test_the_block_level_transaction_carries_the_credits(self):
        w = self.worlds["donations"]
        blk = w.blocks[1]
        credits = R.block_level(w, blk)
        kinds = [op["type"] for op in credits["operations"]]
        self.assertEqual(kinds, ["DONATION"] * len(blk.donations) + ["REWARD"])
        self.assertEqual(credits["metadata"], {"kind": "block", "position": len(blk.txs)})
        self.assertIsNone(R.block_level(w, w.blocks[0]))  # the genesis block has no credits

    def test_the_snapshot_of_the_round_ranks_every_active_validator(self):
        w = self.worlds["devnet-53"]
        snap = w.snapshot()
        active = [a for a, v in w.state.validators.items() if v.status == 0]
        self.assertEqual(sorted(snap.entries), sorted(active))
        self.assertEqual(sorted(e["rank"] for e in snap.entries.values()), list(range(1, len(active) + 1)))

    def test_a_voter_above_the_threshold_does_not_count(self):
        w = self.worlds["devnet-53"]
        h = R.Harness()
        net = R.network_identifier(w)
        counts = []
        for addr, v in w.state.validators.items():
            status, body = R.answer(w, h, "/validator/voters",
                                    {"network_identifier": net, "validator_identifier": {"name": R.name_text(v.name)}})
            self.assertEqual(status, 200)
            counts += [row["counts"] for row in body["voters"]]
        self.assertIn(False, counts)
        self.assertIn(True, counts)


class Corpus(unittest.TestCase):
    def test_the_files_are_what_the_generator_makes(self):
        for name in C.CHAINS:
            path = os.path.join(C.OUT_DIR, name + ".jsonl")
            with open(path, encoding="ascii") as f:
                self.assertEqual(f.read(), C.render(name), name)

    def test_every_case_is_a_well_formed_request_or_an_ordinary_refusal(self):
        for name in C.CHAINS:
            with open(os.path.join(C.OUT_DIR, name + ".jsonl"), encoding="ascii") as f:
                lines = [json.loads(x) for x in f.read().splitlines()]
            meta, cases = lines[0]["meta"], lines[1:]
            self.assertEqual(meta["cases"], len(cases))
            self.assertGreater(len(cases), 100)
            ids = [c["id"] for c in cases]
            self.assertEqual(len(ids), len(set(ids)), "case names are unique")
            for c in cases:
                self.assertIn(c["method"], ("POST", "GET"))
                self.assertTrue(c["path"].startswith("/api/"))
                self.assertIn("response" if "check" not in c else "check", c)
                body = json.dumps(c.get("request", {}))
                # no run of one repeated byte longer than the 64 digits of an identifier, no junk body
                self.assertNotRegex(body, r"(.)\1{64,}")
                if "request" in c:
                    self.assertIsInstance(c["request"], dict)

    def test_the_corpus_covers_every_route_of_the_relay(self):
        paths = set(R.ROUTE_FIELDS)
        for name in C.CHAINS:
            with open(os.path.join(C.OUT_DIR, name + ".jsonl"), encoding="ascii") as f:
                cases = [json.loads(x) for x in f.read().splitlines()[1:]]
            seen = {c["path"][len("/api"):] for c in cases}
            self.assertFalse(paths - seen, "%s: routes without a case: %s" % (name, sorted(paths - seen)))
            self.assertIn("/api.json", seen)

    def test_the_finality_routes_answer_not_enforced_on_every_corpus_chain(self):
        # No corpus chain sets finality.rulesFrom: the stall, validator and election answers are the
        # stamp and enforced: false, the evidence answer an empty list, the configuration answer
        # names no value of the rules.
        for name in C.CHAINS:
            with open(os.path.join(C.OUT_DIR, name + ".jsonl"), encoding="ascii") as f:
                cases = [json.loads(x) for x in f.read().splitlines()[1:]]
            for c in cases:
                path = c["path"][len("/api"):]
                if not path.startswith("/finality/") or c["status"] != 200 or path == "/finality/status":
                    continue
                members = set(c["response"]) - {"block_identifier", "timestamp"}
                if path == "/finality/configuration":
                    self.assertEqual(members, {"rules_from", "rules_from_height"}, c["id"])
                    self.assertFalse(c["response"]["rules_from"], c["id"])
                elif path == "/finality/evidence":
                    self.assertEqual(members, {"evidence", "total_count"}, c["id"])
                    self.assertEqual((c["response"]["evidence"], c["response"]["total_count"]), ([], 0), c["id"])
                else:
                    self.assertEqual(members, {"enforced"}, c["id"])
                    self.assertFalse(c["response"]["enforced"], c["id"])
            refused = {c["id"].split("/", 1)[1]: c["response"].get("message") for c in cases
                       if c["path"].startswith("/api/finality/") and c["status"] != 200}
            self.assertEqual(refused.get("finality/validator-unknown"), "validator_not_found", name)
            self.assertEqual(refused.get("finality/election-limit-zero"), "invalid_request", name)
            self.assertEqual(refused.get("finality/evidence-unknown"), "validator_not_found", name)
            self.assertEqual(refused.get("finality/evidence-limit-zero"), "invalid_request", name)

    def test_the_evidence_route_judges_the_identifier_before_the_page(self):
        # A request with an empty identifier and a page out of range is refused for the identifier;
        # with a well-formed but unknown identifier, the page is judged before the lookup.
        for name in C.CHAINS:
            w = R.load_world(name)
            net = R.network_identifier(w)
            status, body = R.answer(w, R.Harness(), "/finality/evidence",
                                    {"network_identifier": net, "validator_identifier": {}, "limit": 0})
            self.assertEqual((status, body["message"], body.get("details")),
                             (400, "invalid_request",
                              {"refusal": "missing_field", "field": "validator_identifier.name"}), name)
            status, body = R.answer(w, R.Harness(), "/finality/evidence",
                                    {"network_identifier": net, "validator_identifier": {"name": "nobodyatall"},
                                     "limit": 0})
            self.assertEqual((status, body["message"], body.get("details")),
                             (400, "invalid_request", {"refusal": "bad_number", "field": "limit"}), name)

    def test_every_spec_point_in_the_source_is_listed(self):
        with open(os.path.join(HERE, "..", "idref", "apiref.py"), encoding="utf-8") as f:
            used = {int(n) for n in re.findall(r"SPEC POINT (\d+)", f.read())}
        self.assertTrue(used <= set(R.SPEC_POINTS), used - set(R.SPEC_POINTS))


if __name__ == "__main__":
    unittest.main()
