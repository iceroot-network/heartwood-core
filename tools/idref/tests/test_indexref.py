"""Tests of the indexer's reference (idref.indexref) and of the route corpus made from it (idref.indexcorpus).

Run from tools/idref:   python3 -B -m unittest discover -s tests -p 'test_indexref.py'

The expected values come from the specification text (docs/spec/indexer.md) or from the stored chains.
The tests write no tampered, invalid or missing signature and no malformed request: the refusals they
read are ordinary ones (an unknown validator, a bound above the tip, the wrong network).
"""

import json
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from idref import apiref as R  # noqa: E402
from idref import indexcorpus as C  # noqa: E402
from idref import indexref as I  # noqa: E402


def ask(w, path, **fields):
    fields["network_identifier"] = R.network_identifier(w)
    return I.answer(w, path, fields)


class Holder:
    """An account as the count of voters reads it: a vote and a balance."""

    def __init__(self, balance, *entries):
        self.balance, self.vote = balance, list(entries)

    def root(self):
        return self.balance


class VotersOfARound(unittest.TestCase):
    """The voters of /validator/rounds are the accounts whose share toward the validator is above 0 (6.4)."""

    def test_an_account_whose_share_rounds_to_nothing_does_not_count(self):
        a, b, c, d = b"a", b"b", b"c", b"d"
        accounts = {
            a: Holder(1, (b"first", 5000), (b"second", 5000)),      # one unit: the split gives it to the first entry
            b: Holder(1_000, (b"first", 5000), (b"second", 5000)),
            c: Holder(0, (b"first", 10_000)),                       # no balance: no share
            d: Holder(7, (b"second", 10_000)),
        }
        counts = R.voters_by_name(accounts, lambda _addr: True, [])
        self.assertEqual(counts, {b"first": 2, b"second": 2})
        self.assertEqual(R.voters_by_name({a: accounts[a]}, lambda _addr: True, []), {b"first": 1})

    def test_accounts_above_the_threshold_and_validators_do_not_count(self):
        accounts = {b"x": Holder(5, (b"first", 10_000)), b"y": Holder(5, (b"first", 10_000)),
                    b"z": Holder(5, (b"first", 10_000))}
        counts = R.voters_by_name(accounts, lambda addr: addr != b"y", [b"z"])
        self.assertEqual(counts, {b"first": 1})


class Reference(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tour = R.load_world("tour")
        cls.devnet = R.load_world("devnet-53")

    def test_blocks_are_listed_newest_first_with_the_stamp_of_the_tip(self):
        status, body = ask(self.tour, "/search/blocks")
        self.assertEqual(status, 200)
        heights = [b["block_identifier"]["index"] for b in body["blocks"]]
        self.assertEqual(heights, list(range(self.tour.tip.height, 0, -1)))
        self.assertEqual(body["block_identifier"]["index"], self.tour.tip.height)
        self.assertEqual(body["total_count"], self.tour.tip.height)

    def test_a_search_with_max_block_below_the_tip_is_read_as_if_that_block_were_the_tip(self):
        w = self.tour
        mid = max(2, w.tip.height // 2)
        status, body = ask(w, "/search/transactions", max_block=mid)
        self.assertEqual(status, 200)
        self.assertEqual(body["block_identifier"]["index"], mid)
        for entry in body["transactions"]:
            height = entry["block_identifier"]["index"]
            self.assertLessEqual(height, mid)
            confirmations = entry["transaction"]["metadata"].get("confirmations")
            if confirmations is not None:
                self.assertEqual(confirmations, mid - height + 1)
        status, body = ask(w, "/search/blocks", max_block=0)
        self.assertEqual(body["block_identifier"]["index"], w.tip.height)
        self.assertEqual(body["total_count"], 0)

    def test_the_event_log_has_one_block_added_per_block_from_sequence_zero(self):
        status, body = ask(self.tour, "/events/blocks", offset=0, limit=100)
        self.assertEqual([e["sequence"] for e in body["events"]], list(range(self.tour.tip.height)))
        self.assertTrue(all(e["type"] == "block_added" for e in body["events"]))
        self.assertEqual(body["max_sequence"], self.tour.tip.height - 1)

    def test_the_round_snapshots_are_the_blocks_that_ended_the_round_before(self):
        w = self.tour
        addr = next(iter(sorted(w.state.validators)))
        status, body = ask(w, "/validator/rounds", validator_identifier={"address": R.addr_text(addr)})
        self.assertEqual(status, 200)
        seats = w.cfg.active_validators
        for entry in body["rounds"]:
            number = entry["round"]
            want = 1 if number == 1 else (number - 1) * seats
            self.assertEqual(entry["snapshot_block_identifier"]["index"], want)
        rounds = [e["round"] for e in body["rounds"]]
        self.assertEqual(rounds, sorted(rounds, reverse=True))
        self.assertTrue(set(rounds) <= set(w.model.snapshots))
        # only the rounds at whose snapshot the validator was active have an entry
        self.assertEqual(rounds, [n for n in sorted(w.model.snapshots, reverse=True)
                                  if addr in w.model.snapshots[n].entries])

    def test_the_received_table_of_a_producer_ends_with_the_reward_of_each_block(self):
        w = self.tour
        producer = w.blocks[1].header.producer
        status, body = ask(w, "/account/received", account_identifier={"address": R.addr_text(producer)},
                           kinds=["reward"])
        self.assertEqual(status, 200)
        paid = [b.height for b in w.blocks[1:] if b.header.producer == producer and b.payout > 0]
        self.assertEqual([r["block_identifier"]["index"] for r in body["rows"]], sorted(paid, reverse=True))
        self.assertTrue(all(r["kind"] == "reward" for r in body["rows"]))

    def test_the_ordinary_refusals_carry_the_codes_of_the_error_table(self):
        w = self.tour
        self.assertEqual(ask(w, "/search/blocks", max_block=w.tip.height + 1)[1]["message"], "indexer_behind")
        self.assertEqual(ask(w, "/search/votes", validator_identifier={"name": "nobodyatall"})[1]["message"],
                         "validator_not_found")
        status, body = ask(w, "/account/received", account_identifier={"address": R.addr_text(b"\x01" * 32)},
                           kinds=["gift"])
        self.assertEqual((status, body["details"]["field"]), (400, "kinds[0]"))
        other = {"blockchain": "iceroot", "network": "iceroot-other"}
        self.assertEqual(I.answer(w, "/search/blocks", {"network_identifier": other})[1]["message"],
                         "network_mismatch")

    def test_the_key_history_without_a_page_ends_after_1000_events(self):
        w = R.load_world("tour")
        account = sorted({e["account"] for e in C._key_holders(w)})[0]
        event = I.key_events(w, account)[0]
        who = {"account_identifier": C.ident_address(account)}
        for count in (1000, 1001):
            with mock.patch.object(I, "key_events", lambda _w, _account: [event] * count):
                _, whole = ask(w, "/account/keys", **who)
                _, rest = ask(w, "/account/keys", offset=1000, **who)
            self.assertEqual(len(whole["events"]), 1000)
            self.assertEqual((whole.get("total_count"), whole.get("next_offset")),
                             (None, None) if count == 1000 else (1001, 1000))
            self.assertEqual((len(rest["events"]), rest["total_count"]), (count - 1000, count))

    def test_a_vote_search_by_validator_finds_the_votes_that_name_it(self):
        w = self.devnet
        voters = [(b, r) for b in w.blocks for r in b.txs if r.tx.kind == I.VOTE]
        self.assertTrue(voters)
        name = voters[0][1].tx.body["entries"][0][0]
        status, body = ask(w, "/search/votes", validator_identifier={"name": R.name_text(name)})
        self.assertEqual(status, 200)
        want = [r.id.hex() for b, r in reversed(voters) if any(n == name for n, _ in r.tx.body["entries"])]
        self.assertEqual([v["transaction_identifier"]["hash"] for v in body["votes"]], want)

    def test_the_time_bounds_round_inwards_to_whole_seconds(self):
        w = self.tour
        self.assertEqual(I.seconds_range(w, {"min_time_ms": (w.epoch + 5) * 1000 + 1}), (6, 2**32 - 1))
        self.assertEqual(I.seconds_range(w, {"max_time_ms": (w.epoch + 5) * 1000 + 999}), (0, 5))
        self.assertIsNone(I.seconds_range(w, {"max_time_ms": 1000}))


class Corpus(unittest.TestCase):
    def test_the_stored_files_are_what_the_generator_writes(self):
        for name in C.CHAINS:
            path = os.path.join(C.OUT_DIR, name + ".jsonl")
            with open(path, encoding="ascii") as f:
                self.assertEqual(f.read(), C.render(name), name)

    def test_every_case_is_a_post_to_a_route_of_the_reference(self):
        for name in C.CHAINS:
            with open(os.path.join(C.OUT_DIR, name + ".jsonl"), encoding="ascii") as f:
                lines = [json.loads(line) for line in f]
            meta, cases = lines[0]["meta"], lines[1:]
            self.assertEqual(meta["cases"], len(cases))
            for case in cases:
                self.assertIn(case["path"], I.ROUTES)

    def test_the_finality_history_is_empty_on_every_corpus_chain(self):
        # No corpus chain enforces finality: both routes answer an empty list, and the page, the block and the
        # validator are still judged.
        for name in C.CHAINS:
            with open(os.path.join(C.OUT_DIR, name + ".jsonl"), encoding="ascii") as f:
                cases = {c["id"].split("/", 1)[1]: c for c in (json.loads(line) for line in f.read().splitlines()[1:])}
            for case, key in (("penalties/name", "penalties"), ("penalties/as-of-two", "penalties"),
                              ("finality-rounds/all", "rounds"), ("finality-rounds/range", "rounds")):
                answer = cases[case]["response"]
                self.assertEqual((cases[case]["status"], answer[key], answer["total_count"]), (200, [], 0), case)
            self.assertEqual(cases["penalties/as-of-two"]["response"]["block_identifier"]["index"], 2, name)
            for case, message in (("penalties/behind", "indexer_behind"), ("penalties/unknown", "validator_not_found"),
                                  ("penalties/limit-zero", "invalid_request"),
                                  ("finality-rounds/limit-zero", "invalid_request")):
                self.assertEqual(cases[case]["response"]["message"], message, case)


if __name__ == "__main__":
    unittest.main()
