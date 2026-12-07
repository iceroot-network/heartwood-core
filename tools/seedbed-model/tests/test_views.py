"""The model's rendering of the views of docs/spec/assets.md section 16. The member names are the snake-case names of that
section (the node API's own style); the section says the model's layout is its own and not a claim about the API."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from seedbed import desc as D, driver, views  # noqa: E402
from seedbed.base import ROOT_ASSET  # noqa: E402
from seedbed.scenario import World  # noqa: E402

ROOT = 10 ** 18


def world():
    w = World()
    for n in ("alice", "bob"):
        w.step({"fund": {"account": n, "amount": str(1000 * ROOT)}})
        w.step({"auth": {"account": n, "kind": "key", "nonce": 3}})
    return w


def tx(kind, sender, nonce, body, memo=""):
    return {"kind": kind, "sender": sender, "nonce": nonce, "fee": "auto", "memo": memo, "body": body}


class Views(unittest.TestCase):
    def setUp(self):
        self.w = world()
        ctx = {"height": 10, "slot": 10}
        out = self.w.run_tx(tx("asset_create", "alice", 4, {"name": "Gold", "symbol": "GLD", "decimals": 2, "supply": "1000",
                                                          "metadata": {"uri": "https://example.org/g.json", "content_hash": "00" * 32}}), ctx)
        self.assertTrue(out["result"].get("ok"), out["result"])
        self.aid = D.asset("native:alice:4", self.w.params)
        out = self.w.run_tx(tx("asset_exit", "alice", 5, {"asset": "native:alice:4", "amount": "10"}, memo="dest"), ctx)
        self.assertTrue(out["result"].get("ok"), out["result"])
        out = self.w.run_tx(tx("htlc_lock", "alice", 6, {"asset": "native:alice:4", "recipient": "bob", "amount": "20",
                                                       "secret": "11" * 32, "expiry_height": 500}), ctx)
        self.assertTrue(out["result"].get("ok"), out["result"])

    def test_asset_members_are_snake_case(self):
        v = views.asset_view(self.w.state, self.aid)
        self.assertEqual(sorted(v), ["asset_id", "authorities", "created", "decimals", "metadata", "name", "supply", "supply_policy", "symbol"])
        self.assertEqual(v["supply_policy"], "fixed")
        self.assertEqual(sorted(v["metadata"]), ["content_hash", "uri"])
        self.assertEqual(sorted(v["supply"]), ["burned", "hosted", "issued", "locked", "migrated_out"])
        self.assertEqual((v["supply"]["migrated_out"], v["supply"]["hosted"], v["supply"]["locked"]), ("10", "990", "20"))
        self.assertEqual(sorted(v["created"]), ["creator", "height", "transaction_id"])
        self.assertEqual(views.asset_view(self.w.state, ROOT_ASSET)["supply_policy"], "protocol")

    def test_exits_view_of_an_asset(self):
        v = views.exits_view(self.w.state, self.aid)
        self.assertEqual((v["migrated_out"], v["count"]), ("10", 1))
        self.assertEqual(sorted(v["exits"][0]), ["amount", "height", "memo", "sender", "transaction_id"])
        self.assertEqual(v["exits"][0]["memo"], {"text": "dest", "hex": b"dest".hex()})
        self.assertIn("does not check", v["note"])

    def test_exits_view_of_root_is_a_normal_answer_with_no_exits_and_migrated_out_zero(self):
        v = views.exits_view(self.w.state, ROOT_ASSET)
        self.assertEqual(v, {"asset_id": ROOT_ASSET.hex(), "migrated_out": "0", "count": 0, "exits": [],
                             "note": "ROOT never exits (root_cannot_exit)"})

    def test_exits_view_of_an_unregistered_asset_is_none(self):
        self.assertIsNone(views.exits_view(self.w.state, bytes([7]) * 32))

    def test_lock_view_members(self):
        eid = sorted(self.w.state.escrow)[0]
        v = views.lock_view(self.w.state, eid, finalized_height=600)
        self.assertEqual(v["kind"], "htlc")
        for m in ("escrow_id", "asset_id", "hash_lock", "expiry_height", "expiry_final", "safe_claim_until_height"):
            self.assertIn(m, v)
        self.assertTrue(v["expiry_final"])
        self.assertFalse(views.lock_view(self.w.state, eid, finalized_height=100)["expiry_final"])
        self.assertEqual(sorted(v["created"]), ["height", "transaction_id"])

    def test_wallet_view_locks(self):
        v = views.wallet_view(self.w.state, D.addr("bob"), slot=10)
        self.assertEqual(sorted(v["locks"]), ["as_recipient", "as_sender"])
        row = v["locks"]["as_recipient"][0]
        self.assertEqual(sorted(row), ["amount", "asset_id", "claimable_now", "escrow_id"])
        self.assertTrue(row["claimable_now"])
        at = lambda fin: views.wallet_view(self.w.state, D.addr("bob"), 10, finalized_height=fin)["locks"]["as_recipient"][0]["claimable_now"]
        self.assertTrue(at(499))                 # the expiry (500) is not final: a claim is valid
        self.assertFalse(at(500))                # the expiry is final: a claim is htlc_expired
        self.assertEqual(sorted(views.wallet_view(self.w.state, D.addr("alice"), 10)["locks"]["as_sender"][0]), ["amount", "asset_id", "escrow_id"])


class ListBalanceBlock(unittest.TestCase):
    """The views of the routes /asset/list and /account/balance, and the record of the blocks of a replay."""

    def setUp(self):
        self.sess = driver.Session()
        self.sess.handle({"op": "setup", "steps": [{"fund": {"account": n, "amount": str(1000 * ROOT)}} for n in ("alice", "bob")]
                          + [{"auth": {"account": n, "kind": "key", "nonce": 3}} for n in ("alice", "bob")]})
        mk = lambda sender, nonce, name, symbol, supply: tx("asset_create", sender, nonce, {"name": name, "symbol": symbol, "decimals": 0, "supply": supply, "metadata": None})
        self.blocks = [
            {"height": 10, "slot": 10, "producer": "forger", "txs": [mk("alice", 4, "Gold", "GLD", "1000"), mk("bob", 4, "Silver", "SLV", "500"),
                                                                    mk("alice", 5, "Gold two", "GLD", "7")]},
            {"height": 11, "slot": 11, "producer": "forger", "txs": [
                tx("asset_exit", "alice", 6, {"asset": "native:alice:4", "amount": "10"}, memo="dest"),
                tx("asset_exit", "bob", 5, {"asset": "native:bob:4", "amount": "9999"}),                       # more than bob holds: refused
                tx("transfer", "alice", 7, {"asset": "native:alice:4", "items": [{"amount": "5", "recipient": "bob"}]})]},
            {"height": 12, "slot": 12, "producer": "forger", "txs": [
                tx("htlc_lock", "alice", 8, {"asset": "native:alice:4", "recipient": "bob", "amount": "20", "secret": "11" * 32, "expiry_height": 500})]},
        ]
        self.out = self.sess.handle({"op": "replay", "blocks": self.blocks})
        self.w = self.sess.world
        self.view = lambda **kw: self.sess.handle({"op": "view", **kw})["view"]

    def test_the_replay_answers_as_before(self):
        self.assertEqual(sorted(self.out), ["blocks"])
        self.assertEqual([r["ok"] if "ok" in r else r["error"] for b in self.out["blocks"] for r in b["results"]],
                         [True, True, True, True, "insufficient_balance", True, True])

    def test_the_list_is_ordered_by_asset_id_and_has_root_first_by_its_id(self):
        v = self.view(view="asset_list")
        ids = [a["asset_id"] for a in v["assets"]]
        self.assertEqual(ids, sorted(ids))
        self.assertEqual((v["total_count"], v["offset"], len(ids)), (4, 0, 4))
        self.assertIn(ROOT_ASSET.hex(), ids)
        self.assertEqual(v["assets"][ids.index(ROOT_ASSET.hex())]["supply_policy"], "protocol")

    def test_the_filters_are_the_creator_and_the_symbol(self):
        alice = self.view(view="asset_list", creator="alice")
        self.assertEqual(sorted(a["symbol"] for a in alice["assets"]), ["GLD", "GLD"])
        self.assertEqual({a["created"]["creator"] for a in alice["assets"]}, {D.addr("alice").hex()})
        self.assertEqual(alice["total_count"], 2)
        self.assertEqual([a["name"] for a in self.view(view="asset_list", symbol="SLV")["assets"]], ["Silver"])
        self.assertEqual(self.view(view="asset_list", creator="bob", symbol="GLD"), {"total_count": 0, "offset": 0, "assets": []})
        self.assertEqual(self.view(view="asset_list", symbol="gld")["total_count"], 0)                   # as written, not folded
        self.assertEqual([a["symbol"] for a in self.view(view="asset_list", creator="alice", symbol="GLD")["assets"]], ["GLD", "GLD"])

    def test_a_page_is_cut_after_the_filters_and_the_total_is_counted_before_it(self):
        every = self.view(view="asset_list")["assets"]
        page = self.view(view="asset_list", offset=1, limit=2)
        self.assertEqual((page["total_count"], page["offset"], page["assets"]), (4, 1, every[1:3]))
        self.assertEqual(self.view(view="asset_list", offset=3, limit=5)["assets"], every[3:])
        self.assertEqual(self.view(view="asset_list", offset=9)["assets"], [])
        self.assertEqual(self.view(view="asset_list", creator="alice", offset=1, limit=1)["total_count"], 2)

    def test_the_balance_of_one_asset_and_root_when_none_is_named(self):
        root = self.view(view="balance", id="alice")
        self.assertEqual([b["asset_id"] for b in root["balances"]], [ROOT_ASSET.hex()])
        want = {b["asset_id"]: b["balance"] for b in self.view(view="wallet", id="alice")["balances"]}
        self.assertEqual(root["balances"][0]["balance"], want[ROOT_ASSET.hex()])
        gold = self.view(view="balance", id="alice", asset="native:alice:4")
        self.assertEqual(gold["balances"], [{"asset_id": D.asset("native:alice:4", self.w.params).hex(), "balance": "965"}])      # 1000 - 10 - 5 - 20 (locked)
        self.assertEqual(gold["nonce"], 8)
        self.assertEqual(self.view(view="balance", id="bob", asset="native:alice:4")["balances"][0]["balance"], "5")
        self.assertEqual(self.view(view="balance", id="carol", asset="native:alice:4")["balances"][0]["balance"], "0")
        self.assertEqual(self.view(view="balance", id="carol")["nonce"], 0)

    def test_the_balance_of_an_asset_that_is_not_registered_has_no_answer(self):
        self.assertIsNone(self.view(view="balance", id="alice", asset="native:alice:99"))

    def test_a_block_holds_its_accepted_transactions_in_order_and_counts_the_refused(self):
        b = self.view(view="block", height=11)
        self.assertEqual((b["height"], b["slot"], b["producer"], b["refused"]), (11, 11, D.addr("forger").hex(), 1))
        self.assertEqual([t["kind"] for t in b["transactions"]], ["asset_exit", "transfer"])
        exit_ = b["transactions"][0]
        self.assertEqual(sorted(exit_), ["balance_changes", "body", "fee", "kind", "transaction_id"])
        self.assertEqual(exit_["body"]["amount"], "10")
        ids = [t["transaction_id"] for h in (10, 11, 12) for t in self.view(view="block", height=h)["transactions"]]
        self.assertEqual((len(ids), len(set(ids)), {len(i) for i in ids}), (6, 6, {64}))
        self.assertEqual(self.w.state.exit_index[D.asset("native:alice:4", self.w.params)][0]["txid"].hex(), exit_["transaction_id"])
        gold = D.asset("native:alice:4", self.w.params).hex()
        self.assertEqual(exit_["balance_changes"]["alice"][gold], "-10")
        self.assertEqual(b["transactions"][1]["balance_changes"]["bob"][gold], "+5")

    def test_the_totals_of_a_block_are_the_change_of_the_counters_over_it(self):
        gold, silver = (D.asset(n, self.w.params).hex() for n in ("native:alice:4", "native:bob:4"))
        self.assertEqual(self.view(view="block", height=10)["asset_totals"][gold],
                         {"issued": "+1000", "burned": "+0", "migrated_out": "+0", "locked": "+0"})
        self.assertEqual(self.view(view="block", height=10)["asset_totals"][silver]["issued"], "+500")
        self.assertEqual(self.view(view="block", height=11)["asset_totals"][gold]["migrated_out"], "+10")
        self.assertEqual(self.view(view="block", height=12)["asset_totals"][gold]["locked"], "+20")
        self.assertNotIn(silver, self.view(view="block", height=12)["asset_totals"])

    def test_a_height_no_replay_block_had_has_no_answer(self):
        self.assertIsNone(self.view(view="block", height=99))

    def test_the_views_do_not_change_the_state(self):
        before = self.sess.handle({"op": "digest"})
        for req in ({"view": "asset_list"}, {"view": "balance", "id": "alice"}, {"view": "block", "height": 10}):
            self.view(**req)
        self.assertEqual(self.sess.handle({"op": "digest"}), before)


if __name__ == "__main__":
    unittest.main()
