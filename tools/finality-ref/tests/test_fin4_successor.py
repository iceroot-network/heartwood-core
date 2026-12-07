"""The successor of a proof (the state at the target, returned only when final shown headers bind it) and the rotation of the
entrant of a pending election."""
import copy
import unittest

from finality_ref import authchain as ac, proofchain as pc
from finality_ref.params import scaled
from finality_ref.rng import Rng
from finality_ref.setchange import is_check_round


def normal(trust):
    """A trusted point with its lists in the order of the verifier's output (sorted by account)."""
    t = copy.deepcopy(trust)
    t["pending_keys"] = sorted(t["pending_keys"], key=lambda x: (x[1], x[0], x[2]))
    return t


def with_successor(p, ch, trust, target):
    proof = ac.build_proof(ch, trust, target, successor=True)
    v = pc.verify(proof, p, ch["binding"])
    return proof, v


class Successor(unittest.TestCase):
    def setUp(self):
        self.p = scaled(5, election_check_rounds=2)

    def scenarios(self):
        p = self.p
        yield "plain", ac.gen_chain(Rng(1), p, 20, records=True), [8, 30]
        yield "rotation_pending", ac.gen_chain(Rng(2), p, 20, records=True, rotations={3: [(1, "a1.1")]}), [11, 12, 13, 14]
        yield "rotation_last", ac.gen_chain(Rng(3), p, 20, records=True, rotations_last={3: [(2, "a2.1")]}), [14, 15, 16]
        yield "election", ac.gen_chain(Rng(4), p, 24, records=True, elections={2: (0, 5)}), [6, 7, 8, 12, 14, 16, 20]
        yield "records", ac.gen_chain(Rng(5), p, 20, records=True,
                                      txs={3: [("record", 1, ac.rec_key("k1.1"))], 4: [("rotate", 1, "a1.1")]}), [14, 15, 20, 24]

    def test_the_successor_is_the_state_at_the_target_and_it_verifies_the_next_proof(self):
        checked = 0
        for name, ch, targets in self.scenarios():
            trust = ac.initial_trust(self.p, records=True)
            for target in targets:
                try:
                    proof, v = with_successor(self.p, ch, trust, target)
                except ValueError:
                    continue
                self.assertTrue(v["ok"], (name, target, v))
                self.assertEqual(v["finalizing_height"], ac.final_height_of(ch, target))
                got = v["successor"]
                self.assertIsNotNone(got, (name, target))
                want = normal(ac.trust_at(ch, target))
                self.assertEqual(normal(got), want, (name, target))
                self.assertEqual(got["records_from"], 0)
                checked += 1
                # the point it returns starts the next proof
                later = target + 25
                while later > target and ac.final_height_of(ch, later) is None:
                    later -= 1
                if later > target:
                    nxt = ac.build_proof(ch, got, later)
                    w = pc.verify(nxt, self.p, ch["binding"])
                    self.assertTrue(w["ok"], (name, target, later, w))
                    self.assertEqual(w["finalizing_height"], ac.final_height_of(ch, later))
        self.assertGreater(checked, 12)

    def test_a_proof_without_the_extension_gives_no_successor(self):
        ch = ac.gen_chain(Rng(2), self.p, 20, records=True, rotations={3: [(1, "a1.1")]})
        proof = ac.build_proof(ch, ac.initial_trust(self.p, records=True), 12)
        proof["successor"] = True                            # asked for, but not extended to the opener
        v = pc.verify(proof, self.p, ch["binding"])
        self.assertTrue(v["ok"])
        self.assertIsNone(v["successor"])

    def test_a_proof_that_does_not_ask_has_no_successor_member(self):
        ch = ac.gen_chain(Rng(2), self.p, 20, records=True)
        v = pc.verify(ac.build_proof(ch, ac.initial_trust(self.p, records=True), 12), self.p, ch["binding"])
        self.assertNotIn("successor", v)

    def test_the_extension_reaches_the_opener_of_the_round_after_the_finalizing_round(self):
        ch = ac.gen_chain(Rng(2), self.p, 20, records=True)
        trust = ac.initial_trust(self.p, records=True)
        plain = ac.build_proof(ch, trust, 12)
        ext = ac.build_proof(ch, trust, 12, successor=True)
        hs = ch["headers"]
        ft = plain["segments"][-1][-1]["height"]
        need = max(hs[ft - 1]["round"] + 1, hs[11]["round"] + 2)
        opener = [h["height"] for h in hs if h["round"] >= need][0]
        self.assertGreaterEqual(ext["segments"][-1][-1]["height"], ac.final_height_of(ch, opener))
        self.assertGreater(len(ext["segments"][-1]), len(plain["segments"][-1]))

    def test_an_election_at_the_target_left_out_is_caught_by_the_extension_and_not_by_the_short_proof(self):
        # the effect of an election opens a round after the header at which it became final: the short proof never shows it
        for seed in (4, 5, 6):
            ch = ac.gen_chain(Rng(seed), self.p, 24, records=True, elections={2: (0, 5)})
            target = [h["height"] for h in ch["headers"] if h["round"] == 2][0]
            trust = ac.initial_trust(self.p, records=True)
            plain = ac.build_proof(ch, trust, target)
            ext = ac.build_proof(ch, trust, target, successor=True)

            def drop(q):
                for seg in q["segments"]:
                    for h in seg:
                        if h["height"] == target:
                            h["events"] = []
                ac.relink(q)
            a, b = copy.deepcopy(plain), copy.deepcopy(ext)
            drop(a), drop(b)
            self.assertTrue(pc.verify(a, self.p, ch["binding"])["ok"], seed)
            v = pc.verify(b, self.p, ch["binding"])
            self.assertEqual(v["reason"], "set_hash_mismatch", seed)

    def test_an_election_still_pending_at_the_opener_gives_no_successor(self):
        # every election recorded at or below the target is final by F and in force by round(F) + 1, so at the opener R* none
        # is pending; one that is (here one the chain never recorded, on the round-opening header of a check round at or below
        # the target, which the honest headers after it go on naming the table without) gives no successor
        ch = ac.gen_chain(Rng(0x6771), self.p, 20, records=True, rotations={3: [(1, "a1.1")]})
        trust = ac.initial_trust(self.p, records=True)
        checked = 0
        for target in (16, 17, 18, 19):
            proof, v = with_successor(self.p, ch, trust, target)
            self.assertIsNotNone(v["successor"], target)
            self.assertIsNone(v["successor"]["election"], target)
            seg = proof["segments"][-1]
            at = [i for i in range(1, len(seg)) if seg[i]["height"] <= target and seg[i]["round"] > seg[i - 1]["round"]
                  and is_check_round(seg[i]["round"], self.p)]
            self.assertEqual([seg[i]["height"] for i in at], [16], target)
            q = copy.deepcopy(proof)
            q["segments"][-1][at[0]]["events"].insert(0, {"t": "elect", "leaving": 0, "entering": 5, "key": ac.key0(5),
                                                          "auth": True})
            w = pc.verify(q, self.p, ch["binding"])
            self.assertTrue(w["ok"], (target, w))
            self.assertEqual(w["finalizing_height"], v["finalizing_height"])
            self.assertIsNone(w["successor"], target)
            checked += 1
        self.assertEqual(checked, 4)

    def test_an_election_moved_below_the_target_gives_no_successor(self):
        # the chain's election is recorded at height 11, above the target 9; shown instead on the round-opening header of a
        # check round at height 6 (the target segment from height 1), it is applied only at the chain's own effect header, a
        # late effect that is not refused. It does not take effect at its due round start, so the proof is accepted and gives
        # no successor; the chain's own proof of the same target gives the successor with no election
        p = scaled(5, election_check_rounds=1)
        ch = ac.gen_chain(Rng(1), p, 9, records=True, elections={3: (0, 5)})
        hs, target, h1, h2 = ch["headers"], 9, 6, 11
        self.assertTrue(any(e["t"] == "elect" for e in hs[h2 - 1]["events"]))
        self.assertTrue(is_check_round(hs[h1 - 1]["round"], p) and hs[h1 - 1]["round"] > hs[h1 - 2]["round"])
        proof, honest = with_successor(p, ch, ac.initial_trust(p, records=True), target)
        self.assertIsNone(honest["successor"]["election"])
        q = copy.deepcopy(proof)
        last = proof["segments"][-1][-1]["height"]
        q["segments"] = [[copy.deepcopy(hs[i - 1]) for i in range(1, last + 1)]]
        seg = q["segments"][0]
        ev = [e for e in seg[h2 - 1]["events"] if e["t"] == "elect"][0]
        seg[h2 - 1]["events"] = [e for e in seg[h2 - 1]["events"] if e is not ev]
        seg[h1 - 1]["events"].insert(0, dict(ev))
        ac.relink(q)
        w = pc.verify(q, p, ch["binding"])
        self.assertTrue(w["ok"], w)
        self.assertEqual(w["finalizing_height"], honest["finalizing_height"])
        self.assertIsNone(w["successor"])

    def test_a_trusted_point_whose_election_is_final_past_the_segment_still_gives_the_successor(self):
        # the election and its finalizing header come from the trust (an earlier count that lagged): the due round start lies
        # beyond the end of this segment, which the chain's own effect (inside it, before R*) has long passed. The due rule has
        # nothing to judge there and the check at R* stands: the successor is the honest one, not withheld
        p = scaled(5, election_check_rounds=2)
        ch = ac.gen_chain(Rng(4), p, 24, records=True, elections={2: (0, 5)})
        hs = ch["headers"]
        tr = ac.trust_at(ch, 9)
        self.assertIsNotNone(tr["election"])
        proof, honest = with_successor(p, ch, tr, 12)
        self.assertIsNotNone(honest["successor"]["election"])
        last = proof["segments"][-1][-1]["height"]
        q = copy.deepcopy(proof)
        q["trust"]["election"]["fin_height"] = last + 10
        q["trust"]["election"]["fin_round"] = hs[last - 1]["round"] + 1
        w = pc.verify(q, p, ch["binding"])
        self.assertTrue(w["ok"], w)
        self.assertIsNotNone(w["successor"])
        want = copy.deepcopy(honest["successor"])
        want["election"]["fin_height"], want["election"]["fin_round"] = last + 10, hs[last - 1]["round"] + 1
        self.assertEqual(normal(w["successor"]), normal(want))

    def test_an_election_pending_at_the_target_and_in_force_by_the_opener_gives_its_successor(self):
        ch = ac.gen_chain(Rng(4), self.p, 24, records=True, elections={2: (0, 5)})
        trust = ac.initial_trust(self.p, records=True)
        e_h = [h["height"] for h in ch["headers"] if h["round"] == 2][0]
        pending = 0
        for target in range(e_h, e_h + 8):
            _, v = with_successor(self.p, ch, trust, target)
            self.assertEqual(normal(v["successor"]), normal(ac.trust_at(ch, target)), target)
            pending += v["successor"]["election"] is not None
        self.assertGreater(pending, 2)


class EntrantRotation(unittest.TestCase):
    """A key update of the entrant of a pending election (a validator that is registered and not seated may update its key):
    held against the entrant; the election names the entrant's key in the key table of its effect round, so an update in force
    by then is in the name and is dropped at the effect, and a later one stays pending against the seated entrant."""

    def setUp(self):
        self.p = scaled(5, election_check_rounds=2)

    def chain(self, **kw):
        ch = ac.gen_chain(Rng(7), self.p, 24, records=True, elections={2: (0, 5)}, **kw)
        self.assertEqual(ch["effects"][0][0], 4)                       # the effect round
        return ch

    def check(self, ch, target=60):
        proof = ac.build_proof(ch, ac.initial_trust(self.p, records=True), target)
        v = pc.verify(proof, self.p, ch["binding"])
        self.assertTrue(v["ok"], v)
        self.assertEqual(v["finalizing_height"], ac.final_height_of(ch, target))
        return proof

    def election_event(self, proof):
        return [e for seg in proof["segments"] for h in seg for e in h["events"] if e["t"] == "elect"][0]

    def test_an_update_in_force_by_the_effect_round_is_in_the_name_of_the_election(self):
        for kw in ({"txs": {2: [("rotate", 5, "a5.1")]}}, {"txs_last": {2: [("rotate", 5, "a5.1")]}},
                   {"txs": {3: [("rotate", 5, "a5.1")]}}):                          # enacted in rounds 3, 4, 4: at or before 4
            ch = self.chain(**kw)
            self.assertEqual(ch["table"][5], "a5.1")
            first = [h for h in ch["headers"] if h["round"] == 4][0]
            self.assertEqual(first["height"], ch["effects"][0][1])
            self.assertEqual(self.election_event(self.check(ch))["key"], "a5.1")
            # the pending election of a trusted point taken before the effect names the same key
            trust = ac.trust_at(ch, ch["effects"][0][1] - 1)
            self.assertEqual(trust["election"]["key"], "a5.1")

    def test_the_election_that_names_the_key_of_the_election_block_is_refused_when_an_update_is_in_force_by_the_effect(self):
        for kw in ({"txs": {2: [("rotate", 5, "a5.1")]}}, {"txs": {3: [("rotate", 5, "a5.1")]}}):
            ch = self.chain(**kw)
            proof = self.check(ch)
            self.election_event(proof)["key"] = ac.key0(5)
            self.assertEqual(pc.verify(proof, self.p, ch["binding"])["reason"], "set_hash_mismatch")

    def test_an_update_enacted_after_the_effect_round_stays_pending_against_the_seated_entrant(self):
        ch = self.chain(txs_last={3: [("rotate", 5, "a5.1")]})                      # carried in round 3, enacted in round 5
        proof = self.check(ch)
        self.assertEqual(self.election_event(proof)["key"], "a5.0")
        hs = {h["height"]: h for seg in proof["segments"] for h in seg}
        eff = ch["effects"][0][1]
        self.assertEqual(hs[eff]["set_hash"], ch["headers"][eff - 1]["set_hash"])
        seats_at_effect = ch["tables"][eff - 1][0]
        self.assertEqual(seats_at_effect[5], "a5.0")                                # the entrant enters with the key it had at the election
        self.assertEqual(ch["table"][5], "a5.1")

    def test_an_update_dropped_at_the_effect_leaves_no_pending_entry_in_the_point(self):
        ch = self.chain(txs={3: [("rotate", 5, "a5.1")]})
        eff = ch["effects"][0][1]
        self.assertEqual(ch["tables"][eff - 1][2], [])                                # the chain's own state
        proof = ac.build_proof(ch, ac.initial_trust(self.p, records=True), eff, successor=True)
        v = pc.verify(proof, self.p, ch["binding"])
        self.assertTrue(v["ok"], v)
        self.assertEqual(v["successor"]["pending_keys"], [])

    def test_the_entrants_update_left_out_is_harmless_when_the_election_names_it_and_a_mismatch_when_it_is_enacted_after(self):
        for kw, reason in (({"txs": {2: [("rotate", 5, "a5.1")]}}, None), ({"txs": {3: [("rotate", 5, "a5.1")]}}, None),
                           ({"txs_last": {3: [("rotate", 5, "a5.1")]}}, "set_hash_mismatch")):
            ch = self.chain(**kw)
            proof = self.check(ch)
            for seg in proof["segments"]:
                for h in seg:
                    h["events"] = [e for e in h["events"] if e["t"] != "rotate"]
            ac.relink(proof)
            v = pc.verify(proof, self.p, ch["binding"])
            if reason is None:
                self.assertTrue(v["ok"], v)
                self.assertEqual(v["finalizing_height"], ac.final_height_of(ch, 60))
            else:
                self.assertEqual(v["reason"], reason)

    def test_the_entrants_update_is_judged_on_its_flags_only(self):
        ch = self.chain(txs={3: [("rotate", 5, "a5.1")]})
        proof = self.check(ch)
        v = pc.verify(proof, self.p, ch["binding"])
        for flag, value in (("signers", ["a5.0"]), ("inclusion", False)):
            q = copy.deepcopy(proof)
            for seg in q["segments"]:
                for h in seg:
                    for e in h["events"]:
                        if e["t"] == "rotate":
                            self.assertEqual(e["signers"], [pc.addr_key(5)])
                            e[flag] = value
            w = pc.verify(q, self.p, ch["binding"])
            if flag == "signers":
                self.assertEqual(w, v)                                   # the entrant holds no record the chain binds
            else:
                self.assertEqual((w["reason"], w["cause"]), ("event_unauthorized", "inclusion"))

    def test_a_second_update_of_the_entrant_while_one_is_pending_is_refused(self):
        ch = self.chain(txs={3: [("rotate", 5, "a5.1")]})
        proof = self.check(ch)
        for seg in proof["segments"]:
            for h in seg:
                for i, e in enumerate(h["events"]):
                    if e["t"] == "rotate":
                        h["events"].insert(i + 1, dict(e, key="again"))
                        break
        ac.relink(proof)
        self.assertEqual(pc.verify(proof, self.p, ch["binding"])["reason"], "rotation_pending")

    def test_a_second_update_once_the_first_is_enacted_is_allowed_and_the_last_in_force_by_the_effect_is_named(self):
        # update 1 carried in round 2 (enacted in round 3); update 2 carried in round 3, after update 1 took effect (no longer pending)
        ch = self.chain(txs={2: [("rotate", 5, "a5.1")], 3: [("rotate", 5, "a5.2")]})
        self.assertEqual(ch["table"][5], "a5.2")
        proof = self.check(ch)
        self.assertEqual(self.election_event(proof)["key"], "a5.2")                  # update 2 is enacted in round 4, the effect round
        # the second one carried in the last block of round 3 is enacted in round 5: the entrant enters with update 1
        ch = self.chain(txs={2: [("rotate", 5, "a5.1")]}, txs_last={3: [("rotate", 5, "a5.2")]})
        proof = self.check(ch)
        self.assertEqual(self.election_event(proof)["key"], "a5.1")
        self.assertEqual(ch["tables"][ch["effects"][0][1] - 1][0][5], "a5.1")
        self.assertEqual(ch["table"][5], "a5.2")

    def test_an_update_of_an_account_that_is_no_pending_entrant_is_not_seated(self):
        ch = self.chain()
        proof = self.check(ch)
        ev = {"t": "rotate", "account": 5, "key": "a5.1", "inclusion": True, "possession": True, "signers": [pc.addr_key(5)]}
        proof["segments"][0][0]["events"].append(ev)                  # before the election that would make 5 an entrant
        self.assertEqual(pc.verify(proof, self.p, ch["binding"])["reason"], "rotation_not_seated")

    def test_a_successor_at_a_target_that_holds_an_update_against_the_entrant_is_none(self):
        # such a point would hold a pending key of an account that has no seat: not representable, so not returned
        ch = self.chain(txs_last={3: [("rotate", 5, "a5.1")]})
        target = [h["height"] for h in ch["headers"] if h["round"] == 3][-1]
        proof = ac.build_proof(ch, ac.initial_trust(self.p, records=True), target, successor=True)
        v = pc.verify(proof, self.p, ch["binding"])
        self.assertTrue(v["ok"], v)
        self.assertIsNone(v["successor"])

    def test_a_successor_at_a_target_of_the_effect_round_drops_the_update_of_the_leaving_seat(self):
        # the seat that leaves rotates in the last block of round 3 (enacted in round 5, after its seat is gone): the point
        # holds no pending entry for an account that has no seat
        ch = self.chain(txs_last={3: [("rotate", 0, "a0.1")]})
        eff = ch["effects"][0][1]
        trust = ac.initial_trust(self.p, records=True)
        for target in [h["height"] for h in ch["headers"] if h["round"] == 4]:
            proof = ac.build_proof(ch, trust, target, successor=True)
            v = pc.verify(proof, self.p, ch["binding"])
            self.assertTrue(v["ok"], (target, v))
            point = v["successor"]
            self.assertIsNotNone(point, target)
            seated = {a for a, _ in point["table"]}
            self.assertTrue(all(a in seated for _, a, _ in point["pending_keys"]), (target, point))
            self.assertEqual(point, ac.trust_at(ch, target), target)
        self.assertEqual(ch["tables"][eff - 1][2], [])
