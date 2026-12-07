import unittest

from finality_ref import evidence as ev, forkchoice as fc, recovery as rc, rounds as rd
from finality_ref import setchange as sc, stall as st, worlds
from finality_ref.hashing import TAG_SIGN_BLOCK, signing_message, th
from finality_ref.header import Header, HeaderError, OFF_MHP, OFF_MHPF, OFF_PRODUCER, OFF_SET_HASH, WITNESS_LEN
from finality_ref.params import ICEROOT, Params
from finality_ref.rng import Rng


class RoundTests(unittest.TestCase):
    def test_height_rounds_match_the_node(self):
        self.assertEqual([rd.height_round(h, 53) for h in (1, 53, 54, 106, 107)], [1, 1, 2, 2, 3])
        self.assertTrue(rd.height_round_starts(1, 53) and rd.height_round_starts(54, 53))
        self.assertFalse(rd.height_round_starts(53, 53))

    def test_fresh_genesis_first_round_has_52_forged_blocks(self):
        sr = rd.fresh_genesis(53)
        self.assertEqual(sr.first_round, 1)         # the block format draft counts rounds from 1
        forged = [s for s in range(1, 53) if sr.round_of_slot(s) == 1]
        self.assertEqual(len(forged), 52)
        self.assertEqual(sr.round_of_slot(0), 1)
        self.assertEqual(sr.round_of_slot(53), 2)

    def test_origin_round_is_a_parameter(self):
        sr = rd.fresh_genesis(53, origin_round=0)    # the numbering the first draft used
        self.assertEqual((sr.round_of_slot(0), sr.round_of_slot(52), sr.round_of_slot(53)), (0, 0, 1))
        self.assertEqual(rd.fresh_genesis(5).first_round, 1)

    def test_genesis_opens_the_first_round(self):
        sch = rd.Scheme(5, 1, rd.fresh_genesis(5))
        self.assertEqual(rd.opens_round([(1, 0), (2, 1), (6, 5)], sch, 0), [True, False, True])

    def test_in_place_transition_continues_round_numbers(self):
        a1 = 53 * 4 + 1
        sr = rd.in_place(a1, 9000, 53)
        self.assertEqual(sr.first_round, rd.height_round(a1, 53))
        sch = rd.Scheme(53, a1, sr)
        self.assertEqual(sch.block_round(a1 - 1, 0), 4)
        self.assertEqual(sch.block_round(a1, 9000), 5)
        self.assertEqual(sch.block_round(a1 + 1, 9000 + 53), 6)
        with self.assertRaises(ValueError):
            rd.in_place(a1 + 1, 9000, 53)

    def test_round_opens_at_first_block_past_the_boundary(self):
        sr = rd.fresh_genesis(5)
        sch = rd.Scheme(5, 1, sr)
        chain = [(1, 1), (2, 2), (3, 7), (4, 8), (5, 14)]       # slots 3..4 and 9..13 empty
        self.assertEqual(rd.opens_round(chain, sch, 0), [True, False, True, False, True])

    def test_activation_takes_effect_at_the_first_round_start_at_or_after(self):
        sr = rd.fresh_genesis(5)
        sch = rd.Scheme(5, 1, sr)
        chain = [(1, 1), (2, 2), (3, 7), (4, 8), (5, 14)]
        self.assertEqual(rd.activation_effective_height(chain, sch, 0, 2), 3)
        self.assertEqual(rd.activation_effective_height(chain, sch, 0, 4), 5)
        self.assertIsNone(rd.activation_effective_height(chain, sch, 0, 6))

    def test_attestation_window(self):
        self.assertEqual([rd.attestation_valid(10, r) for r in (9, 10, 11, 12)], [False, True, True, False])


class HeaderTests(unittest.TestCase):
    def test_offsets(self):
        h = Header(height=77, producer=bytes(range(32)), mhpf=0x01020304, mhp=0x0A0B0C0D, set_hash=bytes([9]) * 32)
        b = h.encode()
        self.assertEqual(len(b), 249)
        self.assertEqual(b[OFF_PRODUCER:OFF_PRODUCER + 32], bytes(range(32)))
        self.assertEqual(b[OFF_MHPF:OFF_MHPF + 4], bytes([4, 3, 2, 1]))
        self.assertEqual(b[OFF_MHP:OFF_MHP + 4], bytes([0x0D, 0x0C, 0x0B, 0x0A]))
        self.assertEqual(b[OFF_SET_HASH:], bytes([9]) * 32)
        self.assertEqual((OFF_PRODUCER, OFF_MHPF, OFF_MHP, OFF_SET_HASH), (177, 209, 213, 217))
        self.assertEqual(Header.decode(b), h)
        self.assertEqual(len(h.with_(set_hash=None).encode()), 217)
        self.assertEqual(Header.decode(h.with_(set_hash=None).encode()).set_hash, None)

    def test_decode_refusals(self):
        b = Header(height=1, producer=bytes(32)).encode()
        for bad in (b[:-1], b + b"\0", bytes([2]) + b[1:], b""):
            with self.assertRaises(HeaderError):
                Header.decode(bad)

    def test_ids_and_messages(self):
        h = Header(height=5, producer=bytes(32))
        self.assertEqual(h.block_id(), th(b"heartwood/block-id/v1", h.encode()))
        m = h.signing_message(7, bytes(32))
        self.assertEqual(len(m), 1 + 23 + 8 + 32 + 32)
        self.assertEqual(m[0], 23)
        self.assertEqual(signed := (249 + WITNESS_LEN), 3561)


def H(height, mhpf, mhp, prod=bytes(32), salt=0):
    return Header(height=height, producer=prod, mhpf=mhpf, mhp=mhp, payload_root=bytes([salt]) * 32)


class EvidenceTests(unittest.TestCase):
    def test_kinds(self):
        a = ev.hv_of(H(100, 40, 20))
        k = lambda *args, **kw: ev.contradicting(a, ev.hv_of(H(*args, **kw)))
        self.assertEqual(k(100, 40, 20, salt=1), ev.DOUBLE_FORGE)       # same fields, other payload
        self.assertEqual(k(90, 80, 20), ev.DOUBLE_FORGE)                # equal MHP, not a later height
        self.assertIsNone(k(110, 100, 20))                              # an honest successor
        self.assertIsNone(k(110, 100, 25))
        self.assertEqual(k(110, 60, 20), ev.OVERLAPPING_VOTES)          # previous forged height below 100
        self.assertEqual(k(110, 100, 19), ev.PREVOTED_DECREASED)        # MHP went down
        self.assertEqual(k(100, 70, 30), ev.OVERLAPPING_VOTES)          # one height, two claims

    def test_equal_ids_and_other_producers_are_not_evidence(self):
        a = H(100, 40, 20)
        self.assertIsNone(ev.contradicting(ev.hv_of(a), ev.hv_of(a)))
        self.assertIsNone(ev.contradicting(ev.hv_of(a), ev.hv_of(H(100, 40, 20, prod=bytes([1]) * 32))))

    def test_same_height_always_contradicts(self):
        rng = Rng(1)
        for _ in range(2000):
            h = 1 + rng.below(10000)
            a = H(h, rng.below(h), rng.below(h), salt=1)
            b = H(h, rng.below(h), rng.below(h), salt=2)
            self.assertIsNotNone(ev.contradicting(ev.hv_of(a), ev.hv_of(b)))

    def test_honest_sequences_never_contradict(self):
        # An honest forger: mhpf = its previous height, mhp never decreasing, heights increasing.
        rng = Rng(2)
        for _ in range(500):
            hs, prev, mhp, h = [], 0, 0, 0
            for k in range(8):
                h += 1 + rng.below(120)
                mhp += rng.below(30)
                mhp = min(mhp, h - 1)
                hs.append(H(h, prev, mhp, salt=k))
                prev = h
            for i in range(len(hs)):
                for j in range(i + 1, len(hs)):
                    self.assertIsNone(ev.contradicting(ev.hv_of(hs[i]), ev.hv_of(hs[j])))

    def test_codec_roundtrip_and_refusals(self):
        a, b = H(100, 40, 20), H(100, 40, 20, salt=3)
        wa, wb = bytes(range(256)) * 12 + bytes(240), bytes(WITNESS_LEN)
        body = ev.encode(b.encode(), wb, a.encode(), wa)       # given in the wrong order
        self.assertEqual(len(body), 7127)
        e = ev.decode(body)
        self.assertEqual(ev.verify_structure(e, 2), ev.DOUBLE_FORGE)
        for bad in (body + b"\0", body[:-1], b"\2" + body[1:]):
            with self.assertRaises(ev.EvidenceError):
                ev.decode(bad)
        with self.assertRaises(ev.EvidenceError):
            ev.verify_structure(e, 101)
        # without the set hash the object is 7063 bytes
        a2, b2 = a.with_(set_hash=None), b.with_(set_hash=None)
        self.assertEqual(len(ev.encode(a2.encode(), wa, b2.encode(), wb)), 7063)
        with self.assertRaises(ev.EvidenceError):
            ev.encode(a.encode(), wa, a.encode(), wa)


class ForkChoiceTests(unittest.TestCase):
    def test_prefer(self):
        T = fc.TipView
        cur = T(10, 100, True, True)
        self.assertEqual(fc.prefer(cur, T(11, 90, True, True)), fc.TAKE)
        self.assertEqual(fc.prefer(cur, T(9, 200, True, True)), fc.KEEP)
        self.assertEqual(fc.prefer(cur, T(10, 101, False, True)), fc.TAKE)
        self.assertEqual(fc.prefer(cur, T(10, 100, True, True)), fc.KEEP)
        self.assertEqual(fc.prefer(T(10, 100, False, True), T(10, 100, True, True)), fc.TAKE)
        self.assertEqual(fc.prefer(cur, T(99, 999, True, False)), fc.REFUSE)

    def test_antisymmetric(self):
        import itertools
        vals = [fc.TipView(m, h, r, True) for m in (0, 1) for h in (0, 1) for r in (False, True)]
        for a, b in itertools.product(vals, vals):
            self.assertFalse(fc.prefer(a, b) == fc.TAKE and fc.prefer(b, a) == fc.TAKE)

    def test_demotion(self):
        self.assertEqual(fc.demotion(True, False, 8, 5), "RevertTip")
        self.assertEqual(fc.demotion(True, True, 8, 5), "Keep")
        self.assertEqual(fc.demotion(True, False, 5, 5), "Keep")
        self.assertEqual(fc.demotion(False, False, 8, 5), "Keep")


class SetChangeTests(unittest.TestCase):
    p = ICEROOT

    def test_one_seat_swap_lowest_leaves_highest_enters(self):
        ranking = list(range(60))
        seated = list(range(50)) + [55, 56, 57]
        res = sc.election_check(0, self.p, ranking, seated, [], ranking, None)
        # 55, 56, 57 are outside the top 53; the lowest weight of them (57) leaves; 50 enters
        self.assertEqual(res, (57, 50))

    def test_jailed_first_and_no_replacement(self):
        ranking = list(range(54))
        seated = list(range(53))
        res = sc.election_check(0, self.p, ranking, seated, [10], [v for v in ranking if v != 10], None)
        self.assertEqual(res, (10, 53))
        ranking = list(range(53))
        self.assertIsNone(sc.election_check(0, self.p, ranking, seated, [10], [v for v in ranking if v != 10], None))

    def test_only_on_check_rounds_and_without_pending(self):
        ranking = list(range(60))
        seated = list(range(50)) + [55, 56, 57]
        self.assertIsNone(sc.election_check(5, self.p, ranking, seated, [], ranking, None))
        self.assertIsNone(sc.election_check(24, self.p, ranking, seated, [], ranking, sc.Pending(1, 57, 50)))
        self.assertIsNotNone(sc.election_check(48, self.p, ranking, seated, [], ranking, None))

    def test_effect_and_penalty_rounds(self):
        pe = sc.Pending(100, 1, 2)
        self.assertFalse(sc.takes_effect(pe, 99, True))
        self.assertFalse(sc.takes_effect(pe, 100, False))
        self.assertTrue(sc.takes_effect(pe, 100, True))
        self.assertEqual(sc.jail_end_round(0, self.p), 9 * 24)           # 216 rounds: the next check and 8 more
        self.assertEqual(sc.jail_end_round(23, self.p), 9 * 24)
        self.assertEqual(sc.jail_end_round(24, self.p), 10 * 24)
        self.assertEqual(sc.withheld_until_round(30, self.p), 158)
        self.assertEqual(sc.withheld_split(100, [5, 5, 5]), (85, 15))

    def test_world_one_seat_bound_holds(self):
        rng = Rng(11)
        p = Params(election_check_rounds=1, jail_election_checks=2, withheld_rounds=3)
        for s in range(10):
            ranking = rng.shuffle(list(range(60)))
            rounds = []
            for r in range(10):
                ev_ = {}
                if rng.chance(500):
                    ev_["ranking"] = rng.shuffle(list(range(60)))
                if rng.chance(300):
                    ev_["jail"] = [ranking[rng.below(53)]]
                rounds.append(ev_)
            res = worlds.run_world(p, ranking, rounds)
            self.assertTrue(res["one_seat"])
            self.assertEqual(len(res["final_seated"]), 53)


class StallTests(unittest.TestCase):
    def test_the_middle_level_is_named_stalled_and_its_threshold_the_alert_threshold(self):
        p = ICEROOT
        self.assertEqual((st.OK, st.STALLED, st.PAUSED), ("ok", "stalled", "paused"))
        self.assertEqual(p.stall_alert_rounds, 4)                    # the threshold keeps its name and value
        self.assertEqual([st.level(r, p) for r in (3, 4, 23, 24)], ["ok", "stalled", "stalled", "paused"])

    def test_levels_and_filter(self):
        p = ICEROOT
        self.assertEqual([st.level(r, p) for r in (0, 3, 4, 23, 24, 100)],
                         [st.OK, st.OK, st.STALLED, st.STALLED, st.PAUSED, st.PAUSED])
        self.assertTrue(st.block_allowed(["transfer"], 23, p))
        self.assertFalse(st.block_allowed(["transfer"], 24, p))
        self.assertTrue(st.block_allowed(["evidence", "htlc_claim"], 24, p))
        self.assertFalse(st.block_allowed(["evidence", "vote"], 24, p))


class RecoveryTests(unittest.TestCase):
    def test_hashes_depend_on_every_field(self):
        v = [bytes([i]) * 32 for i in range(53)]
        base = rc.recovery_hash(1, bytes(32), 10, 2, 500, bytes(32), v)
        self.assertNotEqual(base, rc.recovery_hash(2, bytes(32), 10, 2, 500, bytes(32), v))
        self.assertNotEqual(base, rc.recovery_hash(1, bytes(32), 11, 2, 500, bytes(32), v))
        self.assertNotEqual(base, rc.recovery_hash(1, bytes(32), 10, 2, 501, bytes(32), v))
        self.assertEqual(rc.set_hash(1, bytes(32), 0, [(x, x) for x in v]),
                         rc.set_hash(1, bytes(32), 0, [(x, x) for x in reversed(v)]))

    def test_forger_rules(self):
        r = rc.SigningRecord(height=100, mhpf=50, mhp=40, block_id=b"\1" * 32)
        self.assertEqual(rc.forge_decision(r, 90, 100, 40)[0], "skip")             # prev >= height
        self.assertEqual(rc.forge_decision(r, 90, 101, 40), ("sign", (100, 40)))
        self.assertEqual(rc.forge_decision(r, 90, 101, 41), ("sign", (100, 41)))
        d = rc.forge_decision(r, 90, 101, 39)                                       # view MHP below the record
        self.assertEqual(d, ("skip", "would_contradict_PrevotedDecreased"))
        self.assertEqual(rc.forge_decision(None, 7, 8, 3), ("sign", (7, 3)))
        self.assertEqual(rc.confirm_record_values(10, 20, 15), (20, 15))
        self.assertEqual(rc.confirm_record_values(30, 20, 15, 40, 10), (40, 15))

    def test_install_refusals(self):
        p = ICEROOT
        v = tuple(sorted(bytes([i]) * 32 for i in range(53)))
        r = rc.RecoveryRecord(round=50, set_id=3, anchor_height=1000, anchor_id=b"\2" * 32, validators=v)
        ok = dict(synced=True, current_sequence=2, finalized_round=40, release_finalized_height=990,
                  local_finalized_height=995, anchor_id_at_height=b"\2" * 32, conflicting_finalized=False,
                  release_round=45)
        self.assertEqual(rc.install_refusals(r, p, **ok), [])
        self.assertIn("anchor_missing", rc.install_refusals(r, p, **{**ok, "anchor_id_at_height": None}))
        self.assertIn("anchor_below_finality", rc.install_refusals(r, p, **{**ok, "local_finalized_height": 1001}))
        self.assertIn("conflicting_finalized_block", rc.install_refusals(r, p, **{**ok, "conflicting_finalized": True}))
        self.assertEqual(rc.install_refusals(r, p, **{**ok, "synced": False, "anchor_id_at_height": None}), [])
        self.assertEqual([x.round for x in rc.due_records([r], 50, set())], [50])
        self.assertEqual(rc.due_records([r], 49, set()), [])
        self.assertEqual(rc.due_records([r], 80, {(50, 3)}), [])
        self.assertTrue(rc.anchor_bound_ok(10, [3, 10]) and not rc.anchor_bound_ok(9, [3, 10]))
        base = dict(parent_finalized=990, parent_sequence=2, anchor_is_ancestor=True)
        self.assertEqual(rc.application_decision(r, **base), "apply")
        self.assertEqual(rc.application_decision(r, **{**base, "parent_finalized": 1001}), "void")
        self.assertEqual(rc.application_decision(r, **{**base, "parent_sequence": 3}), "reject")
        self.assertEqual(rc.application_decision(r, **{**base, "anchor_is_ancestor": False}), "reject")
        self.assertIsNone(rc.checkpoint_ok(5, b"a", None))
        self.assertFalse(rc.checkpoint_ok(5, b"a", b"b"))



class ProofTests(unittest.TestCase):
    def test_sizes_and_replay(self):
        from finality_ref import proof
        from finality_ref.tally import Tally
        self.assertEqual(proof.suffix_bytes(71), 72 * 3561)
        self.assertEqual(proof.suffix_bytes(108, False), 109 * 3529)
        self.assertEqual(proof.key_table_bytes(), 103456)
        t = Tally.anchored(ICEROOT, 0, range(53))
        last, hs = {}, []
        for h in range(1, 120):
            v = (h - 1) % 53
            hs.append((v, last.get(v, 0)))
            last[v] = h
        ctx = Tally.anchored(ICEROOT, 0, range(53))
        self.assertEqual(proof.finalizing_height(ctx, hs, 1), 72)
        self.assertEqual(ctx.tip, 0)                       # the context is not modified
        self.assertIsNone(proof.finalizing_height(ctx, hs[:60], 1))


if __name__ == "__main__":
    unittest.main()
