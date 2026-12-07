"""Constants and edges that the specification states, checked against the rules model from the
text alone (no stored vector is read).  A changed constant must change a line of the specification
and a test here."""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from idref import config as C  # noqa: E402
from idref import enc as E  # noqa: E402
from idref import model as M  # noqa: E402
from idref import vecref as R  # noqa: E402
from idref.model import Config, Refusal  # noqa: E402

ONE = 10 ** 18


class Rewards(unittest.TestCase):
    def test_tiers_and_their_edges(self):
        # economics.md: ranks 1 to 10, 11 to 21, 22 to 32, 33 to 43, 44 to 53 pay 1.8, 1.9, 2.0, 2.1, 2.2 ROOT
        cfg = Config()
        want = {1: 18, 10: 18, 11: 19, 21: 19, 22: 20, 32: 20, 33: 21, 43: 21, 44: 22, 53: 22}
        for rank, tenths in want.items():
            self.assertEqual(cfg.reward_tiers[cfg.tier(rank)], tenths * ONE // 10, rank)

    def test_the_secondary_reward(self):
        self.assertEqual(Config().reward_secondary, 18 * ONE // 10)    # 1.8 ROOT

    def test_a_full_round_pays_106_root(self):
        cfg = Config()
        self.assertEqual(sum(cfg.reward_tiers[cfg.tier(r)] for r in range(1, 54)), 106 * ONE)


class Limits(unittest.TestCase):
    def test_defaults_of_the_milestone(self):
        c = Config()
        self.assertEqual((c.active_validators, c.block_time, c.max_transactions, c.max_payload, c.max_tx_bytes),
                         (53, 8, 150, 4194304, 32768))
        self.assertEqual((c.fee_basis_points, c.burn_minimum, c.supply_threshold_bp, c.multisig_max_keys),
                         (9000, 2 * 10 ** 16, 500, 5))
        self.assertEqual((c.vote_min_entries, c.vote_max_entries, c.vote_max_bp, c.vote_max_content), (20, 53, 500, 1280))
        self.assertEqual((c.min_fee, c.witness_allowance), (31_250_000_000_000, 3000))
        self.assertEqual(c.revoke_delay, 106)

    def test_name_length(self):
        E.check_name("a" * 20)
        with self.assertRaises(Refusal):
            M.check_name_syntax(b"a" * 21)
        with self.assertRaises(E.Refusal):
            E.check_name("a" * 21)
        for b in (b"`", b"{", b"@", b"[", b"a`", b"{a"):
            with self.assertRaises(E.Refusal, msg=b):
                E.check_name(b)
            with self.assertRaises(Refusal, msg=b):
                M.check_name_syntax(b)
        for b in (b"a", b"z", b"az", b"zz"):
            E.check_name(b)
            M.check_name_syntax(b)

    def test_the_transaction_size_limit(self):
        self.assertEqual(E.MAX_TX_BYTES, 32768)
        with self.assertRaises(E.Refusal) as c:
            E.decode_tx(bytes(32769))
        self.assertEqual(c.exception.code, "tx_too_large")

    def test_donation_list_limit(self):
        def cfg(n):
            return Config(donations=[(bytes([i // 256, i % 256]) + bytes(30), 1) for i in range(n)])
        cfg(255).validate()
        with self.assertRaises(Refusal) as c:
            cfg(256).validate()
        self.assertEqual(c.exception.code, "donations_too_many")


class VoteThreshold(unittest.TestCase):
    def test_floor_of_five_percent(self):
        # votes.md: an account whose ROOT balance is above floor(S x 500 / 10,000) carries no weight
        S = 10 ** 26 + 7
        thr = M.mul_div(S, 500, 10_000)
        self.assertEqual(thr, 5 * 10 ** 24 + 0)
        self.assertEqual(M.mul_div(10 ** 26 + 19999, 500, 10_000), 5 * 10 ** 24 + 999)


class Reliability(unittest.TestCase):
    def test_the_worked_figure_floors(self):
        out = R.reliability(1905000, 30, [[0, 1905000]], [[8, 296, 6000]], [[420000, 4240, 3]])
        self.assertEqual(out["ppm"], 999_500)               # floor(10^6 x 6000 / 6003) = 999,500.2 -> 999,500
        out = R.reliability(2_000_000, 7, [[0, 2_000_000]], [[1_395_200, 8, 75_600]], [[2_000_000, 8, 1]])
        self.assertEqual((out["produced"], out["missed"]), (75_600, 1))   # a slot at the last second counts
        out = R.reliability(2_000_000, 7, [[0, 2_000_000]], [[1_395_192, 8, 75_601]], [])
        self.assertEqual(out["produced"], 75_600)           # the slot before the window does not
        out = R.reliability(2_000_000, 7, [[0, 2_000_000]], [[1_395_200, 8, 75_601]], [])
        self.assertEqual(out["produced"], 75_601)           # slots at both ends of the window count
        out = R.reliability(2_000_000, 7, [[0, 2_000_000]], [], [[1_395_200, 8, 1]])
        self.assertEqual(out["missed"], 1)                  # a missed slot at the first second of the window counts
        out = R.reliability(2_000_000, 7, [[0, 2_000_000]], [], [[1_395_199, 1, 1]])
        self.assertEqual(out["missed"], 0)
        # seven days of seated history, to the second (indexer.md, section 8)
        some = [[0, 8, 10]]
        self.assertEqual(R.reliability(1_000_000, 30, [[0, 604_800]], some, [])["reason"], None)
        self.assertEqual(R.reliability(1_000_000, 30, [[0, 604_799]], some, [])["reason"], "insufficient_history")


class Revoke(unittest.TestCase):
    def test_the_delay_edge(self):
        # operations.md RS-2: a revoke at height h is refused when (h - 1) - r is below the delay
        cfg = Config(revoke_delay=106)
        m = M.ChainModel(cfg)
        st = M.State()
        v = M.Validator(bytes(32), b"x", (bytes(32), 1), (bytes(32), 1), status=1, resigned_at=10)
        st.validators[bytes(32)] = v
        tx = M.Tx(1, 7, 2, bytes(32), 0, {"kind": 2})
        for height, ok in ((116, False), (117, True), (200, True)):
            try:
                m._resign_rules(st, tx, height)
                got = True
            except Refusal as e:
                self.assertEqual(e.code, "revoke_too_early")
                got = False
            self.assertEqual(got, ok, height)


class ConfigFile(unittest.TestCase):
    def test_the_loader_limits(self):
        for key, bad, ok in (("blockTime", 3601, 3600), ("activeValidators", 54, 53), ("multisig.maxKeys", 6, 5),
                             ("voteWeight.supplyThresholdBasisPoints", 10001, 10000), ("validator.revokeDelay", 0, 1)):
            with self.assertRaises(E.Refusal, msg=key):
                C.check_entry({"height": 1, key: bad})
            C.check_entry({"height": 1, key: ok})


if __name__ == "__main__":
    unittest.main()
