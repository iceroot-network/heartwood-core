"""Pins three agreed forms of the reference: the kinds admitted in a pause, rule 3 in the enforced
phase, and the withheld share of a block."""
import unittest

from finality_ref import setchange as sc, stall as st, validity as va
from finality_ref.params import ICEROOT


class AgreedFormsTests(unittest.TestCase):
    def test_pause_list_is_the_agreed_one(self):
        # evidence; validator registration, resignation and revoke; validator update; HTLC claims and refunds
        self.assertEqual(st.PAUSE_ALLOWED, frozenset({
            "evidence", "validator_registration", "validator_resignation", "validator_resignation_revoke",
            "validator_update", "htlc_claim", "htlc_refund"}))
        for kind in sorted(st.PAUSE_ALLOWED):
            self.assertTrue(st.block_allowed([kind], ICEROOT.stall_pause_rounds, ICEROOT), kind)
        for kind in ("transfer", "vote", "asset_create", "name_claim", "htlc_lock"):
            self.assertFalse(st.block_allowed([kind], ICEROOT.stall_pause_rounds, ICEROOT), kind)

    def rule3(self, phase):
        return va.header_validity(phase=phase, height=200, mhpf=50, mhp=0, set_hash=None, expected_mhp=0,
                                  chain_latest_own=120, expected_set_hash=None, reach=158, set_hash_kept=False)

    def test_rule_3_makes_a_block_invalid_when_enforced(self):
        enforced = self.rule3(va.ENFORCED)
        self.assertEqual(enforced["invalid"], [3])
        self.assertEqual(enforced["counted_only"], [])
        shadow = self.rule3(va.SHADOW)
        self.assertEqual(shadow["invalid"], [])
        self.assertEqual(shadow["counted_only"], [3])

    def test_withheld_block_burns_the_validator_share_and_pays_the_donations(self):
        self.assertEqual(sc.withheld_split(1000, [100, 50]), (850, 150))
        self.assertEqual(sc.withheld_split(1000, []), (1000, 0))
        self.assertEqual(sc.withheld_split(1000, [1000]), (0, 1000))
        with self.assertRaises(ValueError):
            sc.withheld_split(1000, [600, 500])


if __name__ == "__main__":
    unittest.main()
