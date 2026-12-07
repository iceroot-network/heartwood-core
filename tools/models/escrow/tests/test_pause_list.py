"""The pause list of the escrow model against the pause list of the finality specification.

The specification's list is read as static text from docs/finality.md, section 13 (the sentence that gives the names
of the kinds in the test material). Nothing of the node is imported. The model admits the claim and the refund of a
hash time-locked transfer during a pause; those must be exactly the kinds of the specification's list that are
escrow actions, and every other kind of that list must be one the model does not represent (so a kind added to the
specification's list later fails here until it is looked at)."""

import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
DOC = os.path.join(HERE, "..", "..", "..", "docs", "finality.md")

import model as M  # noqa: E402

NOT_ESCROW = {"evidence", "validator_registration", "validator_resignation", "validator_resignation_revoke",
              "validator_update"}


def finality_pause_list():
    with open(DOC, encoding="utf-8") as f:
        text = f.read()
    start = text.index("## 13. The stall rule")
    end = text.index("\n## ", start + 1)
    section = re.sub(r"\s+", " ", text[start:end])
    m = re.search(r"The test material names them (.*?)\. In the registry", section)
    if m is None:
        raise AssertionError("the sentence naming the kinds was not found in section 13 of docs/finality.md")
    return re.findall(r"`([a-z_]+)`", m.group(1))


class PauseList(unittest.TestCase):
    def test_the_specification_list_is_read(self):
        names = finality_pause_list()
        self.assertEqual(len(names), 7)
        self.assertEqual(len(set(names)), 7)
        self.assertIn("htlc_claim", names)
        self.assertIn("htlc_refund", names)

    def test_the_model_pause_list_is_the_escrow_kinds_of_the_specification_list(self):
        fin = finality_pause_list()
        self.assertEqual(sorted(M.PAUSE_LIST), sorted(n for n in fin if n.startswith("htlc_")))
        self.assertEqual(sorted(M.PAUSE_LIST), ["htlc_claim", "htlc_refund"])
        self.assertTrue(set(M.PAUSE_LIST) <= set(fin))

    def test_every_other_kind_of_the_specification_list_is_one_the_model_does_not_represent(self):
        fin = set(finality_pause_list())
        self.assertEqual(fin - set(M.PAUSE_LIST), NOT_ESCROW)

    def test_every_action_kind_of_the_model_is_on_the_list(self):
        self.assertEqual(sorted(M.ACTION_KIND), ["claim", "refund"])
        self.assertEqual(sorted(M.ACTION_KIND.values()), sorted(M.PAUSE_LIST))

    def test_the_rules_admit_both_kinds_during_a_pause_exactly_as_outside_it(self):
        # Both kinds go through action_valid, the function the search uses and the only one that takes the pause
        # flag for either kind; a pause rule added for one kind would change one of the paused verdicts.
        for fin in range(0, 4):
            for expiry in (1, 2, 3):
                cfg = M.Cfg(locks=(("A", "B", expiry),))
                chain = [M.ROOT]
                claim = M.make_action(cfg, chain, "claim", 0, "C", True)
                refund = M.make_action(cfg, chain, "refund", 0, "A", None)
                other = M.make_action(cfg, chain, "refund", 0, "B", None)
                verdicts = {}
                for name, action in (("claim", claim), ("refund", refund), ("refund_other", other)):
                    verdicts[name] = [M.action_valid(cfg, chain, action, fin, paused, 1) for paused in (False, True)]
                    self.assertEqual(verdicts[name][0], verdicts[name][1], (name, fin, expiry))
                self.assertEqual(verdicts["claim"][1], fin < expiry)
                self.assertEqual(verdicts["refund"][1], fin >= expiry)
                self.assertFalse(verdicts["refund_other"][1])

    def test_a_model_that_refuses_a_claim_in_a_pause_is_seen(self):
        cfg = M.Cfg(mutation="claim_refused_in_pause")
        self.assertTrue(M.claim_valid(cfg, True, True, 2, 0, False, 1))
        self.assertFalse(M.claim_valid(cfg, True, True, 2, 0, True, 1))


if __name__ == "__main__":
    unittest.main()
