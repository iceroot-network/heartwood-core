"""The order of the common checks (docs/spec/assets.md section 11, docs/spec/operations.md section 3): the witness
comes first (stage 2) and the pause filter is the first check of stage 3, before the operation's own rules.

Every transaction here is built and signed by the production builder; the only unusual input is a valid signature
by a valid key that is not the sender's, which is an ordinary negative case."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from seedbed.scenario import World  # noqa: E402

ROOT = 10 ** 18
PAUSED = {"height": 10, "paused": True}
OPEN = {"height": 10}


def world(*steps):
    w = World()
    for s in steps:
        w.step(s)
    return w


def funded(*names):
    out = []
    for n in names:
        out += [{"fund": {"account": n, "amount": str(1000 * ROOT)}}, {"auth": {"account": n, "kind": "key", "nonce": 3}}]
    return out


def transfer(sender, nonce, signers=None):
    d = {"kind": "transfer", "sender": sender, "nonce": nonce, "fee": "auto",
         "body": {"asset": "ROOT", "items": [{"amount": "1", "recipient": "carol"}]}}
    if signers is not None:
        d["signers"] = signers
    return d


def root_exit(sender, nonce):
    return {"kind": "asset_exit", "sender": sender, "nonce": nonce, "fee": "auto", "body": {"asset": "ROOT", "amount": "1"}}


class PauseAfterWitness(unittest.TestCase):
    def verdict(self, w, tdesc, ctx):
        return w.run_tx(tdesc, ctx)["result"]

    def test_a_paused_block_refuses_a_transfer_with_paused(self):
        w = world(*funded("alice"))
        self.assertEqual(self.verdict(w, transfer("alice", 4), PAUSED), {"error": "paused"})
        self.assertEqual(self.verdict(w, transfer("alice", 4), OPEN), {"ok": True})

    def test_a_keyless_sender_with_nonce_two_is_bad_nonce_in_a_paused_block(self):
        w = world({"fund": {"account": "kay", "amount": str(1000 * ROOT)}})
        self.assertEqual(self.verdict(w, transfer("kay", 2), PAUSED), {"error": "bad_nonce"})
        self.assertEqual(self.verdict(w, transfer("kay", 2), OPEN), {"error": "bad_nonce"})

    def test_a_keyless_sender_with_nonce_one_reaches_the_pause_filter(self):
        w = world({"fund": {"account": "kay", "amount": str(1000 * ROOT)}})
        self.assertEqual(self.verdict(w, transfer("kay", 1), PAUSED), {"error": "paused"})

    def test_a_signature_by_another_valid_key_is_bad_signature_in_a_paused_block(self):
        w = world(*funded("alice", "bob"))
        other = [{"member": 0, "key": "bob"}]
        self.assertEqual(self.verdict(w, transfer("alice", 4, other), PAUSED), {"error": "bad_signature"})
        self.assertEqual(self.verdict(w, transfer("alice", 4, other), OPEN), {"error": "bad_signature"})

    def test_a_missing_member_is_witness_members_in_a_paused_block(self):
        w = world(*funded("bob", "dave"),
                  {"fund": {"account": "msig", "amount": str(1000 * ROOT)}},
                  {"auth": {"account": "msig", "kind": "multisig", "threshold": 2, "keys": ["bob", "dave"], "nonce": 3}})
        one = [{"member": 0, "key": "bob"}]
        self.assertEqual(self.verdict(w, transfer("msig", 4, one), PAUSED), {"error": "witness_members"})

    def test_an_exit_of_root_is_paused_not_root_cannot_exit_in_a_paused_block(self):
        w = world(*funded("alice"))
        self.assertEqual(self.verdict(w, root_exit("alice", 4), PAUSED), {"error": "paused"})
        self.assertEqual(self.verdict(w, root_exit("alice", 4), OPEN), {"error": "root_cannot_exit"})

    def test_an_exit_of_root_with_a_wrong_nonce_is_still_paused_first(self):
        w = world(*funded("alice"))
        self.assertEqual(self.verdict(w, root_exit("alice", 9), PAUSED), {"error": "paused"})
        self.assertEqual(self.verdict(w, root_exit("alice", 9), OPEN), {"error": "root_cannot_exit"})

    def test_the_two_hash_lock_closers_pass_the_filter(self):
        from seedbed.params import PAUSE_ADMITTED
        self.assertEqual(PAUSE_ADMITTED, ("htlc_claim", "htlc_refund"))


if __name__ == "__main__":
    unittest.main()
