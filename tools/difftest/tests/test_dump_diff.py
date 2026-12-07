"""Tests of the comparison by section of two dumps (src/lockstep/dump_diff.py).

Run from tools/difftest:   python3 -B -m unittest discover -s tests -p 'test_dump_diff.py'

A state of the rules model of tools/idref is made of plain values (two accounts, a validator with a pending
consensus key and terms, a name, key-index entries, a round, a missed slot; the key ids are labels, no key and no
signature is made), its section payloads are written by the model's own csd2_payloads, and the decoder must read
every field back. A second state that differs in one plain field of one record must be named by that field.
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.normpath(os.path.join(HERE, "..", "src", "lockstep"))
IDREF = os.path.normpath(os.path.join(HERE, "..", "..", "idref"))
sys.path.insert(0, TOOL)
sys.path.insert(0, IDREF)

import dump_diff  # noqa: E402
from idref import model as M  # noqa: E402


def label(n):
    return bytes([n]) * 32


def plain_state():
    st = M.State(height=7, last_id=label(0xA0), last_timestamp=56)
    alice, bob, val = label(1), label(2), label(3)
    st.accounts[alice] = M.Account(nonce=2, balances={M.ROOT: 500}, auth=("key", label(0x11)),
                                   vote=[(b"valone", 6000), (b"valtwo", 4000)])
    st.accounts[bob] = M.Account(balances={M.ROOT: 9}, auth=("key2", label(0x12), label(0x13)))
    st.accounts[val] = M.Account(nonce=1, balances={M.ROOT: 77}, auth=("key", label(0x14)), name=b"valone",
                                 ever_validator=True)
    st.validators[val] = M.Validator(val, b"valone", (label(0x21), 1), (label(0x22), 1),
                                     pending=(label(0x23), 5, 3), terms=(500, 7, alice, 4), registered=1,
                                     produced=3, forged_fees=10, burned_fees=1, forged_rewards=300, donations=2,
                                     last_block=label(0xA0))
    st.names[b"valone"] = M.NameRec(val, 1, 0, 0)
    M.add_membership(st, label(0x21), 2, val)
    M.add_membership(st, label(0x23), 2, val)
    st.supply[M.ROOT].update(issued=1000, burned=4, block_rewards=300, burned_fees=1, donations=2)
    st.round = M.RoundState(2, [val], [val], {val: 3})
    st.missed = [(48, val)]
    return st


def line(st, side):
    return {"height": st.height, "round": st.round.number, "why": "opens", "side": side,
            "sections": [[n, p.hex()] for n, p in M.csd2_payloads(st)], "ranking": [], "pending": []}


class TheDecoder(unittest.TestCase):
    def test_every_section_of_the_model_reads_back_field_by_field(self):
        st = plain_state()
        sections = dict(M.csd2_payloads(st))
        self.assertEqual(dump_diff.decode("blocks", sections["blocks"])["tip"],
                         {"height": 7, "id": label(0xA0).hex(), "timestamp": 56})
        v = dump_diff.decode("validators", sections["validators"])[label(3).hex()]
        self.assertEqual(v["name"], "valone")
        self.assertEqual(v["consensus"], [label(0x21).hex(), 1])
        self.assertEqual(v["pending"], [label(0x23).hex(), 5, 3])
        self.assertEqual(v["terms"], [500, 7, label(1).hex(), 4])
        self.assertEqual((v["registered"], v["produced"], v["forged_rewards"], v["donations"]), (1, 3, 300, 2))
        self.assertEqual(v["last_block"], label(0xA0).hex())
        a = dump_diff.decode("accounts", sections["accounts"])
        self.assertEqual(a[label(1).hex()]["vote"], [["valone", 6000], ["valtwo", 4000]])
        self.assertEqual(a[label(2).hex()]["auth"], ["key2", label(0x12).hex(), label(0x13).hex()])
        self.assertEqual(a[label(3).hex()]["ever_validator"], 1)
        r = dump_diff.decode("rounds", sections["rounds"])["round"]
        self.assertEqual((r["number"], r["seated"], r["produced"]), (2, [label(3).hex()], {label(3).hex(): 3}))
        self.assertEqual(dump_diff.decode("missed", sections["missed"])["missed"]["slots"], [[48, label(3).hex()]])
        k = dump_diff.decode("key_index", sections["key_index"])
        self.assertEqual(k[label(0x23).hex()]["members"], [[2, label(3).hex()]])
        self.assertEqual(dump_diff.decode("names", sections["names"])["valone"]["holder"], label(3).hex())
        s = dump_diff.decode("supply", sections["supply"])[M.ROOT.hex()]
        self.assertEqual((s["issued"], s["burned"], s["block_rewards"]), (1000, 4, 300))

    def test_equal_lines_have_no_difference(self):
        st = plain_state()
        self.assertEqual(dump_diff.line_differences(line(st, "model"), line(st, "state")), [])

    def test_one_field_of_one_record_is_named_with_both_values(self):
        a, b = plain_state(), plain_state()
        b.validators[label(3)].pending = (label(0x23), 5, 4)
        diffs = dump_diff.line_differences(line(a, "model"), line(b, "state"))
        self.assertEqual(diffs, [(["section", "validators", label(3).hex(), "pending", 2], 3, 4)])

    def test_a_record_on_one_side_only_is_named_as_absent(self):
        a, b = plain_state(), plain_state()
        del b.names[b"valone"]
        diffs = dump_diff.line_differences(line(a, "model"), line(b, "state"))
        self.assertEqual([d[0][:3] for d in diffs], [["section", "names", "valone"]])
        self.assertEqual(diffs[0][2], "<absent>")


if __name__ == "__main__":
    unittest.main()
