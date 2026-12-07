"""Tests of the reference's views of the held tree (src/lockstep/twotip_compare.py).

Run from tools/difftest:   python3 -B -m unittest discover -s tests -p 'test_twotip_compare.py'

The requests are plain values written here: headers of four validators with an id, a parent, a height, a slot, a
producer and the two finality fields, made as the honest builder makes them (no key, no signature, no byte of
anything). The answers are worked out by hand from docs/finality.md sections 5, 7 and 8.
"""

import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.normpath(os.path.join(HERE, "..", "src", "lockstep", "twotip_compare.py"))
GENESIS = (b"G" + bytes(31)).hex()


def hid(second, slot, producer, height):
    b = bytearray(32)
    b[0], b[1] = ord("H"), second
    b[2:6], b[6:10], b[10:14] = slot.to_bytes(4, "big"), producer.to_bytes(4, "big"), height.to_bytes(4, "big")
    return bytes(b).hex()


def header(second, slot, parent, height, mhpf=0, mhp=1):
    producer = 1 + slot % 4
    return {"id": hid(second, slot, producer, height), "parent": parent, "height": height, "slot": slot,
            "producer": producer, "mhpf": mhpf, "mhp": mhp}


def ask(ops):
    request = {"name": "t", "params": {"seats": 4, "reach": 11, "round_slots": 4}, "anchor": 1, "genesis": GENESIS,
               "members": [1, 2, 3, 4], "views": 1, "ops": ops}
    out = subprocess.run([sys.executable, "-I", "-B", TOOL], input=json.dumps(request), capture_output=True,
                         text=True, check=True)
    return json.loads(out.stdout)


def made_and_delivered(h, how):
    return [["make", 0, h, how], ["deliver", 0, h["id"], True]]


class TwotipCompareTest(unittest.TestCase):
    def chain_with_a_sibling_pair(self):
        a = header(0, 1, GENESIS, 2)
        x = header(0, 2, a["id"], 3)
        x2 = header(1, 2, a["id"], 3)
        ops = made_and_delivered(a, ["next"]) + made_and_delivered(x, ["next"])
        ops += made_and_delivered(x2, ["second", x["id"], True])
        return a, x, x2, ask(ops)

    def test_a_sibling_pair_is_a_double_forge_and_the_tip_goes_back_to_the_parent(self):
        a, x, x2, answer = self.chain_with_a_sibling_pair()
        self.assertTrue(answer["ok"], answer)
        first, second = answer["records"][3], answer["records"][5]
        self.assertEqual(first["fork"], "TakeCandidate")
        self.assertIsNone(first["pair"])
        self.assertEqual(second["pair"], [x["id"], "DoubleForge"])
        self.assertEqual(second["fork"], "pair")
        self.assertEqual(second["demotion"], [1, "parent"])
        self.assertEqual(second["tip"], a["id"])
        self.assertEqual(second["rules"], [])

    def test_the_builder_is_judged_by_the_reference_s_view(self):
        a, x, x2, answer = self.chain_with_a_sibling_pair()
        make = answer["records"][4]
        self.assertEqual(make, {"op": "make", "id": x2["id"], "parent": a["id"], "height": 3, "producer": 3,
                                "mhpf": 0, "mhp": 1})
        # the next header is expected on the parent the view stands on, with the producer's highest signed height
        y = header(0, 3, a["id"], 3)
        ops = [["make", 0, a, ["next"]], ["deliver", 0, a["id"], True], ["make", 0, x, ["next"]],
               ["deliver", 0, x["id"], True], ["make", 0, x2, ["second", x["id"], True]],
               ["deliver", 0, x2["id"], True], ["make", 0, y, ["next"]]]
        self.assertEqual(ask(ops)["records"][6]["parent"], a["id"])

    def test_a_header_with_an_unexpected_mhp_is_named_by_rule_2_and_never_taken(self):
        # a plain number of the request (no signed object): MHP 2 where the branch expects 1
        a = header(0, 1, GENESIS, 2, mhp=2)
        answer = ask(made_and_delivered(a, ["next"]))
        record = answer["records"][1]
        self.assertEqual(record["rules"], [2])
        self.assertIsNone(record["tally"])
        self.assertEqual(record["fork"], "invalid")
        self.assertEqual(record["tip"], GENESIS)

    def test_a_third_header_for_one_slot_is_an_error_of_the_request(self):
        a = header(0, 1, GENESIS, 2)
        x = header(0, 2, a["id"], 3)
        x2 = header(1, 2, a["id"], 3)
        x3 = dict(header(1, 2, GENESIS, 2), id=hid(2, 2, 3, 2))
        ops = made_and_delivered(a, ["next"]) + made_and_delivered(x, ["next"])
        ops += made_and_delivered(x2, ["second", x["id"], True]) + made_and_delivered(x3, ["second", x["id"], False])
        answer = ask(ops)
        self.assertFalse(answer["ok"])
        self.assertIn("a third header", answer["errors"][0])


    def honest_chain_of_two_forgers(self, cross=True):
        """Producer 2 (slots 1, 5, 9) runs its key in two forgers: its slot-5 header by the first, a second header on
        the parent's parent by the second, and its slot-9 header by the second. Each header takes the fields the
        reference's own make record names (the honest values), so every header is legal on its branch."""
        ops = []
        made = {}

        def make(second, slot, parent, height, how, forger=None):
            h = header(second, slot, parent, height)
            op = ["make", 0, h, how] + ([forger] if forger else [])
            request = ops + [op]
            want = ask_with(request, cross)["records"][-1]
            h["mhpf"], h["mhp"] = want["mhpf"], want["mhp"]
            ops.extend([op, ["deliver", 0, h["id"], True]])
            made[(slot, second)] = h
            return h

        a = make(0, 1, GENESIS, 2, ["next"])
        b = make(0, 2, a["id"], 3, ["next"])
        c = make(0, 3, b["id"], 4, ["next"])
        x = make(0, 5, c["id"], 5, ["next"], "first")
        y = make(1, 5, b["id"], 4, ["second", x["id"], False], "second")
        d = make(0, 6, c["id"], 5, ["next"])
        e = make(0, 7, d["id"], 6, ["next"])
        f = make(0, 8, e["id"], 7, ["next"])
        z = make(0, 9, f["id"], 8, ["next"], "second")
        return made, ops, ask_with(ops, cross)

    def test_a_second_forger_signs_by_its_own_record_and_its_next_header_contradicts_the_first(self):
        made, ops, answer = self.honest_chain_of_two_forgers()
        self.assertTrue(answer["ok"], answer)
        x, y, z = made[(5, 0)], made[(5, 1)], made[(9, 0)]
        # the first forger: the producer's highest signed height (slot 1, height 2); the second forger's record
        # starts from the chain of the parent's parent: the producer's latest header there (height 2)
        self.assertEqual((x["mhpf"], y["mhpf"]), (2, 2))
        # the second forger's next header: max(its record (4), own_latest (2)) = 4, below the first's height 5
        self.assertEqual(z["mhpf"], 4)
        records = answer["records"]
        at = {op[2]["id"] if op[0] == "make" else op[2]: i for i, op in enumerate(ops) if op[0] == "deliver"}
        self.assertEqual(records[at[y["id"]]]["demotion"], [1, "parent"])
        last = records[at[z["id"]]]
        self.assertEqual(last["rules"], [])
        self.assertIsNone(last["pair"])
        self.assertEqual(last["fork"], "TakeCandidate")
        self.assertIsNone(last["demotion"])
        self.assertEqual(last["contradicts"], [[x["id"], "OverlappingVotes"]])
        # the headers of other producers and the pair's own deliveries name no contradiction across slots
        self.assertEqual(records[at[y["id"]]]["contradicts"], [])

    def test_without_cross_no_record_names_contradictions_across_slots(self):
        _, _, answer = self.honest_chain_of_two_forgers(cross=False)
        self.assertTrue(answer["ok"], answer)
        self.assertTrue(all("contradicts" not in r for r in answer["records"]))

    def test_an_unknown_forger_is_an_error_of_the_request(self):
        a = header(0, 1, GENESIS, 2)
        answer = ask([["make", 0, a, ["next"], "third"]])
        self.assertFalse(answer["ok"])
        self.assertIn("unknown forger", answer["errors"][0])


def ask_with(ops, cross):
    request = {"name": "t", "params": {"seats": 4, "reach": 11, "round_slots": 4}, "anchor": 1, "genesis": GENESIS,
               "members": [1, 2, 3, 4], "views": 1, "ops": ops}
    if cross:
        request["cross"] = True
    out = subprocess.run([sys.executable, "-I", "-B", TOOL], input=json.dumps(request), capture_output=True,
                         text=True, check=True)
    return json.loads(out.stdout)


if __name__ == "__main__":
    unittest.main()
