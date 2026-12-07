"""The finality keys of the first milestone entry as the rules model's bridge takes them (src/n1/model_bridge.py).

Run from tools/difftest:   python3 -B -m unittest discover -s tests -p 'test_bridge_finality.py'

The bridge hands the keys of a scenario's `milestone` member to the model's configuration and has the strict
loader of tools/idref judge the entry they make. These tests read the combinations on plain values.
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
N1 = os.path.normpath(os.path.join(HERE, "..", "src", "n1"))
IDREF = os.path.normpath(os.path.join(HERE, "..", "..", "idref"))
sys.path.insert(0, N1)
sys.path.insert(0, IDREF)

import model_bridge  # noqa: E402
from idref import model as M  # noqa: E402
from idref.enc import Refusal as LoaderRefusal  # noqa: E402


def config():
    return M.Config(active_validators=53, revoke_delay=106, rounds_by_slot=True)


class TheKeys(unittest.TestCase):
    def test_the_keys_of_the_stall_scenario_reach_the_configuration(self):
        cfg = config()
        model_bridge.set_finality(cfg, {"finality.fieldsFrom": True, "finality.rulesFrom": True,
                                        "finality.stallAlertRounds": 1, "finality.stallPauseRounds": 2})
        self.assertEqual((cfg.fields_from, cfg.rules_from, cfg.stall_alert_rounds, cfg.stall_pause_rounds),
                         (True, True, 1, 2))

    def test_the_switches_alone_leave_the_thresholds_at_their_defaults(self):
        cfg = config()
        model_bridge.set_finality(cfg, {"finality.fieldsFrom": True, "finality.rulesFrom": True})
        self.assertEqual((cfg.stall_alert_rounds, cfg.stall_pause_rounds), (4, 24))

    def test_the_fields_alone_lift_without_enforcing(self):
        cfg = config()
        model_bridge.set_finality(cfg, {"finality.fieldsFrom": True})
        self.assertEqual((cfg.fields_from, cfg.rules_from), (True, False))

    def test_the_loaders_own_refusals_stop_the_run(self):
        with self.assertRaises(LoaderRefusal) as e:
            model_bridge.set_finality(config(), {"finality.rulesFrom": True})
        self.assertEqual(e.exception.code, "rules_from_without_fields_from")
        with self.assertRaises(LoaderRefusal) as e:
            model_bridge.set_finality(config(), {"finality.fieldsFrom": True, "finality.rulesFrom": True,
                                                 "finality.stallAlertRounds": 3, "finality.stallPauseRounds": 3})
        self.assertEqual(e.exception.code, "bad_value")

    def test_a_threshold_without_the_enforcement_key_is_refused(self):
        with self.assertRaises(ValueError) as e:
            model_bridge.set_finality(config(), {"finality.fieldsFrom": True, "finality.stallPauseRounds": 2})
        self.assertIn("finality_parameter_without_rules", str(e.exception))

    def test_a_key_the_model_does_not_carry_is_refused(self):
        with self.assertRaises(ValueError) as e:
            model_bridge.set_finality(config(), {"finality.withheldRounds": 3})
        self.assertIn("not a finality key the model carries", str(e.exception))

    def test_the_fields_need_rounds_by_slot(self):
        cfg = M.Config(active_validators=53, revoke_delay=106)
        with self.assertRaises(LoaderRefusal) as e:
            model_bridge.set_finality(cfg, {"finality.fieldsFrom": True})
        self.assertEqual(e.exception.code, "fields_from_without_slot_rounds")


class TheWorldAnswers(unittest.TestCase):
    """A world started with the keys of the stall scenario answers, for each block it forges and applies, whether the block
    was judged paused and the finality record after it (the genesis of the model's own tests, four seats)."""

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, os.path.join(IDREF, "tests"))
        from test_model import Net, ONE
        cfg = M.Config(active_validators=4, min_fee=1, revoke_delay=8, rounds_by_slot=True)
        net = Net(seats=4, cfg=cfg, valfund=ONE, allocations={"a": 1000 * ONE})
        context = M.SigContext(27668, net.ceremony)
        cls.genesis = [M.encode_t(t, context).hex() for t in net.genesis.txs]
        cls.ceremony = net.ceremony.hex()

    def world(self, finality):
        request = {"op": "init", "idref": "", "validators": 4, "chain_id": 27668, "donations": [],
                   "ceremony": self.ceremony, "genesis": self.genesis, "banned": False, "rounds_by_slot": True}
        if finality is not None:
            request["finality"] = finality
        return model_bridge.World(request)

    def blocks(self, world, count):
        out = []
        for _ in range(count):
            forged = world.handle({"op": "forge", "txs": [], "down_slots": [], "silent": [], "from_slot": 0})
            # the stand-in signature the model itself put on the block it forged
            applied = world.handle({"op": "apply", "signature": world.pending.witness[3:].hex()})
            out.append((forged, applied))
        return out

    def test_a_chain_with_the_stall_keys_answers_the_record_after_every_block(self):
        world = self.world({"finality.fieldsFrom": True, "finality.rulesFrom": True,
                            "finality.stallAlertRounds": 1, "finality.stallPauseRounds": 2})
        blocks = self.blocks(world, 12)
        records = [a["finality"] for _, a in blocks]
        self.assertEqual(records[0], {"paused": False, "finalized": 1, "expected": 1, "last_advance": [1, 1]})
        self.assertTrue(all(set(r) == {"paused", "finalized", "expected", "last_advance"} for r in records))
        # the first advance of four honest seats is in round 2, at height 7, and the record follows it
        first = next(i for i, r in enumerate(records) if r["finalized"] > 1)
        self.assertEqual((blocks[first][1]["height"], records[first]["last_advance"]), (7, [2, 7]))
        self.assertTrue(all(not forged["paused"] for forged, _ in blocks), "nobody stalls here")
        self.assertTrue(world.config_dict()["rules_from"])

    def test_a_chain_that_only_lifts_the_fields_has_no_record_of_the_last_advance(self):
        world = self.world({"finality.fieldsFrom": True})
        records = [a["finality"] for _, a in self.blocks(world, 8)]
        self.assertTrue(all(r["last_advance"] is None and not r["paused"] for r in records))
        self.assertGreater(records[-1]["finalized"], 1)

    def test_a_chain_without_the_keys_answers_nothing_of_finality(self):
        world = self.world(None)
        self.assertTrue(all("finality" not in a for _, a in self.blocks(world, 3)))


if __name__ == "__main__":
    unittest.main()
