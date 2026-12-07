"""The stored chain by slot (vectors/fin) and the route corpus rows made from it.

Run from tools/idref:   python3 -m unittest discover -s tests -p 'test_slots_chain.py'

The chain is replayed with the rules model by slot; the round of every block, whether it opens a round and
its producer index are read from the finality reference's round module, which is separate from the model.
"""

import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "finality-ref")))

from finality_ref import rounds as REF  # noqa: E402
from idref import apicorpus as AC  # noqa: E402
from idref import apiref as R  # noqa: E402


class SlotsChain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.w = R.load_world("slots", AC.FIN_DIR)

    def test_the_config_of_the_files_reads_back(self):
        for name in ("tour", "devnet-53", "donations", "gaps"):
            with open(os.path.join(R.VEC_DIR, "genesis", name + ".json"), encoding="ascii") as f:
                config = json.load(f)["config"]
            self.assertEqual(R.config_to_dict(R.config_from_dict(config)), config, name)
        with open(os.path.join(AC.FIN_DIR, "genesis", "slots.json"), encoding="ascii") as f:
            config = json.load(f)["config"]
        self.assertTrue(config["rounds_by_slot"])
        self.assertEqual(R.config_to_dict(R.config_from_dict(config)), config)

    def test_every_block_is_in_the_round_the_reference_gives_its_slot(self):
        w, n = self.w, self.w.cfg.active_validators
        scheme = REF.fresh_genesis(n)
        previous = 1
        opened = 0
        for rec, state in zip(w.blocks, w.states):
            slot = rec.header.timestamp // w.cfg.block_time
            self.assertEqual(state.round.number, scheme.round_of_slot(slot), rec.height)
            if rec.height > 1:
                self.assertEqual(rec.header.producer, state.round.order[scheme.producer_index(slot)], rec.height)
            opened += state.round.number > previous
            previous = state.round.number
        self.assertGreaterEqual(opened, 2)
        # the chain has an empty round: round 3 holds no block
        self.assertNotIn(3, {s.round.number for s in w.states})
        self.assertEqual(w.state.round.number, 4)

    def test_the_round_rows_hold_the_fields_of_a_round_by_slot(self):
        with open(os.path.join(AC.OUT_DIR, "slots-round.jsonl"), encoding="ascii") as f:
            rows = [json.loads(line) for line in f]
        current = next(r for r in rows[1:] if r["id"] == "slots/round/current")["response"]
        self.assertEqual(current["round"], 4)
        self.assertEqual(current["first_height"], R.opening_height(self.w, 4))
        for seat in current["validators"]:
            self.assertEqual(set(seat) - {"rank", "name", "address", "forging_position", "blocks_produced"},
                             {"consensus_key_id", "vote_weight", "ranking_rank"})
            self.assertEqual(seat["rank"], seat["ranking_rank"])  # until a seated validator may rank below the seats
        later = next(r for r in rows[1:] if r["id"] == "slots/round/earlier")
        self.assertEqual(later["response"]["details"]["current_round"], 4)

    def test_the_corpus_files_are_the_generator_s(self):
        for chain in AC.FIN_CHAINS:
            for name, text in AC.render_parts(chain):
                with open(os.path.join(AC.OUT_DIR, name + ".jsonl"), encoding="ascii") as f:
                    self.assertEqual(f.read(), text, name)

    def test_a_chain_by_height_keeps_its_rows(self):
        # the stored chains by height answer as before: the corpus files are byte for byte the generator's
        for name in AC.CHAINS:
            with open(os.path.join(AC.OUT_DIR, name + ".jsonl"), encoding="ascii") as f:
                self.assertEqual(f.read(), AC.render(name), name)


if __name__ == "__main__":
    unittest.main()
