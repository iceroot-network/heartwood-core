import unittest

from finality_ref import setchange as sc, worlds
from finality_ref.params import ICEROOT, Params
from finality_ref.rng import Rng


class RepeatOffenceTests(unittest.TestCase):
    """A second evidence object against one validator, at the mainnet values (J = 8 checks, R = 128
    rounds, a check every 24 rounds) on abstract chains: refused while jailed or withheld, accepted
    and applied once both periods are over."""

    def run_two(self, first, second, victim=5):
        """Evidence in round `first` and again in round `second` (round numbers; the first round of a world
        is round 1, so the world index of a round is the round number minus 1)."""
        p = ICEROOT
        ranking = list(range(60))
        rounds = [{} for _ in range(max(first, second))]
        rounds[first - 1]["jail"] = [ranking[victim]]
        rounds[second - 1].setdefault("jail", []).append(ranking[victim])
        return worlds.run_world(p, ranking, rounds)["log"]

    def verdict(self, log, rnd):
        return [e[0] for e in log if e[0] in ("jailed", "evidence_refused") and e[1] == rnd - 1]

    def test_worked_figures(self):
        p = ICEROOT
        self.assertEqual(sc.jail_end_round(30, p), 240)       # (30 // 24 + 1 + 8) * 24
        self.assertEqual(sc.withheld_until_round(30, p), 158)  # 30 + 128

    def test_refused_while_withheld_or_jailed_then_accepted(self):
        for probe, expected in ((31, "evidence_refused"), (157, "evidence_refused"), (158, "evidence_refused"),
                                (239, "evidence_refused"), (240, "jailed"), (241, "jailed")):
            log = self.run_two(30, probe)
            self.assertEqual(self.verdict(log, probe), [expected], probe)
        log = self.run_two(30, 240)
        # the log holds world indexes (round - 1): jail end round 456 and withheld bound 368 are 455 and 367
        self.assertEqual([e for e in log if e[0] == "jailed" and e[1] == 239][0][3:], [455, 367])

    def test_withheld_bound_binds_when_it_is_later(self):
        p = Params(election_check_rounds=1, jail_election_checks=2, withheld_rounds=20)
        ranking = list(range(60))
        self.assertEqual((sc.jail_end_round(1, p), sc.withheld_until_round(1, p)), (4, 21))   # evidence in round 1
        for probe, expected in ((4, "evidence_refused"), (20, "evidence_refused"), (21, "jailed"), (22, "jailed")):
            rounds = [{} for _ in range(probe)]
            rounds[0]["jail"] = [3]
            rounds[probe - 1].setdefault("jail", []).append(3)
            log = worlds.run_world(p, ranking, rounds)["log"]
            self.assertEqual(self.verdict(log, probe), [expected], probe)

    def test_property_over_random_first_offences(self):
        rng = Rng(0xF10)
        p = ICEROOT
        for _ in range(6):
            first = rng.below(100)
            je, wu = sc.jail_end_round(first, p), sc.withheld_until_round(first, p)
            bound = max(je, wu)
            for probe in (first + 1, wu - 1, je - 1, bound - 1, bound, bound + 1):
                if probe <= first:
                    continue
                log = self.run_two(first, probe, victim=rng.below(53))
                want = "jailed" if probe >= bound else "evidence_refused"
                self.assertEqual(self.verdict(log, probe), [want], (first, probe))
