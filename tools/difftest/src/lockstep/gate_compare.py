"""The finality reference's set-change worlds for `difftest finality compare gate` (standard library and
tools/finality-ref).

The Rust harness draws worlds of plain values, runs them through heartwood-finality (`gate_world.rs`) and
hands the same worlds to this script, which runs each through `finality_ref.worlds.run_world` (written from
docs/finality.md alone) and answers its output: the log of penalties, effects and checks, each round's tip,
finalized height and set sequence, the one-seat bound, the final seated set and the tally digest. The
comparison is made on the Rust side.

Input (JSON on stdin):  {"worlds": [{"params": {...}, "initial_ranking": [...], "rounds": [...]}, ...]}
Output (JSON on stdout): {"ok": true, "outputs": [{...}, ...]} or {"ok": false, "errors": [...]}

Usage:  python3 -I -B gate_compare.py
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "..", "finality-ref")))

from finality_ref.params import Params  # noqa: E402
from finality_ref.worlds import run_world  # noqa: E402

KEYS = ("seats", "reach", "round_slots", "election_check_rounds", "stall_alert_rounds",
        "stall_pause_rounds", "jail_election_checks", "withheld_rounds", "origin_round")


def run(world):
    p = world["params"]
    params = Params(**{k: p[k] for k in KEYS if k in p})
    return run_world(params, world["initial_ranking"], world["rounds"])


def main():
    try:
        request = json.load(sys.stdin)
        answer = {"ok": True, "outputs": [run(w) for w in request["worlds"]]}
    except Exception as e:  # the harness reports it; nothing is retried
        answer = {"ok": False, "errors": ["%s: %s" % (type(e).__name__, e)]}
    json.dump(answer, sys.stdout)


if __name__ == "__main__":
    main()
