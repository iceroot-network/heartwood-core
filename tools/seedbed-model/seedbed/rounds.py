"""The round schedule: at which block a milestone entry takes effect.

An entry takes effect at the first block whose height is at or after the entry's height and that opens a round
(docs/finality.md section 3.3, "When an activation height takes effect"; docs/spec/config.md, the paragraph after the
entry form; docs/spec/assets.md section 7 says the same of a feature). A comparison of heights alone is not the rule:
a block at the entry's height that does not open a round is judged under the values in force before the entry.

Which block opens a round (docs/finality.md section 3):

* by height (3.1): round `r` holds the heights `(r - 1) * N + 1 .. r * N`, so the round of a block is
  `(height - 1) div N + 1`;
* by slot (3.2), on a fresh network (origin slot 0, first round 1): the round of a block is `1 + slot div N`, a function of
  its slot alone.

`N` is the `activeValidators` of the first entry, and 1 when the first entry names none (docs/spec/config.md, the rules of
rounds by slot: "the round length is the first entry's `activeValidators` (1 when it sets none)"). With `N` 1 every block
is alone in its round, so every block opens one and an entry takes effect at the block of its own height. The sentence is
said of a file whose rounds are by slot; for rounds by height this model takes the same default, which is the node loader's,
and no stored record rests on it. A replay under a complete file (`milestones.from_file`) still asks the first entry for its
count, as a node asks before it starts. A block opens a
round when its round is greater than its parent's round; the genesis block (height 1, slot 0) opens round 1, so a chain is
walked from it with the parent `GENESIS_PARENT`: the first entry, at height 1, is in force at it, and an entry at a height
inside round 1 waits for the first block of round 2. The identity reference model has the same two functions
(`tools/idref/idref/model.py`: `round_of`, `round_of_slot`, and `_ensure_round`, which starts a round by slot when the
block's round is above the round the state holds).

`Schedule` walks a chain block by block and answers the `Params` in force for each block. The single-transaction records of
the vectors pass the switches themselves (`params_for_transaction`) and do not use it.
"""

from . import milestones

BY_SLOT, BY_HEIGHT = "slot", "height"
DEFAULT_COUNT = 1                                                  # the round length when the first entry names no validator count
GENESIS_PARENT = {"height": 1, "slot": 0, "entries_in_force": 1}   # the genesis block as the parent of the first replayed block


def round_of_height(height, n):
    """docs/finality.md 3.1: rounds by height."""
    return (height - 1) // n + 1


def round_of_slot(slot, n):
    """docs/finality.md 3.2, fresh network: rounds by slot."""
    return 1 + slot // n


def round_of(rounds, height, slot, n):
    if rounds == BY_SLOT:
        return round_of_slot(slot, n)
    if rounds == BY_HEIGHT:
        return round_of_height(height, n)
    raise ValueError(f"rounds: {rounds!r}")


class Schedule:
    """The entries of a milestone file against a chain.

    `spec` is the JSON form a replay record carries under `milestones`:
      {"chain_id": c?, "active_validators": N?, "rounds": "slot" | "height", "entries": [{"height", "set"}, ...],
       "parent": {"height", "slot", "entries_in_force"}}
    where `active_validators` stands for the first entry's `activeValidators`: a spec without the member is a file whose first
    entry names none, and its round length is 1 (`DEFAULT_COUNT`);
    or, with a complete milestone file as a node reads it (`milestones.from_file`),
      {"file": {"milestones": [{"height", key: value, ...}, ...]}, "parent": {...}}
    where the validator count and the kind of rounds are the first entry's and no member stands beside the file.
    `parent` is the block the first replayed block extends: its height, its slot and how many entries of the file, counted
    from the first, are in force at it. The file must pass the loader (`milestones.check`)."""

    def __init__(self, spec, chain_id=None):
        if "file" in spec:
            if set(spec) - {"file", "parent", "chain_id"}:
                raise ValueError("a schedule with a file has no member beside it but the parent")
            self.n, self.rounds, self.entries = milestones.from_file(spec["file"])
        else:
            self.n, self.rounds, self.entries = spec.get("active_validators", DEFAULT_COUNT), spec["rounds"], spec["entries"]
        if not isinstance(self.n, int) or not 1 <= self.n <= 53:
            raise ValueError("active_validators is 1 to 53")
        self.chain_id = spec.get("chain_id", chain_id if chain_id is not None else milestones.Params().chain_id)
        milestones.check(self.chain_id, self.entries)
        parent = spec["parent"]
        self.in_force = parent["entries_in_force"]
        if not 1 <= self.in_force <= len(self.entries) or self.entries[self.in_force - 1]["height"] > parent["height"]:
            raise ValueError("entries_in_force names an entry above the parent")
        self.parent_height = parent["height"]
        self.parent_round = round_of(self.rounds, parent["height"], parent["slot"], self.n)

    def opens_round(self, height, slot):
        return round_of(self.rounds, height, slot, self.n) > self.parent_round

    def block(self, height, slot):
        """Move to the block at `height` in `slot`, a child of the last block, and return the `Params` in force for it."""
        if height != self.parent_height + 1:
            raise ValueError("a block extends its parent by one height")
        rnd = round_of(self.rounds, height, slot, self.n)
        if rnd < self.parent_round:
            raise ValueError("a block is not in an earlier round than its parent")
        if rnd > self.parent_round:                       # the block opens a round: every entry at or below its height is in force
            while self.in_force < len(self.entries) and self.entries[self.in_force]["height"] <= height:
                self.in_force += 1
        self.parent_height, self.parent_round = height, rnd
        return milestones.params_of(self.chain_id, self.entries[:self.in_force])
