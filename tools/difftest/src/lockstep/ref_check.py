"""The finality reference's judgement of a lockstep chain by slot (standard library and tools/finality-ref).

The Rust harness builds a chain with the rules model leading and the state machine following, then hands
the facts it recorded to this script, which judges them against the finality reference's round module
(`finality_ref.rounds`, a separate implementation of the round arithmetic) and against the text of
docs/finality.md and docs/spec/economics.md, never against the model or the state machine:

* the round of every block, whether it opens a round and its producer index (`finality_ref.rounds`);
* the forging order of each round holds every seated validator once, the producer of a block is the
  validator at its index, and the seated rank is its place in the round's seated list;
* the reward of every block is the tier of its seated rank (economics.md: 10 + 11 + 11 + 11 + 10 seats,
  1.8 to 2.2 ROOT), so no block pays a secondary reward, and a complete round pays at most 106 ROOT;
* the missed slots of a block are exactly the slots between its parent's slot and its own, each assigned
  to the validator at its index in the order of the round the slot lies in, and the slots of a round no
  block opened go to the seated validators, one each;
* the consensus key a producer signed with is the key in force for it: a key update takes effect at the
  first round start after its block, one round later when the block is the last of its round (the parent
  of the block that opens the next one), unless a whole round stayed empty in between (finality.md section 4);
* on a chain whose headers carry the finality fields (`fields_lifted`): the fields of every header are the honest
  ones (the producer's previous block, the tally's expected prevoted height, rules 2 and 3 of finality.md section 5)
  and the finalized and expected prevoted heights after every block are those of the reference's tally
  (`finality_ref.tally`) fed with the headers; and, on a chain that enforces (`stall`), the record of the last
  advance and the pause of every block are those of finality.md section 13 as `finality_ref.stall` states them
  (a block is judged with its own round and the record after its parent, before its own votes), and every
  intent's verdict is `paused` exactly when its block was paused and its kind is not on the pause list;
* the header rules of finality.md section 5 on every header, by `finality_ref.validity.header_validity` in the
  chain's phase (`pre_lift` without the keys: rule 0, the three fields zero; `shadow` with `finality.fieldsFrom`
  alone: rules 1 and 4 refuse, 2 and 3 are counted; `enforced` with `finality.rulesFrom`: rules 1 to 4 refuse),
  with the expected set hash made by `finality_ref.validity.header_set_hash` from the round's seated set and the
  consensus key each seat holds for the round (set sequence 0 unless the round starts are judged, below), the
  producer's latest block read from the chain itself and the reference tally's expected prevoted height; a header
  the reference refuses is an error. It counts what the scenarios pin: the headers refused and the headers with
  a rule counted only, the headers whose producer's latest block lay within the reach (rule 3 in play), the height
  of the first block after which the finalized height is above the anchor, the blocks at each level of the stall
  rule, and the blocks after which the sticky rule held the expected prevoted height (a tally that reads step 5
  without it, the reference's own mutation `expected_mhp_not_sticky`, would have another value).
* the gated set change of finality.md section 11 on an enforced chain whose leader told, for every round start, what
  its election check read on the state before the opening block (`gate`: the ranking of every registered validator,
  the jailed and the resigned) and what the block left (the set sequence, the change it recorded): the reference makes
  every decision again with `finality_ref.setchange` and its own tally (`judge_round_start`): the effect at the first
  round start whose parent already has the election block final, the seated set after it, the counted sequence, the
  seated ranks (the ranking restricted to the seated set), the election check (only in a check round, never while a
  change is pending, one seat), and the one-seat bound between consecutive finalized heights; the set hash of every
  header is then made with the reference's own seated set and sequence. The ranking is the node's (its weights are
  ID's code); every choice made from it is the reference's. Without `gate` a seated set that changes on an enforced
  chain is an error (the rules model keeps the genesis set there).

* on an enforced chain with two-tips (`twotip`, the state-level two-tip: a producer's legal double sign, its second
  block made by the leader's own production path): the `MHPF` of every header is the producer's highest previous
  signed height on any chain (its latest block on the chain, or a higher block it signed that the chain took back,
  `twotip.signed`; the harness's convention for a producer that signed twice in one slot, not a rule of the forger: a record
  the forger keeps never holds such a pair (docs/finality.md section 12), and a second record holds the lower height);
  a validator whose key two forgers run (a two-tip with a second forger: every block it signed from its two-tip on names
  the forger, `"first"` or `"second"`, in `twotip.signed`) is judged by section 12 literally instead: the `MHPF` of each
  such block is `max(record, own_latest)`, the record being the highest height that forger signed in an earlier slot
  (a block that names no forger is the first forger's) and `own_latest` the producer's latest block on the chain; a
  pair across slots that an observer found (`cross`) is judged as any pair: its `EVIDENCE` by `judge_evidence`;
  every `EVIDENCE` the run posted is judged again by the reference (`judge_evidence`: stage 3 of
  docs/spec/operations.md 7.14 in the order of its table, with `finality_ref.evidence` for the object and the
  predicate and `finality_ref.setchange` for the bounds; the witnesses, rule EVR-9, are the node's alone: the
  reference has no signature scheme) and the reference's own book of penalties gives the jailed
  validators of every round start (they leave first at the election check) and the withheld blocks;
* on a chain whose leader tells the money of every block (`money`, the state machine leading): the economics of
  docs/spec/economics.md and docs/finality.md section 9.3 by the reference's book: a withheld block burns the
  producer's share (`finality_ref.setchange.withheld_split`) and credits it nothing of the reward, any other block
  credits the share; the header's economics hash is the hash of those results; ROOT's issued counter grows by the
  reward and its burned counter by the burned fees, the withheld share and the amounts of the block's `BURN`
  transactions (`burns`, read from the block's transactions).

The chain's parameters (`phase`, `fields_lifted`, `cadence`, the thresholds of `stall` and the lengths of
`penalties`) are the finality keys the scenario named for the first entry, never the milestone values the leader
reports; a cadence, a threshold or a length the scenario left out is null and is the reference's default
(`finality_ref.params.Params`).

Usage:  python3 -I -B ref_check.py        JSON on stdin, JSON on stdout: {"ok": true, "counts": {...}} or
{"ok": false, "errors": [...]}.
"""

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "..", "finality-ref")))

from finality_ref import evidence as REF_EVIDENCE  # noqa: E402
from finality_ref import recovery as REF_RECOVERY  # noqa: E402
from finality_ref import recoveryworld as REF_RECOVERYWORLD  # noqa: E402
from finality_ref import rounds as REF  # noqa: E402
from finality_ref import setchange as REF_SETCHANGE  # noqa: E402
from finality_ref import stall as REF_STALL  # noqa: E402
from finality_ref import validity as REF_VALIDITY  # noqa: E402
from finality_ref.hashing import th as REF_TH  # noqa: E402
from finality_ref.params import Params as REF_PARAMS  # noqa: E402
from finality_ref.params import scaled as REF_SCALED  # noqa: E402
from finality_ref.tally import Tally as REF_TALLY  # noqa: E402
from finality_ref.tally import TallyError as REF_TALLY_ERROR  # noqa: E402

ONE = 10**18
# docs/spec/operations.md 7.14, EVR-2: the first height at which the rules are enforced on a network created with
# `finality.rulesFrom`
FIRST_ENFORCED_HEIGHT = 2
ECONOMICS_TAG = b"heartwood/economics/v1"
# economics.md: five tiers of 10 + 11 + 11 + 11 + 10 seats
TIER_UPPER = (10, 21, 32, 43, 53)
TIER_TENTHS = (18, 19, 20, 21, 22)  # 1.8, 1.9, 2.0, 2.1 and 2.2 ROOT


def tier_reward(rank: int) -> int:
    for upper, tenths in zip(TIER_UPPER, TIER_TENTHS):
        if rank <= upper:
            return tenths * ONE // 10
    raise ValueError("rank %d has no tier" % rank)


def shuffle(n: int, round_number: int) -> list:
    """The forging order of docs/spec/blocks.md ("The forging order"), written from its text: a Durstenfeld shuffle
    of the indices 0..n-1 from a stream of SHA-256 blocks, the first of the ASCII decimal text of the round number
    and each next the hash of the one before, read four bytes at a time as little-endian u32 words; draw(b) takes
    the next word r, reads on while r >= 2^32 - (2^32 mod b), and returns r mod b; for i from n-1 down to 1,
    entry i swaps with entry draw(i + 1)."""
    block = hashlib.sha256(str(round_number).encode("ascii")).digest()
    words = []
    offset = 0

    def word():
        nonlocal block, offset
        if offset == 32:
            block, offset = hashlib.sha256(block).digest(), 0
        value = int.from_bytes(block[offset:offset + 4], "little")
        offset += 4
        return value

    def draw(b):
        while True:
            r = word()
            if r < 2**32 - (2**32 % b):
                return r % b

    order = list(range(n))
    for i in range(n - 1, 0, -1):
        j = draw(i + 1)
        order[i], order[j] = order[j], order[i]
    return order


def key_due(since: int, parent_height: int, parent_round: int, opened: int) -> bool:
    """finality.md section 4, from the text: an update takes effect from the first block of the next
    round, or of the round after it when the update's block is the last of its round; a round with no
    block at all between does not postpone it further."""
    return since != parent_height or opened - parent_round >= 2


def seat_material(req: dict):
    """The validator-set hash material of the chain: (chain id, genesis id, the account and the consensus keys of
    each genesis position by generation)."""
    st = req["set"]
    accounts = {int(p): bytes.fromhex(a) for p, a in st["accounts"].items()}
    keys = {int(p): [bytes.fromhex(k)] for p, k in st["keys"].items()}
    for p, generations in req["keys"].items():
        keys[int(p)] = [bytes.fromhex(k) for k in generations]
    return st["chain_id"], bytes.fromhex(st["genesis"]), accounts, keys


def expected_set_hash(req: dict, material, phase: str, seated, generations: dict, sequence: int = 0) -> bytes:
    """`header_set_hash` of a round's seated set with the key generation each seat holds for the round, at the set
    sequence `sequence` (0 on a chain whose set never changes through the gate)."""
    chain_id, genesis, accounts, keys = material
    seats = [(accounts[p], keys[p][generations.get(p, 0)]) for p in seated]
    return REF_VALIDITY.header_set_hash(chain_id, genesis, phase, sequence, seats)


class GateState:
    """What the reference holds of the gated set change: the seated set, the pending change, the set sequence and
    the changes recorded (each with the round of its election block and the round whose start applied it)."""

    def __init__(self, seated):
        self.seated = set(seated)
        self.pending = None
        self.sequence = 0
        self.changes = []
        self.checks = 0


def judge_round_start(gs: GateState, rnd: int, height: int, finalized_at_parent: int, facts: dict, node_seated,
                      params, fail, want_jailed=None, must_leave=()):
    """One round start of an enforced chain (docs/finality.md section 11, "Order at a round start"), on plain
    values: `finalized_at_parent` is the reference tally's finalized height after the parent of the opening block at
    `height`; `facts` what the node's election check read on the state before that block (`ranking`, `jailed`,
    `resigned`, as positions) and what the block left (`sequence`, `recorded`); `node_seated` the node's seated list
    of the round in rank order; `must_leave` the validators whose last evidence is at or above their seat start in the
    reference tally after the parent (docs/finality.md section 9.3), which the check treats as jailed while they are
    seated. The reference applies a due effect first, then runs the check. Every difference is
    a `fail` line naming the height, the round and the first member that differs. Answers the effect applied,
    (leaving, entering), or None."""
    effect = None
    # 1. the effect: the first round start whose parent already has the election block final
    pending = gs.pending
    if pending is not None and REF_SETCHANGE.takes_effect(pending, finalized_at_parent, True):
        gs.seated = (gs.seated - {pending.leaving}) | {pending.entering}
        gs.sequence = REF_SETCHANGE.next_sequence(gs.sequence)
        for change in gs.changes:
            if change["election_height"] == pending.election_height:
                change["effect_round"] = rnd
        effect = (pending.leaving, pending.entering)
        gs.pending = None
    node_set = set(node_seated)
    if node_set != gs.seated:
        fail("height %d (round %d): the node seats %s where the reference seats %s (finalized %d at the parent)"
             % (height, rnd, sorted(node_set - gs.seated), sorted(gs.seated - node_set), finalized_at_parent))
    if facts["sequence"] != gs.sequence:
        fail("height %d (round %d): the node's set sequence is %d, the reference counts %d"
             % (height, rnd, facts["sequence"], gs.sequence))
    ranking = list(facts["ranking"])
    unranked = sorted(gs.seated - set(ranking))
    if unranked:
        fail("height %d (round %d): the ranking the node read leaves out the seated %s" % (height, rnd, unranked))
        return effect
    # the seated validators are ranked among themselves by the ranking of every registered validator
    want_ranks = [v for v in ranking if v in gs.seated]
    if list(node_seated) != want_ranks and node_set == gs.seated:
        at = next(i for i, (a, b) in enumerate(zip(node_seated, want_ranks)) if a != b)
        fail("height %d (round %d): seated rank %d is %d, the ranking restricted to the seated set says %d"
             % (height, rnd, at + 1, node_seated[at], want_ranks[at]))
    # 2. the election check, on the ranking and the lists the node read; on a chain with evidence the jailed are the
    # reference's own (its book of penalties), and the node's list must be the same
    jailed, resigned = set(facts["jailed"]), set(facts["resigned"])
    if want_jailed is not None:
        want = set(want_jailed) & set(ranking)
        if jailed != want:
            fail("height %d (round %d): the node reads the jailed %s, the reference's book says %s"
                 % (height, rnd, sorted(jailed), sorted(want)))
        jailed = want
    eligible = [v for v in ranking if v not in jailed and v not in resigned]
    gs.checks += int(REF_SETCHANGE.is_check_round(rnd, params))
    leaving_first = (jailed | set(must_leave)) & gs.seated
    found = REF_SETCHANGE.election_check(rnd, params, ranking, sorted(gs.seated), leaving_first, eligible, gs.pending)
    want = None
    if found is not None:
        gs.pending = REF_SETCHANGE.Pending(height, found[0], found[1])
        gs.changes.append({"election_round": rnd, "election_height": height, "effect_round": None,
                           "leaving": found[0], "entering": found[1]})
        want = {"leaving": found[0], "entering": found[1], "election_height": height}
    if facts["recorded"] != want:
        fail("height %d (round %d): the node's election check records %s, the reference records %s"
             % (height, rnd, facts["recorded"], want))
    return effect


class PenaltyBook:
    """The reference's book of penalties (docs/finality.md section 9.3, docs/spec/operations.md 7.14): per accused
    position its last record (the round and height of the block that recorded it, the jail and withheld bounds) and
    every ordered pair of block ids recorded against it."""

    def __init__(self):
        self.records = {}
        self.pairs = {}

    def jailed(self, rnd: int) -> list:
        return sorted(v for v, r in self.records.items() if rnd < r["jail_end"])

    def withheld(self, producer: int, height: int, rnd: int) -> bool:
        r = self.records.get(producer)
        return r is not None and REF_SETCHANGE.block_withheld(r["withheld_until"], r["evidence_height"], height, rnd)


def judge_evidence(book: PenaltyBook, obj: bytes, rnd: int, height: int, positions: dict, accused_in_block,
                   params, round_of):
    """The verdict of docs/spec/operations.md 7.14 on an EVIDENCE carrying `obj` in the block at `height` of round
    `rnd`: stage 3 in the order of the table (EVR-1, 2, 3, 4, 8, 5, 6, 7, 10; EVR-11 cannot fail at these rounds)
    over the reference's book. Answers (None, (accused, record, pair)) or (code, None). The witnesses (EVR-9) are not
    judged here."""
    ev = REF_EVIDENCE.decode(obj)
    ha, hb = ev.headers()
    if ha.producer != hb.producer:
        return "evidence_producers_differ", None
    rounds = (round_of(ha.timestamp), round_of(hb.timestamp))
    if min(ha.height, hb.height) < FIRST_ENFORCED_HEIGHT or max(rounds) > rnd:
        return "evidence_height", None
    if REF_EVIDENCE.contradicting(REF_EVIDENCE.hv_of(ha), REF_EVIDENCE.hv_of(hb)) is None:
        return "evidence_not_contradicting", None
    accused = positions.get(bytes(ha.producer))
    if accused is None:
        return "evidence_not_validator", None
    if accused in accused_in_block:
        return "evidence_accused_twice", None
    last = book.records.get(accused)
    if last is not None and rnd < last["jail_end"]:
        return "evidence_accused_jailed", None
    if last is not None and rnd < last["withheld_until"]:
        return "evidence_accused_withheld", None
    pair = (ha.block_id(), hb.block_id())
    if pair in book.pairs.get(accused, set()):
        return "evidence_pair_recorded", None
    if REF_SETCHANGE.evidence_already_penalized(rounds, None if last is None else last["last_round"]):
        return "evidence_already_penalized", None
    record = {"last_round": rnd, "evidence_height": height, "jail_end": REF_SETCHANGE.jail_end_round(rnd, params),
              "withheld_until": REF_SETCHANGE.withheld_until_round(rnd, params)}
    return None, (accused, record, pair)


def economics_hash(burned_fees: int, donations, producer: bytes, payout: int) -> bytes:
    """docs/spec/economics.md, the economic-results hash: the donations in ascending bytewise order of address."""
    body = burned_fees.to_bytes(16, "little") + bytes([len(donations)])
    for address, amount in sorted(donations):
        body += address + amount.to_bytes(16, "little")
    return REF_TH(ECONOMICS_TAG, body + producer + payout.to_bytes(16, "little"))


def judge_money(b: dict, before, withheld: bool, producer: bytes, fail, counts: dict):
    """The money of the block `b` (docs/spec/economics.md; docs/finality.md 9.3 for a withheld block) against what
    the reference expects; `before` is the money of the block before it on the chain (None for the first)."""
    m = b["money"]
    height, reward = b["height"], b["reward"]
    donations = [(bytes.fromhex(a), int(x)) for a, x in m["donations"]]
    total_fee, burned_fees = int(m["total_fee"]), int(m["burned_fees"])
    share, paid = REF_SETCHANGE.withheld_split(reward, [x for _, x in donations])
    want_withheld = share if withheld else 0
    want_payout = (0 if withheld else share) + total_fee - burned_fees
    counts["withheld_blocks"] += withheld
    if int(m["withheld"]) != want_withheld:
        fail("height %d: the withheld share is %s, the reference says %s (withheld: %s)"
             % (height, m["withheld"], want_withheld, withheld))
    if int(m["forger_payout"]) != want_payout:
        fail("height %d: the producer is credited %s, the reference says %s" % (height, m["forger_payout"], want_payout))
    want_hash = economics_hash(burned_fees, donations, producer, want_payout)
    if bytes.fromhex(m["economics_hash"]) != want_hash:
        fail("height %d: the header's economics hash is not the hash of the results the reference expects" % height)
    if before is not None:
        issued = int(m["issued"]) - int(before["issued"])
        burned = int(m["burned"]) - int(before["burned"])
        if issued != reward:
            fail("height %d: ROOT's issued counter grows by %d, the reward is %d" % (height, issued, reward))
        burns = int(m.get("burns", 0))
        if burned != burned_fees + want_withheld + burns:
            fail("height %d: ROOT's burned counter grows by %d, the reference says %d"
                 % (height, burned, burned_fees + want_withheld + burns))
    counts["money_blocks"] += 1


def judge_unlifted(req: dict, fail, counts: dict) -> None:
    """Rule 0 on every header of a chain that never lifts the fields: the three fields are zero."""
    counts.update({"headers_judged": 0, "headers_refused": 0, "rules_counted": 0})
    for b in req["blocks"]:
        verdict = REF_VALIDITY.header_validity(
            phase=REF_VALIDITY.PRE_LIFT, height=b["height"], mhpf=b["mhpf"], mhp=b["mhp"],
            set_hash=bytes.fromhex(b["set_hash"]), expected_mhp=0, chain_latest_own=0, expected_set_hash=None,
            reach=0)
        counts["headers_judged"] += 1
        if verdict["invalid"]:
            counts["headers_refused"] += 1
            fail("height %d: the header breaks rule 0 before the lift (fields %d, %d and a set hash)"
                 % (b["height"], b["mhpf"], b["mhp"]))


def stall_params(stall: dict):
    """The thresholds of the stall rule a chain that enforces is judged with: the scenario's, and the reference's
    default for one it left out (null)."""
    named = {"stall_alert_rounds": stall.get("alert"), "stall_pause_rounds": stall.get("pause")}
    return REF_PARAMS(**{name: value for name, value in named.items() if value is not None})


def judge_finality(req: dict, fail, counts: dict, seat_changes: list, penalties: list) -> None:
    """The finality fields, the tally and the stall rule of a chain whose headers carry the fields, against the
    reference's tally and stall modules, reading the headers and the seating only (never the leader's tally)."""
    n = req["seats"]
    blocks = req["blocks"]
    seating = {int(r): v for r, v in req["seating"].items()}
    if not blocks:
        return
    phase = req.get("phase", REF_VALIDITY.SHADOW)
    material = seat_material(req)
    first_round = blocks[0]["round"]
    gate = req.get("gate") if phase == REF_VALIDITY.ENFORCED else None
    cadence = req.get("cadence")
    lengths = req.get("penalties") or {}
    named = {"election_check_rounds": cadence, "jail_election_checks": lengths.get("jail_checks"),
             "withheld_rounds": lengths.get("withheld_rounds")}
    params = REF_SCALED(n, **{k: v for k, v in named.items() if v is not None})
    # the two-tips: every block a producer signed (on the chain or taken back) and the evidence the run posted
    twotip = req.get("twotip")
    on_chain = {b.get("id") for b in blocks}
    all_signed = (twotip or {}).get("signed", [])
    off_chain = [s for s in all_signed if s[3] not in on_chain]
    # the validators whose key two forgers run, and the forger that signed each of their blocks
    forger_of = {s[3]: s[4] for s in all_signed if len(s) > 4}
    two_forgers = {s[0] for s in all_signed if len(s) > 4}
    book = PenaltyBook() if twotip is not None else None
    postings = {}
    for posted in (twotip or {}).get("evidence", []):
        postings.setdefault(posted["height"], []).append(posted)
    pairs = (twotip or {}).get("pairs", [])
    positions = {bytes.fromhex(a): int(p) for p, a in req["set"]["accounts"].items() if a is not None}
    accounts = {p: a for a, p in positions.items()}
    scheme = REF.fresh_genesis(n)
    slot_seconds = req.get("slot_seconds", 8)

    def round_of(timestamp):
        return scheme.round_of_slot(timestamp // slot_seconds)
    money_before = None
    gs = None
    if gate is not None:
        # every round start above the genesis block's is judged from the genesis set
        first_round = 1
        gs = GateState(seating[1]["seated"])
    seated_now = set(seating[first_round]["seated"])
    tally = REF_TALLY.anchored(params, 1, sorted(seated_now))
    # the same tally with step 5 read without the sticky rule: where its expected height differs, the sticky rule
    # is what holds the expected prevoted height
    loose = REF_TALLY.anchored(params, 1, sorted(seated_now), mutations=frozenset({"expected_mhp_not_sticky"}))
    stall = req.get("stall")
    levels = None if stall is None else stall_params(stall)
    last_advance = (1, 1)           # the genesis block applies the anchor
    last_own = {}
    paused_at = {}
    counts.update({"paused_blocks": 0, "advanced_under_pause": 0, "stalled_blocks": 0,
                   "headers_judged": 0, "headers_refused": 0, "rules_counted": 0, "floor_in_reach": 0,
                   "first_finalized": 0, "sticky_held": 0})
    if book is not None:
        counts.update({"evidence_applied": 0, "evidence_refused": 0, "pairs": len(pairs)})
    if blocks and blocks[0].get("money") is not None:
        counts.update({"withheld_blocks": 0, "money_blocks": 0})
    if gs is not None:
        counts.update({"election_checks": 0, "changes_recorded": 0, "changes_effective": 0, "set_sequence": 0})
    # the recovery records of the releases the run made (docs/finality.md section 14.2), as plain values
    records, ids_by_height = [], {1: material[1]}
    if req.get("recovery"):
        accounts_by_position = material[2]
        position_of = {a: p for p, a in accounts_by_position.items() if a is not None}
        ids_by_height.update({b["height"]: bytes.fromhex(b["id"]) for b in blocks})
        for r in req["recovery"]:
            members = tuple(sorted(accounts_by_position[p] for p in r["validators"]))
            records.append(REF_RECOVERY.RecoveryRecord(r["round"], r["set_id"], r["anchor_height"],
                                                       bytes.fromhex(r["anchor_id"]), members))
        counts.update({"recoveries_applied": 0, "recoveries_void": 0})
        if gs is None:
            fail("a recovery record on a chain whose leader told nothing of its round starts")
            return
    snapshots = [(tally.finalized, tuple(sorted(seated_now)))]
    if levels is not None:
        counts.update({"level_ok": 0, "level_stalled": 0, "level_paused": 0})
    for index, b in enumerate(blocks):
        height, f = b["height"], b.get("finality")
        if f is None:
            fail("height %d: the chain lifts the fields and the leader gave no finality record" % height)
            continue
        recovered = False
        # the seat starts of the tally after the parent, before step 0 and the effect (section 9.3, "must leave")
        parent_starts = {v: s.seat_start for v, s in tally.val.items()}
        if b["opens"] and gs is not None and records:
            # step 0 of the round start: each due record is decided on the state the earlier ones left
            parent_round = blocks[index - 1]["round"] if index else 1
            facts = gate.get(str(b["round"]))
            registered = set() if facts is None else {material[2][p] for p in facts["ranking"]}
            due = REF_RECOVERYWORLD.crossing_due(records, parent_round, b["round"])
            decisions = REF_RECOVERYWORLD.decide_in_order(due, tally.finalized, gs.sequence, height - 1,
                                                          lambda h: ids_by_height.get(h), registered)
            for rec, decision, why in decisions:
                if decision == REF_RECOVERY.REJECT:
                    fail("height %d (round %d): the node applies a block whose record (round %d, set id %d) the "
                         "reference refuses (%s)" % (height, b["round"], rec.round, rec.set_id, why))
                    return
                if decision == REF_RECOVERY.VOID:
                    counts["recoveries_void"] += 1
                    continue
                members = sorted(position_of[a] for a in rec.validators)
                try:
                    tally = REF_RECOVERY.reanchor(tally, rec, members)
                    loose = REF_RECOVERY.reanchor(loose, rec, members)
                except ValueError as e:
                    fail("height %d: the reference's re-anchor refuses the record: %s" % (height, e))
                    return
                gs.seated, gs.sequence, gs.pending = set(members), rec.set_id, None
                seated_now = set(members)
                snapshots = [(tally.finalized, tuple(sorted(seated_now)))]
                counts["recoveries_applied"] += 1
                recovered = True
            if recovered and levels is not None:
                # the crossing block counts as an advance and is judged free of the pause
                last_advance = (b["round"], height)
        if b["opens"] and gs is not None:
            facts = gate.get(str(b["round"]))
            if facts is None:
                fail("height %d opens round %d and the leader told nothing of its round start" % (height, b["round"]))
                break
            effect = judge_round_start(gs, b["round"], height, tally.finalized, facts, seating[b["round"]]["seated"],
                                       params, fail, None if book is None else book.jailed(b["round"]),
                                       () if book is None else
                                       [v for v, rec in book.records.items()
                                        if REF_SETCHANGE.must_leave(parent_starts.get(v), rec["evidence_height"])])
            if effect is not None:
                try:
                    tally.seat_change(effect[0], effect[1], height)
                    loose.seat_change(effect[0], effect[1], height)
                except REF_TALLY_ERROR as e:
                    fail("height %d: the reference's tally refuses the seat change %s: %s" % (height, effect, e))
                    break
            seated_now = set(gs.seated)
        elif b["opens"] and b["round"] != first_round:
            wanted = set(seating[b["round"]]["seated"])
            if wanted != seated_now and phase == REF_VALIDITY.ENFORCED:
                fail("height %d: the seated set changes on a chain that enforces finality and the leader told nothing "
                     "of its round starts (the rules model keeps the genesis set)" % height)
            for out, inn in zip(sorted(seated_now - wanted), sorted(wanted - seated_now)):
                tally.seat_change(out, inn, height)
                loose.seat_change(out, inn, height)
            seated_now = wanted
        # the producer's previous signed height: its latest block on the chain, or a higher block it signed in an
        # earlier slot that the chain took back (the first of a pair, or a block a second took back)
        if b["producer"] in two_forgers and b.get("id") in forger_of:
            # section 12 literally: max(the record of the forger that signed it, own_latest)
            forger = forger_of[b["id"]]
            want_mhpf = max([last_own.get(b["producer"], 0)]
                            + [s[1] for s in all_signed if s[0] == b["producer"] and s[2] < b["slot"]
                               and (s[4] if len(s) > 4 else "first") == forger])
        else:
            want_mhpf = max([last_own.get(b["producer"], 0)]
                            + [s[1] for s in off_chain if s[0] == b["producer"] and s[2] < b["slot"]])
        if b["mhpf"] != want_mhpf:
            fail("height %d: max_height_previously_forged %d, the producer's previous signed block is %d"
                 % (height, b["mhpf"], want_mhpf))
        if b["mhp"] != tally.expected:
            fail("height %d: max_height_prevoted %d, the reference's expected prevoted height is %d"
                 % (height, b["mhp"], tally.expected))
        # the header rules, with the producer's latest block read from the chain (the blocks before this one)
        latest = last_own.get(b["producer"], 0)
        if gs is not None:
            want_hash = expected_set_hash(req, material, phase, sorted(gs.seated), b.get("_gens", {}), gs.sequence)
        else:
            want_hash = expected_set_hash(req, material, phase, seating[b["round"]]["seated"], b.get("_gens", {}))
        verdict = REF_VALIDITY.header_validity(
            phase=phase, height=height, mhpf=b["mhpf"], mhp=b["mhp"], set_hash=bytes.fromhex(b["set_hash"]),
            expected_mhp=tally.expected, chain_latest_own=latest, expected_set_hash=want_hash, reach=params.reach)
        counts["headers_judged"] += 1
        counts["floor_in_reach"] += latest > 0 and latest >= max(0, height - params.reach)
        if verdict["invalid"]:
            counts["headers_refused"] += 1
            fail("height %d: the reference refuses the header by rule %s (phase %s)"
                 % (height, ", ".join(str(r) for r in verdict["invalid"]), phase))
        counts["rules_counted"] += bool(verdict["counted_only"])
        want_paused = False
        if levels is not None:
            rounds = REF_STALL.stall_rounds(b["round"], last_advance[0])
            level = REF_STALL.level(rounds, levels)
            want_paused = level == REF_STALL.PAUSED
            counts["stalled_blocks"] += level != REF_STALL.OK
            counts["level_" + level] += 1
        if b.get("money") is not None:
            withheld = book is not None and book.withheld(b["producer"], height, b["round"])
            judge_money(b, money_before, withheld, accounts.get(b["producer"], bytes(32)), fail, counts)
            money_before = b["money"]
        if book is not None:
            # the evidence judged in this block (carried or refused), in the order of its candidates; the book takes
            # what it carries after the block's round start and its own payout
            in_block = set()
            for posted in postings.get(height, []):
                pair = pairs[posted["pair"]]
                code, recorded = judge_evidence(book, bytes.fromhex(pair["object"]), b["round"], height, positions,
                                                in_block, params, round_of)
                if posted["verdict"] != code:
                    fail("height %d: the EVIDENCE of the pair at slot %d is %s by the node, %s by the reference"
                         % (height, pair["slot"], posted["verdict"] or "carried", code or "carried"))
                if recorded is None:
                    counts["evidence_refused"] += 1
                    continue
                accused, record, ids = recorded
                in_block.add(accused)
                book.records[accused] = record
                book.pairs.setdefault(accused, set()).add(ids)
                counts["evidence_applied"] += 1
                penalties.append(dict(record, accused=accused, slot=pair["slot"]))
        if recovered:
            want_paused = False
        if f["paused"] != want_paused:
            fail("height %d: judged paused is %s, the reference says %s (round %d, last advance %s)"
                 % (height, f["paused"], want_paused, b["round"], last_advance))
        paused_at[height] = want_paused
        before = tally.finalized
        try:
            tally.apply(height, b["producer"], b["mhpf"])
            loose.apply(height, b["producer"], b["mhpf"])
        except REF_TALLY_ERROR as e:   # a producer the reference does not seat: the chains have parted
            fail("height %d: the reference's tally refuses the header of %d: %s" % (height, b["producer"], e))
            break
        last_own[b["producer"]] = height
        advanced = tally.finalized > before
        if advanced:
            snapshots.append((tally.finalized, tuple(sorted(seated_now))))
        if advanced and not counts["first_finalized"]:
            counts["first_finalized"] = height
        counts["sticky_held"] += loose.expected != tally.expected
        if levels is not None and advanced:
            last_advance = (b["round"], height)
        counts["paused_blocks"] += want_paused
        counts["advanced_under_pause"] += want_paused and advanced
        if (f["finalized"], f["expected"]) != (tally.finalized, tally.expected):
            fail("height %d: finalized %d and expected %d, the reference's tally says %d and %d"
                 % (height, f["finalized"], f["expected"], tally.finalized, tally.expected))
        want_record = list(last_advance) if levels is not None else None
        if f["last_advance"] != want_record:
            fail("height %d: the record of the last advance is %s, the reference says %s"
                 % (height, f["last_advance"], want_record))
    if gs is not None:
        # the bound: the seated sets in force when the finalized height first reached two consecutive values differ
        # by at most one seat
        for (_, a), (h, c) in zip(snapshots, snapshots[1:]):
            if not REF_SETCHANGE.one_seat_ok(a, c, params.seats_per_change):
                fail("the seated sets in force when the finalized height reached %d and the value before it differ by "
                     "more than one seat" % h)
        counts["election_checks"] = gs.checks
        counts["changes_recorded"] = len(gs.changes)
        counts["changes_effective"] = sum(1 for c in gs.changes if c["effect_round"] is not None)
        counts["set_sequence"] = gs.sequence
        seat_changes.extend(gs.changes)
    if levels is None:
        return
    for o in req["outcomes"]:
        if o["height"] not in paused_at:
            fail("intent %d: height %d is no block of the chain" % (o["intent"], o["height"]))
            continue
        refused_paused = o["verdict"] == "refused:paused"
        want = paused_at[o["height"]] and o["pause_kind"] is None
        if refused_paused != want:
            fail("intent %d at height %d (kind %s): verdict %s, but the block is %s and the kind is %s the pause list"
                 % (o["intent"], o["height"], o["pause_kind"], o["verdict"],
                    "paused" if paused_at[o["height"]] else "free", "off" if o["pause_kind"] is None else "on"))


def judge(req: dict) -> dict:
    n = req["seats"]
    errors = []
    for b in req["blocks"]:
        b["reward"] = int(b["reward"])  # amounts travel as decimal strings

    def fail(message):
        if len(errors) < 40:
            errors.append(message)

    scheme = REF.fresh_genesis(n)
    chain = [(1, 0)] + [(b["height"], b["slot"]) for b in req["blocks"]]  # the genesis block: slot 0
    flags = REF.opens_round(chain, REF.Scheme(n=n, a1_height=1, slots=scheme), 0)
    # the genesis block opens round 1; the blocks after it are judged against their parents
    seating = {int(r): v for r, v in req["seating"].items()}
    by_round = {}
    previous_round = 1
    previous_slot, previous_height = 0, 1
    counts = {"blocks": 0, "opened": 0, "missed": 0, "empty_rounds": 0, "complete_rounds": 0}
    empty_rounds = []
    key_state = {}  # validator -> (generation in force, pending (generation, since) or None)
    updates = {}
    for u in req["updates"]:
        updates.setdefault(u["height"], []).append(u)
    for validator, generations in req["keys"].items():
        key_state[int(validator)] = [0, None]

    for (height, slot), flag, b in zip(chain[1:], flags[1:], req["blocks"]):
        counts["blocks"] += 1
        if b["height"] != height or b["slot"] != slot:
            fail("block %d: the record is out of order" % height)
            continue
        want_round = scheme.round_of_slot(slot)
        if b["round"] != want_round:
            fail("height %d slot %d: round %d, the reference says %d" % (height, slot, b["round"], want_round))
        want_index = scheme.producer_index(slot)
        if b["index"] != want_index:
            fail("height %d: producer index %d, the reference says %d" % (height, b["index"], want_index))
        if bool(b["opens"]) != flag:
            fail("height %d: opens is %s, the reference says %s" % (height, b["opens"], flag))
        if flag:
            counts["opened"] += 1
            gap = want_round - previous_round - 1
            for r in range(previous_round + 1, previous_round + 1 + gap):
                empty_rounds.append(r)
        seat = seating.get(want_round)
        if seat is None:
            fail("round %d has no seating" % want_round)
            continue
        if sorted(seat["order"]) != sorted(seat["seated"]) or len(set(seat["seated"])) != n:
            fail("round %d: the forging order is not the seated set once each" % want_round)
        want_order = [seat["seated"][i] for i in shuffle(n, want_round)]
        if seat["order"] != want_order:
            fail("round %d: the forging order is not the shuffle of the seated list for the round number" % want_round)
        if seat["order"][want_index] != b["producer"]:
            fail("height %d: the producer is not the validator at index %d of round %d" % (height, want_index, want_round))
        rank = seat["seated"].index(b["producer"]) + 1 if b["producer"] in seat["seated"] else 0
        if rank != b["rank"]:
            fail("height %d: seated rank %d, the round's list says %d" % (height, b["rank"], rank))
        if rank and b["reward"] != tier_reward(rank):
            fail("height %d: reward %s is not the tier of rank %d (%s)" % (height, b["reward"], rank, tier_reward(rank)))
        by_round.setdefault(want_round, []).append(b)

        # the missed slots of this block
        expect_slots = list(range(previous_slot + 1, slot))
        if [s for s, _ in b["missed"]] != expect_slots:
            fail("height %d: missed slots %s, the slots between say %s" % (height, [s for s, _ in b["missed"]], expect_slots))
        counts["missed"] += len(expect_slots)
        empty_here = {}
        for s, who in b["missed"]:
            r = scheme.round_of_slot(s)
            idx = scheme.producer_index(s)
            if r in seating:
                if seating[r]["order"][idx] != who:
                    fail("slot %d (round %d): assigned to %d, the round's order says %d" % (s, r, who, seating[r]["order"][idx]))
            else:
                empty_here.setdefault(r, []).append(who)
        gate_facts = (req.get("gate") or {}).get(str(want_round)) if flag else None
        for r, who in empty_here.items():
            # a round that no block opened: its slots go to the seated validators of the block that follows it,
            # in the shuffle of the empty round's own number (docs/finality.md section 4, read as the model reads it:
            # PROVISIONAL), one slot each; on an enforced chain whose round starts are judged, the parent round's
            # set in the rank order of the opening block's round start (the ranking it read restricted to that set)
            if gate_facts is not None and previous_round in seating:
                parent_set = set(seating[previous_round]["seated"])
                ordered = [v for v in gate_facts["ranking"] if v in parent_set]
                want = [ordered[i] for i in shuffle(n, r)] if len(ordered) == n else []
            else:
                want = [seat["seated"][i] for i in shuffle(n, r)]
            if len(who) != n or who != want:
                fail("empty round %d: its %d slots are not the seated validators in the shuffle of its number" % (r, len(who)))

        # keys: the update carried by a block is pending from its height; a round start enacts the due ones
        if flag:
            for v, state in key_state.items():
                if state[1] is not None and key_due(state[1][1], previous_height, previous_round, want_round):
                    state[0], state[1] = state[1][0], None
        b["_gens"] = {v: st[0] for v, st in key_state.items()}  # the key generation each updated seat holds here
        state = key_state.get(b["producer"])
        if state is not None:
            ids = req["keys"][str(b["producer"])]
            if b["key"] != ids[state[0]]:
                fail("height %d: v%d signed with key generation %s, the key in force is generation %d"
                     % (height, b["producer"], ids.index(b["key"]) if b["key"] in ids else "?", state[0]))
        for u in updates.get(height, []):
            st = key_state[u["validator"]]
            if st[1] is not None:
                fail("height %d: a second pending key for v%d" % (height, u["validator"]))
            st[1] = (st[0] + 1, height)
        previous_round, previous_slot, previous_height = want_round, slot, height

    # rounds: one slot per seat, at most 106 ROOT a round, and 106 exactly when every seat forged
    last_round = previous_round
    for r, blocks in sorted(by_round.items()):
        total = sum(x["reward"] for x in blocks)
        if total > 106 * ONE:
            fail("round %d pays %s, more than 106 ROOT" % (r, total))
        producers = [x["producer"] for x in blocks]
        if len(set(producers)) != len(producers):
            fail("round %d: a validator forged twice" % r)
        counts["complete_rounds"] += 1 if r < last_round else 0
        if len(blocks) == n and total != 106 * ONE:
            fail("round %d: all %d seats forged and the round pays %s, not 106 ROOT" % (r, n, total))
    counts["empty_rounds"] = len(empty_rounds)
    seat_changes = []
    penalties = []
    if req.get("fields_lifted"):
        judge_finality(req, fail, counts, seat_changes, penalties)
    elif "set" in req:
        judge_unlifted(req, fail, counts)
    return {"ok": not errors, "errors": errors, "counts": counts, "empty_rounds": empty_rounds,
            "seat_changes": seat_changes, "penalties": penalties}


def main() -> int:
    req = json.load(sys.stdin)
    try:
        out = judge(req)
    except Exception as e:  # the harness reports it; nothing is retried
        out = {"ok": False, "errors": ["%s: %s" % (type(e).__name__, e)], "counts": {}, "empty_rounds": [],
               "seat_changes": [], "penalties": []}
    sys.stdout.write(json.dumps(out, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
