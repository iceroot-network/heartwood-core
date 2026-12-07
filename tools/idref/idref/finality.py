"""The lift of the finality fields, the implied-vote tally and the stall rule inside the rules model.

Written from docs/finality.md (sections 5, 6 and 13), docs/spec/state.md ("The finality section") and
docs/spec/blocks.md (row 5a) and docs/spec/operations.md (stage 3). It belongs to the chains whose first
milestone entry sets `finality.fieldsFrom` (the **lift**: the first block above the genesis block, height 2
on a fresh network) and, for the stall rule, `finality.rulesFrom`. A chain without the keys keeps no
`FinState`: its headers, digests and verdicts are what they were.

* From the lift every header carries the honest fields: `max_height_previously_forged` (the height of the
  producer's previous block on the chain, 0 for a first block), `max_height_prevoted` (the tally's expected
  prevoted height) and `validator_set_hash` (the hash of the round's seated set with the consensus keys in
  force); rules 1 to 4 of finality.md section 5 are judged by `header_rule`, rules 2 and 3 only on a chain
  that enforces.
* The tally is the reference's (`tools/finality-ref`, `finality_ref.tally`): it is imported when a chain with
  the key is first used and not before, so that the rules model of a chain without the key reads no other
  tool. The tally record and the ninth section of the digest are the reference's too
  (`finality_ref.statedigest`), over the accounts of the seated validators.
* The stall rule (section 13) is written here: the record of the last advance of the finalized height after
  every block (the round and the height of the last block whose application advanced it; the genesis block,
  `(1, 1)`, before the first advance), the counter `stall_rounds`, the levels and the pause. A block is judged
  with its own round and the record after its parent, before its own votes are counted, so the block that
  advances the finalized height is itself judged under the pause and the next block is free.
* The tenth section of the digest, `finality-rules` (docs/spec/state.md, "The finality-rules section"), is
  written on a chain with `finality.rulesFrom` from the lift: `TH("heartwood/finality-rules/v1", rules record)`,
  the record built by the reference's encoder (`finality_ref.rulesrecord.rules_record`) from the model's own
  rules state: the set sequence and the pending change, the stall record, the penalty records, the recorded
  pairs and the key history of every registered validator (`since_round` its registration round, 1 for the
  genesis set, then the round whose start enacted its current consensus key, and each replaced key id with
  its first and last round).
* What the model does not carry it refuses to guess: on a chain that enforces finality an `EVIDENCE`
  transaction and an election check that would record a change (the gated set change, docs/finality.md
  section 11) stop the model with `NotModelled`, so that its set-change, penalty and pair parts are only ever
  the ones it holds (sequence 0, nothing pending, no penalty, no pair).
"""

import hashlib
import os
import sys
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from . import tags as TAGS

TAG_VALIDATOR_SET = "heartwood/validator-set/v1"
EVIDENCE_KIND = (0, 1)   # operations.md section 2: active only on a network that enforces finality


class NotModelled(Exception):
    """A chain that enforces finality reaches a rule the model does not carry (an EVIDENCE transaction, an
    election check that records a change): the model stops instead of writing a guessed tenth section."""

# The kinds of the pause list (finality.md section 13), by the names of the test material.
PAUSE_LIST = ("evidence", "validator_registration", "validator_resignation", "validator_resignation_revoke",
              "validator_update", "htlc_claim", "htlc_refund")

_REF_PATH = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "finality-ref"))
_REF = None


def _ref():
    """The finality reference's tally, parameters, state digest, rules record and set change, imported on
    first use."""
    global _REF
    if _REF is None:
        if _REF_PATH not in sys.path:
            sys.path.insert(0, _REF_PATH)
        from finality_ref import params, rulesrecord, setchange, statedigest, tally  # noqa: E402
        _REF = (params, statedigest, tally, rulesrecord, setchange)
    return _REF


# ---- the stall rule on plain values -----------------------------------------------------------------------


def stall_rounds(block_round: int, last_advance_round: int) -> int:
    """The round of the block being validated minus the round of the last block whose application advanced the
    finalized height, read from the state after the parent; never below 0."""
    return max(0, block_round - last_advance_round)


def level(rounds: int, alert: int, pause: int) -> str:
    """`paused` from the pause threshold, `stalled` from the alert threshold, else `ok`."""
    if rounds >= pause:
        return "paused"
    if rounds >= alert:
        return "stalled"
    return "ok"


def block_allowed(kinds: Sequence[str], rounds: int, alert: int, pause: int) -> bool:
    """A block is valid under the pause only if every transaction in it is of a kind of the pause list."""
    if level(rounds, alert, pause) != "paused":
        return True
    return all(k in PAUSE_LIST for k in kinds)


def pause_kind(tx) -> Optional[str]:
    """The name of the pause-list kind of a transaction of the model, None for a kind that is not on the list
    (the evidence kind and the claims and refunds of hash time-locked transfers have no operation here)."""
    kind = tx.kind
    if kind == (1, 2):
        return "validator_registration"
    if kind == (1, 7):
        return "validator_resignation_revoke" if tx.body["kind"] == 2 else "validator_resignation"
    if kind == (2, 4):
        return "validator_update"
    return None


# ---- the header rules on plain values ---------------------------------------------------------------------


def header_rule(*, enforced: bool, height: int, mhpf: int, mhp: int, set_hash: bytes, expected_mhp: int,
                latest_own: int, reach: int, expected_set_hash: bytes) -> Optional[str]:
    """Row 5a of blocks.md for a header at or above the lift: the first refusal, in the order rule 1, rule 4,
    rule 2 and rule 3 (the last two only on a chain that enforces finality), or None. `latest_own` is the
    height of the producer's latest block on the chain the block extends (0 when it has none), read from the
    chain and never from the tally."""
    if mhpf >= height:
        return "previous_forged_height_not_below_height"
    if set_hash != expected_set_hash:
        return "set_hash_mismatch"
    if enforced:
        if mhp != expected_mhp:
            return "max_height_prevoted_unexpected"
        if latest_own > 0 and latest_own >= max(0, height - reach) and mhpf < latest_own:
            return "previous_forged_height_below_latest"
    return None


# ---- the state of a chain with the key --------------------------------------------------------------------


@dataclass
class Stall:
    """The record of the last advance of the finalized height."""

    round: int
    height: int


@dataclass
class FinState:
    """The finality part of the state of a chain whose first milestone entry sets `finality.fieldsFrom`."""

    tally: object                               # finality_ref.tally.Tally; its validators are small integers
    accounts: List[bytes] = field(default_factory=list)       # id -> account
    ids: Dict[bytes, int] = field(default_factory=dict)       # account -> id
    last_own: Dict[bytes, int] = field(default_factory=dict)  # account -> height of its latest block on the chain
    stall: Optional[Stall] = None               # only on a chain that enforces finality
    # the rules state of a chain that enforces finality (state.md, "The finality-rules section"); `history` is
    # None on every other chain. The set change and the penalties keep their empty forms on a chain of this
    # model: what would change them stops it (NotModelled).
    sequence: int = 0
    pending: Optional[Tuple[int, bytes, bytes]] = None         # (election height, leaving, entering)
    penalties: Dict[bytes, Tuple[int, int, int, int]] = field(default_factory=dict)  # accused -> (jail_end,
    #                                                            withheld_until, evidence_height, last_round)
    pairs: Set[Tuple[bytes, bytes, bytes]] = field(default_factory=set)              # (accused, a, b)
    history: Optional[Dict[bytes, Tuple[int, List[Tuple[bytes, int, int]]]]] = None  # account -> (since_round,
    #                                                            [(replaced key id, first round, last round)])

    def id_of(self, account: bytes) -> int:
        if account not in self.ids:
            self.ids[account] = len(self.accounts)
            self.accounts.append(account)
        return self.ids[account]

    def account_of(self, i: int) -> bytes:
        return self.accounts[i]

    def members(self) -> List[bytes]:
        return sorted(self.accounts[i] for i in self.tally.val)


def params_of(cfg):
    """The tally's parameters for `activeValidators` seats: the quorum, and a reach of three rounds of heights."""
    return _ref()[0].scaled(cfg.active_validators)


def anchor(cfg, st) -> FinState:
    """The state after the genesis block of a chain with the key: the tally anchored on it (anchor height 1)
    with the first round's seated set, and the record of the last advance at the genesis block."""
    if len(st.round.seated) != cfg.active_validators:
        raise ValueError("the first round's seated set does not fill the seats")
    fs = FinState(tally=None)
    members = [fs.id_of(a) for a in sorted(st.round.seated)]
    fs.tally = _ref()[2].Tally.anchored(params_of(cfg), 1, members)
    if cfg.rules_from:
        fs.stall = Stall(st.round.number, st.height)
        # every validator of the genesis block, its current key in force since round 1
        fs.history = {a: (1, []) for a in sorted(st.validators)}
    return fs


def th(tag: str, data: bytes) -> bytes:
    t = tag.encode("ascii")
    return hashlib.sha256(bytes([len(t)]) + t + data).digest()


def set_hash(cfg, st) -> bytes:
    """`validator_set_hash` of a header: the hash of the round's seated set with the consensus keys in force,
    seats sorted bytewise by validator, with the set sequence 0 (the gated set change is not modelled)."""
    seats = sorted((a, st.validators[a].consensus[0]) for a in st.round.seated)
    body = (cfg.chain_id.to_bytes(8, "little") + st.genesis_hash + (0).to_bytes(4, "little")
            + b"".join(a + k for a, k in seats))
    return th(TAG_VALIDATOR_SET, body)


def honest_fields(cfg, st, producer: bytes) -> tuple:
    """(max_height_previously_forged, max_height_prevoted) an honest producer writes in a header over `st`."""
    return st.fin.last_own.get(producer, 0), st.fin.tally.expected


def judge_header(cfg, st, header) -> Optional[str]:
    """Row 5a for the header of a block over `st` (after the block's round start)."""
    fs = st.fin
    return header_rule(
        enforced=cfg.rules_from, height=header.height, mhpf=header.max_height_previously_forged,
        mhp=header.max_height_prevoted, set_hash=header.validator_set_hash, expected_mhp=fs.tally.expected,
        latest_own=fs.last_own.get(header.producer, 0), reach=fs.tally.p.reach,
        expected_set_hash=set_hash(cfg, st))


def paused(cfg, st) -> bool:
    """Whether a block judged over `st` (after its round start, so `st.round` is the block's round and the
    record is the one after its parent) is paused."""
    fs = st.fin
    if not cfg.rules_from or fs is None or fs.stall is None:
        return False
    return level(stall_rounds(st.round.number, fs.stall.round), cfg.stall_alert_rounds,
                 cfg.stall_pause_rounds) == "paused"


def apply_header(cfg, new, header) -> None:
    """The tally step of a block, the last step of its application: the seat changes its round start made (the
    accounts that left the seated set and those that entered, the entering ones voting from the block's height),
    then the header; then the record of the last advance. `new.round` is the block's round."""
    fs = new.fin
    held = set(fs.members())
    seated = set(new.round.seated)
    leaving = sorted(a for a in held if a not in seated)
    entering = sorted(a for a in seated if a not in held)
    if len(leaving) != len(entering):
        raise ValueError("the seated set changed its size: the tally replaces seats one for one")
    for out, inn in zip(leaving, entering):
        fs.tally.seat_change(fs.id_of(out), fs.id_of(inn), header.height)
    finalized = fs.tally.finalized
    fs.tally.apply(header.height, fs.id_of(header.producer), header.max_height_previously_forged)
    fs.last_own[header.producer] = header.height
    if fs.stall is not None and fs.tally.finalized > finalized:
        fs.stall = Stall(new.round.number, header.height)
    if fs.history is not None:   # a validator the block registered: its key in force from the block's round
        for a in sorted(new.validators):
            if a not in fs.history:
                fs.history[a] = (new.round.number, [])


def tally_payload(st) -> bytes:
    """The payload of the ninth section of the digest: the tagged hash of the tally record."""
    return _ref()[1].tally_digest(st.fin.tally, st.fin.account_of)


# ---- the rules state of a chain that enforces finality ----------------------------------------------------


def enact_key(st, account: bytes, replaced: bytes, number: int) -> None:
    """The round start of round `number` enacts a new consensus key of `account`: the key it replaces (key id
    `replaced`) joins the history with its first round and the last round before this one, and the current key
    is in force from `number`. Nothing on a chain without the enforcement key."""
    fs = st.fin
    if fs is None or fs.history is None:
        return
    since, entries = fs.history[account]
    if number <= since:
        raise ValueError("a key enacted in the round its predecessor came into force")
    fs.history[account] = (number, entries + [(replaced, since, number - 1)])


def rules_state(fs):
    """The model's rules state as the reference's plain values (`finality_ref.rulesrecord.RulesState`)."""
    return _ref()[3].RulesState(
        sequence=fs.sequence, pending=fs.pending, stall=(fs.stall.round, fs.stall.height),
        penalties=dict(fs.penalties), pairs=set(fs.pairs),
        history={a: (since, list(entries)) for a, (since, entries) in fs.history.items()})


def rules_record(fs) -> bytes:
    """The rules record of state.md: set-change part, stall part, penalty part, pair part, key-history part,
    by the reference's encoder."""
    return _ref()[3].rules_record(rules_state(fs))


def rules_payload_of(fs) -> bytes:
    """The payload of the tenth section: TH("heartwood/finality-rules/v1", rules record)."""
    return th(TAGS.FINALITY_RULES, rules_record(fs))


def rules_payload(st) -> bytes:
    """The payload of the tenth section of the digest of `st`."""
    return rules_payload_of(st.fin)


def rules_written(st) -> bool:
    """Whether the digest of `st` has the tenth section: a chain whose first entry sets `finality.rulesFrom`, at
    or above the lift (height 2)."""
    return st.fin is not None and st.fin.history is not None and st.height >= 2


def refuse_unmodelled_kind(cfg, kind) -> None:
    """On a chain that enforces finality the EVIDENCE transaction is active; the model does not carry its rules
    or its penalty and pair records, so it stops (NotModelled) instead of judging one. On any other chain the
    kind is not active and the caller refuses it as before."""
    if cfg.rules_from and tuple(kind) == EVIDENCE_KIND:
        raise NotModelled("an EVIDENCE transaction on a chain that enforces finality: the evidence rules and the "
                          "penalty and pair parts of the finality-rules section are not modelled")


def refuse_unmodelled_change(cfg, st, number: int, weights: Dict[bytes, int]) -> None:
    """The election check of docs/finality.md section 11 at the start of round `number`, on the state after the
    parent (`st`, before the start): if it would record a change, the model stops (NotModelled), since it
    carries neither the pending change nor its effect. The ranking is every registered validator by vote weight,
    descending, ties by account; eligible is registered, not resigned (no validator is jailed on a chain of this
    model). No check runs in round 1 (the genesis block's), outside the check rounds or with a change pending.
    `weights` are the vote weights the round start reads."""
    fs = st.fin
    if not cfg.rules_from or fs is None or number < 2:
        return
    params, _, _, _, setchange = _ref()
    p = params.scaled(cfg.active_validators, election_check_rounds=cfg.election_check_rounds)
    ranking = sorted(st.validators, key=lambda a: (-weights.get(a, 0), a))
    eligible = [a for a in ranking if st.validators[a].status == 0]
    change = setchange.election_check(number, p, ranking, st.round.seated, [], eligible, fs.pending)
    if change is not None:
        raise NotModelled("the election check of round %d would record a change (%s leaves, %s enters): the "
                          "gated set change is not modelled" % (number, change[0].hex(), change[1].hex()))


def config_errors(cfg) -> Optional[str]:
    """The refusal (code, detail) the configuration loader would give a config whose keys are inconsistent."""
    if cfg.fields_from and not cfg.rounds_by_slot:
        return "fields_from_without_slot_rounds"
    if cfg.rules_from and not cfg.fields_from:
        return "rules_from_without_fields_from"
    if cfg.stall_alert_rounds >= cfg.stall_pause_rounds or cfg.election_check_rounds < 1:
        return "bad_value"
    return None
