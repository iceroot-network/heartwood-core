"""The recovery record, the release checkpoint and the forger's record rules."""
from dataclasses import dataclass
from typing import List, Optional, Sequence

from .evidence import HV, contradicting
from .hashing import TAG_RECOVERY, TAG_SET, th, u32, u64
from .params import Params
from .tally import Tally


# ---- hashes --------------------------------------------------------------------------------

def recovery_hash(chain_id: int, genesis_hash: bytes, rnd: int, set_id: int, anchor_height: int,
                  anchor_id: bytes, validators: Sequence[bytes]) -> bytes:
    body = (u64(chain_id) + genesis_hash + u32(rnd) + u32(set_id) + u32(anchor_height)
            + anchor_id + b"".join(validators))
    return th(TAG_RECOVERY, body)


def set_hash(chain_id: int, genesis_hash: bytes, sequence: int,
             seats: Sequence[tuple]) -> bytes:
    """seats: (validator account, consensus key id) pairs, sorted bytewise by validator."""
    ordered = sorted(seats, key=lambda s: s[0])
    body = u64(chain_id) + genesis_hash + u32(sequence) + b"".join(v + k for v, k in ordered)
    return th(TAG_SET, body)


# ---- recovery record ------------------------------------------------------------------------

@dataclass(frozen=True)
class RecoveryRecord:
    round: int
    set_id: int
    anchor_height: int
    anchor_id: bytes
    validators: tuple


def shape_ok(rec: RecoveryRecord, p: Params) -> bool:
    v = rec.validators
    return (len(v) == p.seats and len(set(v)) == p.seats and all(len(x) == 32 for x in v)
            and list(v) == sorted(v) and len(rec.anchor_id) == 32)


def install_refusals(rec: RecoveryRecord, p: Params, *, synced: bool, current_sequence: int,
                     finalized_round: int, release_finalized_height: int, local_finalized_height: int,
                     anchor_id_at_height: Optional[bytes], conflicting_finalized: bool,
                     release_round: int, listed_registered: bool = True,
                     change_pending: bool = False) -> List[str]:
    """Checks for installing a not yet applied future record on a synced node. The check that every listed
    account is a registered validator at the tip comes last and is made on a synced node only. With a set
    change pending at the installation (recorded, not yet in effect) a synced node also asks for a set id
    above the current sequence plus 1, the sequence the change reaches when it takes effect; that refusal
    takes the place of the sequence's. The stored records leave `change_pending` out (false)."""
    out = []
    if not shape_ok(rec, p):
        out.append("shape")
    if conflicting_finalized:
        out.append("conflicting_finalized_block")
    if synced and rec.set_id <= current_sequence:
        out.append("set_id_not_above_current_sequence")
    elif synced and change_pending and rec.set_id <= current_sequence + 1:
        out.append("set_id_reached_by_pending_change")
    if rec.round < max(release_round, finalized_round):
        out.append("round_not_future")
    if rec.anchor_height < max(release_finalized_height, local_finalized_height):
        out.append("anchor_below_finality")
    if synced:
        if anchor_id_at_height is None:
            out.append("anchor_missing")
        elif anchor_id_at_height != rec.anchor_id:
            out.append("anchor_mismatch")
        if not listed_registered:
            out.append("listed_not_registered")
    return out


def due_records(records: Sequence[RecoveryRecord], block_round: int, applied: set) -> List[RecoveryRecord]:
    """Unapplied records that are due at the first produced block whose round is at or past
    theirs, in round order."""
    return sorted((r for r in records if r.round <= block_round and (r.round, r.set_id) not in applied),
                  key=lambda r: (r.round, r.set_id))


APPLY, VOID, REJECT = "apply", "void", "reject"


def application_decision(rec: RecoveryRecord, *, parent_finalized: int, parent_sequence: int,
                         anchor_is_ancestor: bool) -> str:
    """What happens when a due record meets the state after the parent block. A record whose
    anchor is below the parent's finalized height is void whatever its set sequence or ancestry
    (counted as applied, changes nothing: a block must not become invalid because finality went
    on without the record); otherwise a record whose set sequence is not above the parent's, or
    whose anchor is not an ancestor of the parent, makes the applying block invalid; otherwise it
    is applied."""
    if rec.anchor_height < parent_finalized:
        return VOID
    if rec.set_id <= parent_sequence or not anchor_is_ancestor:
        return REJECT
    return APPLY


def restart_ok(applied_identity: Optional[tuple], stored_identity: Optional[tuple]) -> bool:
    """After application a restart compares the stored identity and state, nothing else."""
    return applied_identity is not None and applied_identity == stored_identity


def reanchor(old: Tally, rec: RecoveryRecord, members: Sequence[int]) -> Tally:
    """The re-anchor: counts cleared, expected MHP at the anchor, fields reset, old set sealed.
    The finalized height is never lowered and the chain tip does not move; the anchor block is an
    ancestor of the transition's parent, so it cannot lie above the tip."""
    if rec.anchor_height < old.finalized:
        raise ValueError("anchor below the finalized height")
    if rec.anchor_height > old.tip:
        raise ValueError("anchor above the tip")
    return Tally.anchored(old.p, rec.anchor_height, members, tip=old.tip, mutations=old.mut)


@dataclass(frozen=True)
class DecidedRow:
    """A record the node decided, as its store keeps it: outcome 1 applied, 2 void; the deciding block's height."""
    round: int
    set_id: int
    record_hash: bytes
    outcome: int
    height: int


@dataclass(frozen=True)
class ConfiguredRecord:
    """A record of the release the node runs: its identity and its hash."""
    round: int
    set_id: int
    record_hash: bytes


def restart_refusals(rows: Sequence[DecidedRow], configured: Sequence[ConfiguredRecord], tip_round: int,
                     first_height_at) -> List[tuple]:
    """The start's comparison of the decided records with the release's, every refusal in order (the first is the
    one the start names): each decided record, in ascending (round, set_id), that the release no longer holds or
    holds with another hash, as ("changed", round, set_id, height of the deciding block); then each record of the
    release, in ascending (round, set_id), whose round is at or below the stored tip's round and that the node never
    decided, as ("not_decided", round, set_id, height of the first stored block at or past its round). A decided
    record that agrees with its release record is not checked further."""
    held = {(c.round, c.set_id): c.record_hash for c in configured}
    decided = {(r.round, r.set_id) for r in rows}
    out = []
    for r in sorted(rows, key=lambda x: (x.round, x.set_id)):
        if held.get((r.round, r.set_id)) != r.record_hash:
            out.append(("changed", r.round, r.set_id, r.height))
    for c in sorted(configured, key=lambda x: (x.round, x.set_id)):
        if c.round <= tip_round and (c.round, c.set_id) not in decided:
            out.append(("not_decided", c.round, c.set_id, first_height_at(c.round)))
    return out


def anchor_bound_ok(anchor_height: int, counted_survivor_mhps: Sequence[int]) -> bool:
    """Release procedure check: anchored at or above the highest MHP in the counted survivors'
    signing records."""
    return all(anchor_height >= m for m in counted_survivor_mhps)


# ---- checkpoint -----------------------------------------------------------------------------

def checkpoint_ok(cp_height: int, cp_block_id: bytes, chain_block_id_at_height: Optional[bytes]) -> Optional[bool]:
    """True on a match, False on a mismatch (fatal), None when the node has not reached it yet."""
    if chain_block_id_at_height is None:
        return None
    return chain_block_id_at_height == cp_block_id


# ---- the forger's rules ---------------------------------------------------------------------

@dataclass(frozen=True)
class SigningRecord:
    height: int
    mhpf: int
    mhp: int
    block_id: bytes
    producer: bytes = bytes(32)


def live_prev(record: Optional[SigningRecord], own_latest: int) -> int:
    """`prev = max(record height bound, own_latest)`. The height bound of a record is the height of
    its block or, in a record that a confirmation rewrote, its `maxHeightPreviouslyForged`, which
    is above the block's height only after a confirmation (`docs/finality.md` section 12)."""
    return max(max(record.height, record.mhpf) if record else 0, own_latest)


def forge_decision(record: Optional[SigningRecord], own_latest: int, height: int, view_mhp: int,
                   producer: bytes = bytes(32)):
    """('skip', reason) or ('sign', (mhpf, mhp)). A candidate whose block id is not yet known
    is given an id that differs from every recorded one."""
    prev = live_prev(record, own_latest)
    if prev >= height:
        return ("skip", "previous_forged_height_not_below_height")
    if record is not None:
        cand = HV(height, producer, prev, view_mhp, b"\xff" * 32)
        rec = HV(record.height, producer, record.mhpf, record.mhp, record.block_id)
        if rec.block_id == cand.block_id:
            rec = HV(rec.height, rec.producer, rec.mhpf, rec.mhp, b"\x00" * 32)
        kind = contradicting(rec, cand)
        if kind is not None:
            return ("skip", "would_contradict_" + kind)
    return ("sign", (prev, view_mhp))


def confirm_record_values(own_latest: int, tip: int, expected_mhp: int,
                          operator_height: Optional[int] = None, operator_mhp: Optional[int] = None):
    """The values `confirm-record` writes: max(ownLatest, tip) and the current expected MHP, or
    the operator's higher values."""
    h = max(own_latest, tip)
    m = expected_mhp
    if operator_height is not None:
        h = max(h, operator_height)
    if operator_mhp is not None:
        m = max(m, operator_mhp)
    return h, m
