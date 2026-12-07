"""The round start with a recovery record, and chains across it (docs/finality.md sections 4, 11, 13 and 14.2;
docs/spec/state.md for the undo parts), as ruled for the recovery record:

* **Due** (`crossing_due`): a record is due at exactly one block of a chain, the first produced block whose round is
  at or past the record's round, that is, the block that opens a round at or past it while its parent's round is
  below it. Several records due at one block are decided in ascending `(round, set_id)` order.
* **Decision** (`decide`, `decide_in_order`): on the parent's completed state, void first (the finalized height is
  above the anchor height), then reject (the set id not above the sequence; the anchor not an ancestor of the parent,
  so an anchor above the parent's height is never one; a listed account not a registered validator), else apply. A
  later record is decided on the state the earlier ones left (its void and sequence tests use the finalized height
  and the sequence after the earlier record), its anchor still judged against the parent block and its accounts in
  the parent's state. A reject makes the block invalid (`recovery_not_applicable`).
* **Step 0**, before the effect of a pending change and before the election check: an applied record drops the
  pending change, sets the sequence to its set id (which may skip), seats its accounts, re-anchors the tally at its
  anchor (counts cleared, finalized and expected the anchor height, every member fresh with `seat_start` anchor + 1,
  the tip unmoved; the finalized height is never lowered since such a record is void) and sets the last advance to
  the applying block's round and height. The round start then seats the set as any round start does: ranked among
  themselves by the ranking of every registered validator, the due consensus keys enacted, the key table taken after
  the enactment; then the check runs on the recovered set.
* **The crossing block** is judged after step 0: its stall counter is 0 (free of the pause) and rule 2 compares its
  `MHP` with the re-anchored expected height, the anchor height.
* **Empty rounds** between the parent and an opening block on an enforcing chain: their seated list is the parent
  round's set, in the rank order of the opening block's round start.

`run_world` is a fresh enforcing chain of abstract blocks (the genesis block at height 1 is the anchor, round 1);
world round `r` is round `1 + r`. Its producers are the honest forgers of the release: a seated validator that is not
offline signs when the forger's rule (`recovery.forge_decision` against its own last block) lets it, so a survivor
whose last header carried an `MHP` above a record's anchor keeps refusing until the chain reaches it. Every block
keeps the tally part (form 1, or form 2 at a block that applied a record) and the rules part of its undo record;
`revert_and_replay` takes the chain back through them and forward again.

Event keys of a world round (as `worlds.run_world`): `ranking`, `jail`, `resign`, `revoke`, `offline`, and `rotate`
(validators whose key update is due at the next round start at or after this round: the world's form of a key
update carried by an earlier block). Records: `{round, set_id, anchor_height, anchor, validators}` where `anchor` is
`"chain"` (the id the world's chain has, or will have, at that height) or `"other"` (another block's id).
"""
import hashlib
import struct
from typing import Callable, Dict, List, Optional, Sequence

from . import rulesrecord as rr
from . import statedigest as sd
from . import tallyform2 as f2
from .params import Params
from .recovery import (APPLY, REJECT, VOID, RecoveryRecord, SigningRecord, application_decision, forge_decision,
                       reanchor, recovery_hash, set_hash)
from .setchange import (Pending, election_check, jail_end_round, must_leave, next_sequence, takes_effect,
                        withheld_until_round)
from .stall import level, stall_rounds
from .tally import Tally

SEQUENCE, ANCHOR, LISTED = "sequence_not_above", "anchor_not_ancestor", "listed_not_registered"
CODE = "recovery_not_applicable"
CHAIN_ID = 0x1CE00001
GENESIS_HASH = hashlib.sha256(b"recovery-world/genesis").digest()


def _u32(x: int) -> bytes:
    return struct.pack("<I", x)


def block_id(seed: int, height: int, branch: int = 0) -> bytes:
    """The id of the world's block at `height` (branch 0) or of another block there (branch 1)."""
    return hashlib.sha256(b"recovery-world/block" + _u32(seed) + _u32(branch) + _u32(height)).digest()


def key_id(v: int, generation: int) -> bytes:
    return hashlib.sha256(b"recovery-world/key" + _u32(v) + _u32(generation)).digest()


# ---- due and decision ---------------------------------------------------------------------------------------------

def crossing_due(records: Sequence[RecoveryRecord], parent_round: int, block_round: int) -> List[RecoveryRecord]:
    """The records due at a block of round `block_round` whose parent is of round `parent_round`."""
    return sorted((r for r in records if parent_round < r.round <= block_round), key=lambda r: (r.round, r.set_id))


def decide(rec: RecoveryRecord, finalized: int, sequence: int, anchor_is_ancestor: bool,
           listed_registered: bool) -> tuple:
    """(decision, reason): void first, then the reasons of a reject in the order sequence, anchor, accounts."""
    d = application_decision(rec, parent_finalized=finalized, parent_sequence=sequence,
                             anchor_is_ancestor=anchor_is_ancestor)
    if d == VOID:
        return VOID, None
    if d == REJECT:
        return REJECT, SEQUENCE if rec.set_id <= sequence else ANCHOR
    if not listed_registered:
        return REJECT, LISTED
    return APPLY, None


def decide_in_order(due: Sequence[RecoveryRecord], finalized: int, sequence: int, parent_height: int,
                    id_at: Callable[[int], Optional[bytes]], registered: set) -> List[tuple]:
    """[(record, decision, reason)] in order; the list stops at the first reject (the block is invalid)."""
    out = []
    for rec in due:
        ancestor = rec.anchor_height <= parent_height and id_at(rec.anchor_height) == rec.anchor_id
        listed = all(a in registered for a in rec.validators)
        d, why = decide(rec, finalized, sequence, ancestor, listed)
        out.append((rec, d, why))
        if d == REJECT:
            break
        if d == APPLY:
            finalized, sequence = rec.anchor_height, rec.set_id
    return out


# ---- the world ----------------------------------------------------------------------------------------------------

def make_records(specs: Sequence[Dict], seed: int) -> List[RecoveryRecord]:
    out = []
    for s in specs:
        branch = {"chain": 0, "other": 1}[s["anchor"]]
        out.append(RecoveryRecord(round=s["round"], set_id=s["set_id"], anchor_height=s["anchor_height"],
                                  anchor_id=block_id(seed, s["anchor_height"], branch),
                                  validators=tuple(sorted(sd.account_of_id(v) for v in s["validators"]))))
    return out


def _pending_accounts(pd: Optional[Pending]):
    return None if pd is None else (pd.election_height, sd.account_of_id(pd.leaving), sd.account_of_id(pd.entering))


def run_world(p: Params, initial_ranking: List[int], rounds: List[Dict], record_specs: Sequence[Dict],
              seed: int = 1) -> Dict:
    """Run the world; answers the per-round rows, the log, the refusal (or None) and the blocks (each with its undo
    parts and the digests after it) for `revert_and_replay`."""
    acct = sd.account_of_id
    records = make_records(record_specs, seed)
    ranking = list(initial_ranking)
    seated = sorted(ranking[:p.seats])
    tally = Tally.anchored(p, 1, seated)
    rules = rr.RulesState.at_lift([acct(v) for v in ranking])
    keys = {v: 0 for v in ranking}
    due_keys: set = set()
    pending: Optional[Pending] = None
    jail_end: Dict[int, int] = {}
    withheld: Dict[int, int] = {}
    evidence_height: Dict[int, int] = {}
    resigned: set = set()
    last: Dict[int, SigningRecord] = {}
    parent_round = p.origin_round
    empty: List[int] = []
    rows: List[Dict] = []
    log: List[list] = []
    blocks: List[Dict] = []
    refused = None

    def snapshot():
        return sd.tally_record(tally).hex(), rr.rules_record(rules).hex()

    genesis_snapshot = snapshot()

    for r, ev in enumerate(rounds):
        rnd = p.origin_round + r
        if "ranking" in ev:
            ranking = list(ev["ranking"])
        jail_next, withheld_next = dict(jail_end), dict(withheld)
        recorded = []
        for v in ev.get("jail", []):
            if (v in jail_next and r < jail_next[v]) or (v in withheld_next and r < withheld_next[v]):
                log.append(["evidence_refused", r, v])
                continue
            jail_next[v] = jail_end_round(rnd, p) - p.origin_round
            withheld_next[v] = withheld_until_round(rnd, p) - p.origin_round
            recorded.append(v)
            log.append(["jailed", r, v, jail_next[v], withheld_next[v]])
        resigned |= set(ev.get("resign", []))
        resigned -= set(ev.get("revoke", []))
        due_keys |= set(ev.get("rotate", []))
        offline = set(ev.get("offline", []))
        registered = {acct(v) for v in ranking}

        # The plan of the round start (read only until a block opens the round).
        plan_tally = tally.clone()
        decisions: List[tuple] = []
        applied: List[RecoveryRecord] = []
        seq, pend, new_seated, effect = rules.sequence, pending, list(seated), None
        if r > 0:
            due = crossing_due(records, parent_round, rnd)
            decisions = decide_in_order(due, tally.finalized, rules.sequence, tally.tip,
                                        lambda h: block_id(seed, h), registered)
            applied = [x for x, d, _ in decisions if d == APPLY]
            for x in applied:
                plan_tally = reanchor(plan_tally, x, [sd.id_of_account(a) for a in x.validators])
            if applied:
                seq, pend = applied[-1].set_id, None
                new_seated = sorted(sd.id_of_account(a) for a in applied[-1].validators)
            elif pending is not None and takes_effect(pending, tally.finalized, True):
                effect = pending
                new_seated = sorted((set(seated) - {pending.leaving}) | {pending.entering})
                seq, pend = next_sequence(rules.sequence), None
        ranked = [v for v in ranking if v in new_seated]
        k = r % len(ranked)
        order = ranked[k:] + ranked[:k]
        h0 = tally.tip + 1
        view = plan_tally.expected
        signers = []
        for v in order:
            if v in offline:
                continue
            d = forge_decision(last.get(v), last[v].height if v in last else 0, h0, view, acct(v))
            if d[0] == "sign":
                signers.append(v)
                break
            log.append(["forger_skips", r, v, d[1]])
        if decisions and decisions[-1][1] == REJECT and any(v not in offline for v in order):
            x, _, why = decisions[-1]
            refused = {"r": r, "round": rnd, "height": h0, "code": CODE, "record": [x.round, x.set_id],
                       "reason": why}
            log.append(["refused", r, h0, CODE, x.round, x.set_id, why])
            break
        if not signers:
            empty.append(r)
            continue

        # A block opens the round: the round start takes effect.
        between = [v for v in ranking if v in seated]
        for e in empty:
            rows.append({"r": e, "round": p.origin_round + e, "opened": False, "seated": between, "missed": sorted(between)})
        empty = []
        before = tally.clone()
        seat_ops = []
        for x, d, why in decisions:
            log.append(["recovery", r, x.round, x.set_id, d])
        if applied:
            tally = plan_tally
        if effect is not None:
            seat_ops.append(tally.seat_change(effect.leaving, effect.entering, h0))
            log.append(["effect", r, effect.leaving, effect.entering, seq])
        enacted = []
        for v in sorted(due_keys):
            enacted.append((acct(v), key_id(v, keys[v])))
            keys[v] += 1
        due_keys = set()
        seated = new_seated
        pending = pend
        if r > 0:
            jailed_now = {v for v, e in jail_end.items() if r < e}
            eligible = [v for v in ranking if v not in jailed_now and v not in resigned]
            # section 9.3: the seat starts of the tally after the parent block, before step 0 and the effect
            leave = {v for v in seated
                     if must_leave(before.val[v].seat_start if v in before.val else None, evidence_height.get(v))}
            res = election_check(rnd, p, ranking, seated, (jailed_now | leave) & set(seated), eligible, pending)
            if res is not None:
                pending = Pending(h0, res[0], res[1])
                log.append(["election", r, h0, res[0], res[1]])
        last_advance = rnd if applied else rules.stall[0]
        opener_level = level(stall_rounds(rnd, last_advance), p)
        row = {"r": r, "round": rnd, "opened": True, "height": h0, "seated": ranked, "sequence": seq,
               "set_hash": set_hash(CHAIN_ID, GENESIS_HASH, seq,
                                    [(acct(v), key_id(v, keys[v])) for v in seated]).hex()[:16],
               "keys": [[v, keys[v]] for v in ranked], "mhp": tally.expected, "level": opener_level,
               "decisions": [[x.round, x.set_id, d, why] for x, d, why in decisions]}

        # The blocks of the round: the opener first, then each seated validator in order once.
        missed = []
        first = r > 0                       # the genesis block opened world round 0
        for v in order:
            if v in offline:
                missed.append(v)
                continue
            h = tally.tip + 1
            d = forge_decision(last.get(v), last[v].height if v in last else 0, h, tally.expected, acct(v))
            if d[0] != "sign":
                if not first:
                    log.append(["forger_skips", r, v, d[1]])
                missed.append(v)
                continue
            mhpf, mhp = d[1]
            fin_before = tally.finalized
            op = tally.apply(h, v, mhpf)
            bu = sd.block_undo(seat_ops + [op] if first else [op])
            part = f2.encode_form2(before, bu) if first and applied else sd.encode_undo(bu)
            e = rr.Effect(round=rnd, opens=first,
                          set_change=(seq, _pending_accounts(pending)) if first else None,
                          advance=(first and bool(applied)) or tally.finalized > fin_before,
                          enacted=enacted if first else [])
            ru = rr.apply_block(rules, e, h, p)
            last[v] = SigningRecord(h, mhpf, mhp, block_id(seed, h), acct(v))
            blocks.append({"height": h, "round": rnd, "opens": first, "producer": v, "mhpf": mhpf, "mhp": mhp,
                           "reanchors": [(x.anchor_height, [sd.id_of_account(a) for a in x.validators])
                                         for x in applied] if first else [],
                           "seat_ops": [(effect.leaving, effect.entering)] if first and effect else [],
                           "effect": e, "tally_part": part, "rules_part": rr.encode_undo_part(ru),
                           "after": snapshot()})
            first = False
        if r > 0 and len(blocks) and blocks[-1]["round"] != rnd:
            raise AssertionError("an opened round without its opening block")
        parent_round = rnd
        row.update({"missed": sorted(missed), "tip": tally.tip, "finalized": tally.finalized,
                    "expected": tally.expected, "stall": list(rules.stall), "digest": tally.digest()[:8].hex()})
        rows.append(row)
        jail_end, withheld = jail_next, withheld_next
        for v in recorded:
            evidence_height[v] = h0
    for e in empty:
        rows.append({"r": e, "round": p.origin_round + e, "opened": False, "seated": None, "missed": None})
    return {"rows": rows, "log": log, "refused": refused, "final_seated": seated,
            "records": [recovery_hash(CHAIN_ID, GENESIS_HASH, x.round, x.set_id, x.anchor_height, x.anchor_id,
                                      x.validators).hex()[:16] for x in records],
            "blocks": blocks, "genesis": genesis_snapshot, "params": p}


# ---- undo and replay across the crossing --------------------------------------------------------------------------

def revert_and_replay(world: Dict, down_to: int) -> Dict:
    """Take the world's chain back from its tip to height `down_to` through the stored undo parts of each block
    (read with the readers' checks), checking the tally record and the rules record after each revert against
    those the forward run had at that height, then apply the same blocks again and check them once more. Answers
    the forms of the tally parts, the revert's and the replay's verdicts, and the sizes of the form-2 parts."""
    p = world["params"]
    blocks = world["blocks"]
    by_height = {b["height"]: b for b in blocks}
    tip = blocks[-1]["height"]
    t, _ = f2.read_tally_record(bytes.fromhex(blocks[-1]["after"][0]), tip, p)
    rules = rr.decode_rules_record(bytes.fromhex(blocks[-1]["after"][1]), p)
    snap = lambda: (sd.tally_record(t).hex(), rr.rules_record(rules).hex())
    revert_ok = True
    for h in range(tip, down_to, -1):
        b = by_height[h]
        part = f2.decode_part(b["tally_part"], h, p, opened_round=b["opens"], rules_from=True)
        ru = rr.decode_undo_part(b["rules_part"], h, p)
        f2.revert(t, part, h)
        rr.revert_block(rules, ru, h, b["round"], b["opens"], recovery=part.form == 2)
        want = by_height[h - 1]["after"] if h - 1 in by_height else world["genesis"]
        revert_ok = revert_ok and snap() == want
    replay_ok = True
    for h in range(down_to + 1, tip + 1):
        b = by_height[h]
        for anchor, members in b["reanchors"]:
            t = reanchor(t, RecoveryRecord(0, 0, anchor, bytes(32), ()), members)
        for leaving, entering in b["seat_ops"]:
            t.seat_change(leaving, entering, h)
        t.apply(h, b["producer"], b["mhpf"])
        rr.apply_block(rules, b["effect"], h, p)
        replay_ok = replay_ok and snap() == b["after"]
    return {"forms": [[b["height"], b["tally_part"][0]] for b in blocks if b["tally_part"][0] != 1],
            "form2_bytes": [[b["height"], len(b["tally_part"]), hashlib.sha256(b["tally_part"]).hexdigest()[:16]]
                            for b in blocks if b["tally_part"][0] == 2],
            "reverted_to": down_to, "revert_ok": revert_ok, "replay_ok": replay_ok}
