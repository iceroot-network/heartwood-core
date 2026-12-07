"""Finality proof with authenticated history, on abstract keys (specification section 15).

A proof says that the block at height `target` is final. It carries, in order, segments of
consecutive signed headers. Every segment but the one that holds the target is an authority
segment: it starts at a block that carries a key rotation or an election (an election segment
starts one header earlier, so that the opening of a round can be seen), and it runs to the header
at which that block became final. The last segment starts at or before the target and runs to the
header at which the target became final. Segments may be merged when they touch.

The verifier starts from a trusted point (a final block with its seated table, the set sequence and
the changes still pending at that point) and replays each segment with a tally that starts cold, at
the segment's first header. That is exact for the finalizing height (specification section 15): the
votes at a height are made by headers at or above that height, and a header below the anchor reaches
no height above it. What the headers do not prove, the verifier takes from three things:

* Each header names the signing key and the hash of the seated table of its round. The table the
  verifier derives from the trusted point and the changes in the segments must have exactly that hash.
  A change that the proof leaves out therefore shows up as a hash mismatch.
* A change is acted on only if its block is final in the segment that shows it. An election takes
  effect at the first round start whose parent is at or above the height at which the election block
  became final; the verifier reads the time of the effect from the hash of the next header it is shown at a
  round start. An effect shown before its election block is final in the verifier's own count is not refused
  (a header that names the table after the election is accepted at any round start while the election is pending),
  but the entrant adds no votes until the header that seats it is final in the segment, so that no vote of an
  entrant a prover named ever counts: a segment that ends before the election block is final is `segment_not_final`.
* A key rotation takes effect from the first block of the next round, or of the round after it when
  its block is the last of its round (operations.md of the block format draft); the verifier reads
  "last of its round" from the next header it is shown.
* Every header carries the identifier of its block (`id`, the hash of its fields; the events, which stand
  for transactions shown with an inclusion proof against the payload root, are not in the hash) and the
  identifier of the block before it (`prev`). Inside a segment each header must name the one before it.
  The first header of a segment that follows the previous segment or the trusted point directly must name
  the identifier the verifier holds for that point. The target is named by identifier as well as by
  height. A segment that starts after a gap cannot be linked to what came before it, and need not be:
  the final blocks of one chain are one chain (finality safety under the assumption of at most
  `N - T` faulty seats), every segment is shown only up to a block that is final in it, and what a
  skipped stretch could change shows as a set hash that does not match (specification section 15).
* A change carries a verdict `auth` that stands for the account's authorization, the proof of
  possession and the inclusion of the transaction in the block's payload root. Those are computed
  outside this module (they need signatures and the payload root); here they are a flag.

* An account's authentication record (a trust that carries `records`, the model of docs/finality.md section 15 for the
  account records): a seat's record is None (not recorded: only the key whose address is the account authorizes, `addr_key`),
  a key, a key and a second key, a threshold and member keys, or "unbound" (no record the chain binds: a seat that entered
  by election). A rotation or a record change (event `record`) names the keys that signed it (`signers`) and carries the
  verdicts of its inclusion and its proof of possession; the verifier judges the signers against the account's record before
  the event, then holds the new record at once. No header commits to an account record, so a record change that a proof leaves
  out is never caught: the records of a trusted point are as current as the source that gave them (`records_from`).
* The silent seat. An unbound account (a seat whose record is "unbound", and the entrant of the pending election) is judged
  on the inclusion and possession flags only: its signers are not read, its record changes have no effect (it stays
  unbound), and an update of its consensus key enters the table at its round as any other. While such an update is in force
  and its block is not yet final in the segment, the seat's headers add no votes (`Tally.pass_over`): a key the prover chose
  is never counted, because a block that carries a forged update never becomes final under the premises. Every entrant of an
  election is silent in the same way from the header that seats it until that header is final.

Signatures are not modelled. A header's `key` names the key that signed it, and the signature check
(Rust side) is assumed to have passed. PROVISIONAL (ID format): the header fields and event names
follow docs/spec/blocks.md and operations.md of the block format draft; the proof byte format is not
frozen.
"""
import hashlib
import json
from typing import Dict, List, Optional

from .params import Params
from .recovery import set_hash as hash_of_set
from .setchange import is_check_round
from .tally import Tally, TallyError

REASONS = (
    "binding", "trust_shape", "segment_order", "not_contiguous", "header_id", "link", "target_id", "round_order", "unknown_producer",
    "key_mismatch", "set_hash_mismatch", "event_unauthorized", "event_shape", "rotation_not_seated", "rotation_pending",
    "election_not_check_round", "election_not_round_start", "election_pending",
    "election_membership", "segment_not_final", "target_missing", "target_not_final", "tally", "proof_limit",
)

# The most events one header may carry; every count above a limit is `proof_limit`. A block holds at most 150 transactions,
# but one account can carry several record changes in one block, so the earlier bound of 64 was not a bound of the format.
MAX_EVENTS = 256


class Refused(Exception):
    def __init__(self, reason: str, cause: Optional[str] = None):
        assert reason in REASONS, reason
        super().__init__(reason)
        self.reason = reason
        self.cause = cause                       # why an event is unauthorized, in a trust that carries records


# The events are not in the hash: they stand for transactions shown with an inclusion proof against the
# payload root of the header (`auth`), which this model takes as a flag.
HEADER_FIELDS = ("height", "round", "producer", "key", "mhpf", "set_hash", "prev", "salt")


def header_id(h: Dict) -> str:
    """Identifier of an abstract header: the hash of its fields but the identifier and the events. `salt` stands for the
    header fields this model leaves out (time, payload root), so that two blocks of one slot can differ."""
    body = {k: h[k] for k in HEADER_FIELDS}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def genesis_id(binding: Dict) -> str:
    """Identifier that stands in for the block before height 1."""
    return hashlib.sha256(b"genesis-block" + int(binding["chain_id"]).to_bytes(8, "big")
                          + bytes.fromhex(binding["genesis"])).hexdigest()


def addr_key(a: int) -> str:
    """The one key that hashes to the address of account `a` (the key an account with no record authorizes with)."""
    return "acct%d" % a


UNBOUND = "unbound"


def record_ok(rec) -> bool:
    """Shape of an account record: None (not recorded), "unbound", or {"form": 1, "keys": [k]}, {"form": 2, "keys": [k,
    second]}, {"form": 3, "threshold": t, "keys": [members]} with 1 <= t <= len(members)."""
    if rec is None or rec == UNBOUND:
        return True
    if not isinstance(rec, dict) or not isinstance(rec.get("keys"), list) or not all(isinstance(k, str) for k in rec["keys"]):
        return False
    form, keys = rec.get("form"), rec["keys"]
    if form == 1:
        return len(keys) == 1 and set(rec) == {"form", "keys"}
    if form == 2:
        return len(keys) == 2 and set(rec) == {"form", "keys"}
    if form == 3:
        t = rec.get("threshold")
        return isinstance(t, int) and 1 <= t <= len(keys) and len(set(keys)) == len(keys) and set(rec) == {"form", "keys", "threshold"}
    return False


def judge(account: int, rec, signers: List[str]) -> Optional[str]:
    """The authorization verdict of an event under the account's record before it: None when authorized, else the cause
    (`record_unknown` for an account with no record, `authorization` for a record the signers do not satisfy)."""
    if rec is None:
        return None if signers == [addr_key(account)] else "record_unknown"
    if rec["form"] == 1:
        return None if signers == rec["keys"] else "authorization"
    if rec["form"] == 2:
        return None if sorted(signers) == sorted(rec["keys"]) else "authorization"
    if len(set(signers)) == len(signers) and set(signers) <= set(rec["keys"]) and len(signers) >= rec["threshold"]:
        return None
    return "authorization"


def acct_bytes(a: int) -> bytes:
    return a.to_bytes(32, "big")


def key_bytes(k: str) -> bytes:
    return hashlib.sha256(k.encode()).digest()


def table_hash(binding: Dict, seq: int, table: Dict[int, str]) -> str:
    return hash_of_set(binding["chain_id"], bytes.fromhex(binding["genesis"]), seq,
                       [(acct_bytes(a), key_bytes(k)) for a, k in table.items()]).hex()


class _Ctx:
    """The verifier's view of authority at one header. `election` is shared between copies: only its
    finalizing height is filled in later."""

    def __init__(self, table, seq, last_height, last_round, pend_keys, election, last_id="", records=None, records_from=0,
                 held=None, silent=None):
        self.records: Optional[Dict[int, Optional[dict]]] = records      # None: the trust carries no records
        self.records_from: int = records_from
        # updates of unbound accounts shown and not yet in force, and those in force: account -> height of the block
        self.held: Dict[int, int] = held if held is not None else {}
        self.silent: Dict[int, int] = silent if silent is not None else {}
        self.table: Dict[int, str] = table
        self.seq: int = seq
        self.last_height: int = last_height
        self.last_round: int = last_round
        self.pend_keys: List[tuple] = pend_keys
        self.election: Optional[dict] = election
        self.last_id: str = last_id

    def copy(self) -> "_Ctx":
        return _Ctx(dict(self.table), self.seq, self.last_height, self.last_round,
                    list(self.pend_keys), self.election, self.last_id,
                    None if self.records is None else dict(self.records), self.records_from,
                    dict(self.held), dict(self.silent))

    def record_of(self, a: int):
        """(known, record) of an account whose signers the verifier judges: a seat whose record the chain binds."""
        if self.records is None or a not in self.table or self.records.get(a) == UNBOUND:
            return False, None
        return True, self.records.get(a)

    def unbound(self, a: int) -> bool:
        """An unbound account in a trust with records: a seat whose record is "unbound", or the pending election's entrant."""
        if self.records is None:
            return False
        if a in self.table:
            return self.records.get(a) == UNBOUND
        # 25 Nov 2026: this branch changes no verdict, so no mutation of it is listed. The entrant's update is held below the
        # seating header, which sets silent[entrant] to its own height unconditionally, and silent is read only where the
        # tally passes a seat over. If either fact changes, restore the mutation `return False` for this line.
        return self.election is not None and self.election["entering"] == a


def _trust_ctx(trust: Dict) -> _Ctx:
    try:
        table = {int(a): str(k) for a, k in trust["table"]}
        if len(table) != len(trust["table"]) or not table:
            raise Refused("trust_shape")
        pend = [(int(r), int(a), str(k)) for r, a, k in trust["pending_keys"]]
        e = trust["election"]
        if e is not None:
            e = {"height": int(e["height"]), "leaving": int(e["leaving"]), "entering": int(e["entering"]),
                 "key": str(e["key"]), "fin_height": int(e["fin_height"]), "fin_round": int(e["fin_round"])}
            if e["leaving"] not in table or e["entering"] in table:
                raise Refused("trust_shape")
        records, records_from = None, 0
        if "records" in trust:
            records = {}
            for a, rec in trust["records"]:
                if int(a) in records or not record_ok(rec):
                    raise Refused("trust_shape")
                records[int(a)] = rec
            records_from = int(trust["records_from"])
            if set(records) != set(table) or not 0 <= records_from <= int(trust["height"]):
                raise Refused("trust_shape")
        return _Ctx(table, int(trust["seq"]), int(trust["height"]), int(trust["round"]), pend, e, str(trust["id"]),
                    records, records_from)
    except (KeyError, TypeError, ValueError):
        raise Refused("trust_shape")


def _authorize(live: _Ctx, ev: Dict) -> Optional[str]:
    """The Authorizer of a rotation or record change in a trust that carries records: the cause, or None when the event is
    authorized. The inclusion and possession verdicts are flags (they need the payload root and the new key's signature,
    section 15); the authorization verdict is judged here against the account's record before the event. An account the
    verifier holds no record for (an unbound one, or one that holds no seat) is judged on the two flags only
    (`rotation_not_seated` follows for the last)."""
    if ev.get("inclusion") is not True:
        return "inclusion"
    if ev.get("possession") is not True:
        return "possession"
    a, signers = ev.get("account"), ev.get("signers")
    if not isinstance(a, int):
        return None
    known, rec = live.record_of(a)
    if not known:
        return None
    if not (isinstance(signers, list) and all(isinstance(x, str) for x in signers)):
        return "authorization"
    return judge(a, rec, signers)


def _segment(ctx: _Ctx, hs: List[Dict], p: Params, binding: Dict, target: Optional[int],
             target_id: Optional[str] = None, hash_of=None, check_id: bool = True):
    """Replay one segment. Returns (context after it, finalizing height of `target` or None, the target's successor data).
    `hash_of` and `check_id` are the real-header mode's (realproof.py): the set hash over real key ids, and no check of an
    identifier that is computed from the header's bytes."""
    hash_of = hash_of or table_hash
    live = ctx.copy()
    first = hs[0]["height"]
    tally: Optional[Tally] = None
    snaps: Dict[int, _Ctx] = {}
    found = None
    for i, h in enumerate(hs):
        try:
            height, rnd, prod = int(h["height"]), int(h["round"]), int(h["producer"])
            key, mhpf, want, events = str(h["key"]), int(h["mhpf"]), str(h["set_hash"]), h["events"]
        except (KeyError, TypeError, ValueError):
            raise Refused("not_contiguous")
        if height != first + i:
            raise Refused("not_contiguous")
        # the identifier is the hash of the header, and the header names the one before it
        if check_id:
            if header_id(h) != str(h["id"]):
                raise Refused("header_id")
        if i:
            if str(h["prev"]) != str(hs[i - 1]["id"]):
                raise Refused("link")
        elif live.last_height == height - 1 and str(h["prev"]) != live.last_id:
            raise Refused("link")
        if target is not None and height == target and str(h["id"]) != target_id:
            raise Refused("target_id")
        if i:
            prev_round = int(hs[i - 1]["round"])
        else:
            prev_round = live.last_round if live.last_height == height - 1 else None
        if (prev_round if prev_round is not None else live.last_round) > rnd:
            raise Refused("round_order")
        opens = prev_round is not None and rnd > prev_round
        gap_start = i == 0 and prev_round is None and rnd > live.last_round
        # 1. rotations that are due take effect (key of the round: round of the block + 1).
        # An update the entrant of the pending election carried is held against the entrant (its account has no seat) until the
        # election takes effect.
        entrant = live.election["entering"] if live.election is not None else None
        due = [x for x in live.pend_keys if x[0] <= rnd and x[1] != entrant]
        live.pend_keys = [x for x in live.pend_keys if x[0] > rnd or x[1] == entrant]
        for _, a, k in sorted(due):
            if a in live.table:
                live.table[a] = k
            if a in live.held:                   # an unbound account's update in force: silent until its block is final
                live.silent[a] = max(live.silent.get(a, -1), live.held.pop(a))
        # 2. the table the header names: the current one, or the one after the pending election. In a trust that carries
        # records the effect is read from the hash of a header that opens a round (or starts a segment after a gap), whether or
        # not the election block is final in this count yet: an effect shown early is not refused, and the entrant is silent
        # until the header that seats it is final (below). A trust without records (the model's old form, no unbound account)
        # keeps the gate: the first round start after the round of the header at which the election block is final.
        e = live.election
        after = None
        held = []
        if e is not None and (opens or gap_start) and (live.records is not None or (
                e["fin_height"] is not None and height - 1 >= e["fin_height"] and rnd > e["fin_round"])):
            after = dict(live.table)
            after.pop(e["leaving"], None)
            # the election names the key the entrant holds in the key table of the effect round (after that round start's
            # updates); an update of the entrant that is in force by then is in that key already and is dropped at the effect
            after[e["entering"]] = e["key"]
            held = [x for x in live.pend_keys if x[1] == e["entering"] and x[0] <= rnd]
        if hash_of(binding, live.seq, live.table) == want:
            pass
        elif after is not None and hash_of(binding, live.seq + 1, after) == want:
            live.table, live.seq, live.election = after, live.seq + 1, None
            # an update of the seat that leaves never reaches a table: it is dropped with the seat
            live.pend_keys = [x for x in live.pend_keys if x not in held and x[1] != e["leaving"]]
            if not any(x[1] == e["entering"] for x in live.pend_keys):
                live.held.pop(e["entering"], None)      # the update the election names is in the entrant's key
            live.held.pop(e["leaving"], None)
            live.silent.pop(e["leaving"], None)
            if live.records is not None:
                live.records.pop(e["leaving"], None)
                live.records[e["entering"]] = UNBOUND    # no record the chain binds
                # every entrant adds no votes until the header that seats it is final: an election event binds no entrant, so
                # an entrant a prover named counts only on a header that a chain of its own cannot make final
                live.silent[e["entering"]] = height
            if tally is not None:
                try:
                    tally.seat_change(e["leaving"], e["entering"], height)
                except TallyError:
                    raise Refused("tally")
        else:
            raise Refused("set_hash_mismatch")
        if tally is None:
            try:
                tally = Tally.anchored(p, first - 1, list(live.table))
            except TallyError:
                raise Refused("tally")
        # 3. the key that signed.
        if prod not in live.table:
            raise Refused("unknown_producer")
        if live.table[prod] != key:
            raise Refused("key_mismatch")
        # 4. the tally; a silent seat's header adds no votes.
        try:
            if live.silent.get(prod, -1) > tally.finalized:
                tally.pass_over(height, prod, mhpf)
            else:
                tally.apply(height, prod, mhpf)
        except TallyError:
            raise Refused("tally")
        if live.election is not None and live.election["fin_height"] is None \
                and tally.finalized >= live.election["height"]:
            live.election["fin_height"], live.election["fin_round"] = height, rnd
        if target is not None and found is None and first <= target <= height and tally.finalized >= target:
            found = height
        # 5. the changes this block carries.
        if not isinstance(events, list):
            raise Refused("event_shape")
        if len(events) > MAX_EVENTS:
            raise Refused("proof_limit")
        for ev in events:
            kind = ev.get("t") if isinstance(ev, dict) else None
            if live.records is not None and kind in ("rotate", "record"):
                cause = _authorize(live, ev)
                if cause is not None:
                    raise Refused("event_unauthorized", cause)
            elif not isinstance(ev, dict) or ev.get("auth") is not True:
                raise Refused("event_unauthorized")
            if kind == "rotate":
                a, k = ev.get("account"), ev.get("key")
                if not isinstance(a, int) or not isinstance(k, str):
                    raise Refused("event_shape")
                if a not in live.table and not (live.election is not None and live.election["entering"] == a):
                    raise Refused("rotation_not_seated")
                if any(x[1] == a and x[0] > rnd for x in live.pend_keys):
                    # one consensus-key change at a time per validator; an update that has been enacted is no longer pending
                    # (one held for the entrant, which has no seat to enact it on, is in force from its round)
                    raise Refused("rotation_pending")
                # in force from the first block of the next round, or of the one after when this is the
                # last block of its round (no update is in force in the very next block)
                last_of_round = i + 1 < len(hs) and int(hs[i + 1]["round"]) > rnd
                live.pend_keys.append((rnd + (2 if last_of_round else 1), a, k))
                if live.unbound(a):
                    live.held[a] = height
            elif kind == "record":
                a, rec = ev.get("account"), ev.get("record")
                if live.records is None or not isinstance(a, int) or rec is None or rec == UNBOUND or not record_ok(rec) \
                        or a not in live.table:
                    raise Refused("event_shape")
                if not live.unbound(a):             # an unbound seat's change is shown and has no effect
                    live.records[a] = rec           # in force at once: the next event of the block is judged under it
            elif kind == "elect":
                lv, en, k = ev.get("leaving"), ev.get("entering"), ev.get("key")
                if not (isinstance(lv, int) and isinstance(en, int) and isinstance(k, str)):
                    raise Refused("event_shape")
                if not opens:
                    raise Refused("election_not_round_start")
                if not is_check_round(rnd, p):
                    raise Refused("election_not_check_round")
                if live.election is not None:
                    raise Refused("election_pending")
                if lv not in live.table or en in live.table:
                    raise Refused("election_membership")
                live.election = {"height": height, "leaving": lv, "entering": en, "key": k,
                                 "fin_height": None, "fin_round": None}
            else:
                raise Refused("event_shape")
        live.last_height, live.last_round, live.last_id = height, rnd, str(h["id"])
        snaps[height] = live.copy()
    fs = tally.finalized
    if target is not None:
        return None, found, {"snap": snaps.get(target), "fs": fs, "headers": hs, "snaps": snaps}
    if fs < first:
        raise Refused("segment_not_final")
    done = snaps[fs]
    if done.election is not None and done.election["fin_height"] is None:
        raise Refused("segment_not_final")
    return done, None, None


def _successor(info: Dict, target: int, found: int, target_id: str) -> Optional[Dict]:
    """The state at the target as a trusted point, or None when the proof does not bind it: the segment must be final up to the
    opener R* of the round max(round(F) + 1, round(target) + 2), F being the header at which the target became final. Then
    every rotation carried at or below the target (in force by round(target) + 2) and every election recorded at or below it
    (final by F, in force by round(F) + 1) is in force at a final shown header, and a change a prover left out would have shown
    as a set hash that is not the derived table's. An election of the target that is still pending at R*, or at its due round
    start when the segment shows that header (a late effect is not refused, so the honest headers after an election a prover
    added or moved go on naming the table without it), is not one the chain recorded, and the proof gives no successor. Account records are bound by no header: they are copied as they are."""
    snap, fs, hs = info["snap"], info["fs"], info["headers"]
    if snap is None:
        return None
    rounds = {int(h["height"]): int(h["round"]) for h in hs}
    need = max(rounds[found] + 1, rounds[target] + 2)
    opener = next((int(h["height"]) for h in hs if int(h["round"]) >= need), None)
    if opener is None or opener > fs:
        return None
    e = snap.election
    if e is not None and e["fin_height"] is None:
        return None
    if e is not None and info["snaps"][opener].election is e:
        return None                      # still pending at R*: the chain never recorded it
    if e is not None:
        # the election of the target must also take effect at its due round start when the segment shows that header: the first
        # shown header above the target that opens a round, whose parent is at or above the header at which the election block
        # became final (in this count, or as the trusted point carries it) and whose round is above that header's. An election
        # applied before it is not refused (the verifier's count can lie behind the chain's); one pending there is not one the
        # chain recorded. A due start that is not shown (the finalizing header comes from a trusted point whose count lagged) is
        # no ground to refuse: the check at R* above stands.
        due = next((int(h["height"]) for i, h in enumerate(hs)
                    if i and int(h["height"]) > target and int(h["round"]) > int(hs[i - 1]["round"])
                    and int(h["height"]) - 1 >= e["fin_height"] and int(h["round"]) > e["fin_round"]), None)
        if due is not None and info["snaps"][due].election is e:
            return None
    if e is not None and any(x[1] == e["entering"] for x in snap.pend_keys):
        return None                      # an update held against the entrant of a pending election has no place in a trusted point
    out = {"id": target_id, "height": target, "round": rounds[target], "table": [[a, k] for a, k in sorted(snap.table.items())],
           "seq": snap.seq, "pending_keys": [[r, a, k] for r, a, k in sorted(snap.pend_keys, key=lambda x: (x[1], x[0], x[2]))],
           "election": None if e is None else dict(e)}
    if snap.records is not None:
        out["records"] = [[a, snap.records[a]] for a in sorted(snap.records)]
        out["records_from"] = snap.records_from
    return out


def verify(proof: Dict, p: Params, binding: Dict, *, _hash_of=None, _check_id: bool = True) -> Dict:
    """Verdict of a proof against the chain binding (chain id and genesis hash) that the caller pins.
    Returns {"ok", "reason", "finalizing_height", "target_id", "segments", "headers"} (the underscored arguments are the
    real-header mode's, realproof.py)."""
    out = {"ok": False, "reason": None, "finalizing_height": None, "target_id": None, "segments": 0, "headers": 0}
    try:
        if proof.get("binding") != binding:
            raise Refused("binding")
        ctx = _trust_ctx(proof["trust"])
        target, segs = int(proof["target"]), proof["segments"]
        target_id = str(proof["target_id"])
        if not isinstance(segs, list) or not segs:
            raise Refused("target_missing")
        out["segments"], out["headers"] = len(segs), sum(len(s) for s in segs)
        floor = ctx.last_height
        for hs in segs:
            if not isinstance(hs, list) or not hs or int(hs[0]["height"]) <= floor:
                raise Refused("segment_order")
            floor = int(hs[-1]["height"])
        found = None
        for si, hs in enumerate(segs):
            if found is not None:
                raise Refused("segment_order")
            holds = int(hs[0]["height"]) <= target <= int(hs[-1]["height"])
            if si == len(segs) - 1 and not holds:
                raise Refused("target_missing")
            if holds:
                _, found, info = _segment(ctx, hs, p, binding, target, target_id, _hash_of, _check_id)
                if found is None:
                    raise Refused("target_not_final")
            else:
                ctx, _, _ = _segment(ctx, hs, p, binding, None, None, _hash_of, _check_id)
        if found is None:
            raise Refused("target_missing")
        out.update(ok=True, finalizing_height=found, target_id=target_id)
        if proof.get("successor") is True:
            out["successor"] = _successor(info, target, found, target_id)
    except Refused as r:
        out["reason"] = r.reason
        if r.cause is not None:
            out["cause"] = r.cause
    except (KeyError, TypeError, ValueError, AttributeError):
        out["reason"] = "event_shape"
    return out
