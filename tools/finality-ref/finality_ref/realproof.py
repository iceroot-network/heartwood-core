"""Proofs over real headers (the real-header mode of the reference).

The abstract mode (`proofchain.verify`) takes headers as records of plain fields and an identifier that is the hash of those
fields. A proof that a node answers carries real headers: the 249-byte header of docs/spec/blocks.md. This mode reads one from its
bytes with the reference's own header codec (`header.Header.decode`): the height, the previous block, the producer, the highest
height previously forged, the set hash and the timestamp. It computes the identifier as the tagged hash of the bytes
(`hashing.th` with the block-id tag) and the round from the timestamp (finality.md section 3.2 with the origin slot 0 and the
first round 1: `1 + (timestamp // block_time) // n`), and it hashes the set over real 32-byte accounts and key identifiers.
What the bytes cannot say are the Rust side's verdicts, taken as fields as in section 15: the key identifier under which the
header's witness verified (`signed_by`) and, for each event, `auth` (the account's authorization, the possession of the new key
and the inclusion of the transaction). The rules are the abstract mode's, replayed unchanged: this module only converts.

A trust may carry the account records of its seats (`"records": [[account, record]...]` and `"records_from"`, a record being
null (not recorded), "unbound", or `{"form": 1, "keys": [key id]}`, `{"form": 2, "keys": [key, second]}`, `{"form": 3,
"threshold": t, "keys": [members]}`), as the trusted point of the genesis block does. The rules then are those of a trust with
records: an entrant of an election is unbound and adds no votes until the header that seats it is final in the segment, and an
update of a seat's key is judged by its flags and the account's record. An event's `auth` stands for the three verdicts of the
event (inclusion, possession and authorization): true is the inclusion, the possession and the honest signers of the account's
record, false is an event that fails them. A trust without records is the old form (every seat counts, an entrant too).

The input (JSON values; accounts and key identifiers are 64 hex digits; a number is a number):

    {"binding": {"chain_id": int, "genesis": hex}, "params": {"block_time": int, "n": int},
     "trust": {"id": hex, "height": int, "round": int, "table": [[account, key_id]...], "seq": int,
               "pending_keys": [[round, account, key_id]...], "election": null | {"height", "leaving", "entering", "key",
               "fin_height", "fin_round"}},
     "target": int, "target_id": hex, "successor": bool (optional: the successor point is asked for),
     "segments": [[{"header": hex of 249 bytes, "signed_by": key_id, "events": [{"t": "rotate", "account", "key", "auth"} |
                                                                              {"t": "elect", "leaving", "entering", "key", "auth"}]}]]}

The verdict is the abstract mode's. A header that does not decode (a length other than 249, a version other than 1) is
`event_shape`, as any value the model cannot read is. Nothing here is a signature check.
"""
import hashlib
from typing import Dict, List

from .hashing import TAG_BLOCK_ID, th
from .header import Header, LEN_WITH_SET_HASH
from .params import Params
from .authchain import honest_signers
from .proofchain import judge, verify as verify_abstract
from .recovery import set_hash as hash_of_set


def real_table_hash(binding: Dict, seq: int, table: Dict[int, str]) -> str:
    """The set hash over real accounts (the integer is the 32-byte account, big endian) and key identifiers (hex)."""
    return hash_of_set(binding["chain_id"], bytes.fromhex(binding["genesis"]), seq,
                       [(a.to_bytes(32, "big"), bytes.fromhex(k)) for a, k in table.items()]).hex()


def account(x) -> int:
    b = bytes.fromhex(x)
    if len(b) != 32:
        raise ValueError("account length")
    return int.from_bytes(b, "big")


def round_of(timestamp: int, block_time: int, n: int) -> int:
    return 1 + (timestamp // block_time) // n


def block_id(header_bytes: bytes) -> str:
    return th(TAG_BLOCK_ID, header_bytes).hex()


def _event(ev: Dict) -> Dict:
    out = dict(ev)
    for f in ("account", "leaving", "entering"):
        if f in out:
            out[f] = account(out[f])
    return out


def _record(rec):
    """A record as the abstract mode reads it: the key identifiers stay the names of the keys."""
    if rec is None or rec == "unbound":
        return rec
    return dict(rec, keys=list(rec["keys"]))


def _signers(a: int, rec) -> List[str]:
    """The keys that sign an event of account `a` honestly under its record: none for an account the verifier judges on the
    flags alone (an unbound one, or one that holds no record)."""
    if rec is None or (isinstance(rec, dict) and "form" in rec):
        return honest_signers(a, rec)
    return []


def _with_verdicts(ev: Dict, records) -> Dict:
    """An event of a trust with records: its `auth` flag as the inclusion, the possession and the signers of the verdict."""
    out = _event(ev)
    if out.get("t") in ("rotate", "record") and "auth" in out:
        auth = out.pop("auth") is True
        out["inclusion"] = out["possession"] = auth
        out["signers"] = _signers(out["account"], records.get(out["account"])) if auth else []
    return out


def to_abstract(proof: Dict) -> Dict:
    """The abstract-mode form of a real proof: every header read from its bytes."""
    block_time, n = int(proof["params"]["block_time"]), int(proof["params"]["n"])
    t = proof["trust"]
    trust = {"id": t["id"], "height": t["height"], "round": t["round"], "seq": t["seq"],
             "table": [[account(a), k] for a, k in t["table"]],
             "pending_keys": [[r, account(a), k] for r, a, k in t["pending_keys"]],
             "election": None if t["election"] is None else dict(
                 t["election"], **{f: account(t["election"][f]) for f in ("leaving", "entering")})}
    records = None
    if "records" in t:
        records = {account(a): _record(rec) for a, rec in t["records"]}
        trust["records"] = [[a, records[a]] for a in sorted(records)]
        trust["records_from"] = t["records_from"]
    segs: List[List[Dict]] = []
    for seg in proof["segments"]:
        out = []
        for entry in seg:
            raw = bytes.fromhex(entry["header"])
            if len(raw) != LEN_WITH_SET_HASH:
                raise ValueError("header length")
            h = Header.decode(raw)
            out.append({"height": h.height, "round": round_of(h.timestamp, block_time, n),
                        "producer": int.from_bytes(h.producer, "big"), "key": entry["signed_by"], "mhpf": h.mhpf,
                        "set_hash": h.set_hash.hex(), "prev": h.previous_block.hex(), "id": block_id(raw),
                        "events": [_event(e) if records is None else _with_verdicts(e, records) for e in entry["events"]]})
        segs.append(out)
    return {"binding": proof["binding"], "trust": trust, "target": proof["target"], "target_id": proof["target_id"],
            "segments": segs, "successor": proof.get("successor") is True}


def verify_real(proof: Dict, p: Params, binding: Dict) -> Dict:
    """Verdict of a proof over real headers against the chain binding the caller pins, with the abstract mode's rules."""
    try:
        abstract = to_abstract(proof)
    except (KeyError, TypeError, ValueError, AttributeError):
        return {"ok": False, "reason": "event_shape", "finalizing_height": None, "target_id": None, "segments": 0, "headers": 0}
    return verify_abstract(abstract, p, binding, _hash_of=real_table_hash, _check_id=False)


# ---- the abstract records as real proofs (the cross-check of the two modes) ------------------------------------------

def key_id(k: str) -> str:
    """The key identifier that stands for the abstract key `k`: the one `proofchain.key_bytes` hashes into the set hash."""
    return hashlib.sha256(k.encode()).hexdigest()


def account_hex(a) -> object:
    return a.to_bytes(32, "big").hex() if isinstance(a, int) else a


def _authorized(ev: Dict, trust: Dict) -> bool:
    """Whether the abstract event passes its authorization under the record of its account in `trust` (the Rust side's flag)."""
    rec = dict(trust["records"]).get(ev["account"]) if "records" in trust else None
    if rec == "unbound" or ev["account"] not in dict(trust["records"]):
        return True
    return judge(ev["account"], rec, ev.get("signers") or []) is None


def from_abstract(proof: Dict, p: Params, block_time: int = 5) -> Dict:
    """The same proof over real headers: each abstract header becomes the 249-byte header with the same height, producer,
    previous-forged height and set hash, the timestamp of its round, and a previous-block field that names the real identifier
    of the header the abstract one named (or an identifier that no header has, when it named none that the proof shows). The
    abstract `salt` and `id` are not in the bytes. A trust with records keeps them (the key names become key identifiers) and an
    event's three verdicts become its `auth` flag; a record change has no real form (its new record is in the transaction's bytes,
    which this mode does not read)."""
    t = proof["trust"]
    ids = {t["id"]: key_id(t["id"])}
    seen = lambda x: ids.get(x, key_id("unknown:" + str(x)))           # noqa: E731
    segs = []
    for seg in proof["segments"]:
        out = []
        for h in seg:
            raw = Header(height=h["height"], producer=h["producer"].to_bytes(32, "big"), mhpf=h["mhpf"],
                         previous_block=bytes.fromhex(seen(h["prev"])), set_hash=bytes.fromhex(h["set_hash"]),
                         timestamp=(h["round"] - 1) * p.round_slots * block_time).encode()
            ids[h["id"]] = block_id(raw)
            evs = []
            for e in h["events"]:
                if e["t"] == "record":
                    raise ValueError("a record change has no real form")
                e2 = dict(e)
                if "inclusion" in e2:
                    e2["auth"] = (e2.pop("inclusion") is True and e2.pop("possession", False) is True
                                  and _authorized(e2, t))
                    e2.pop("signers", None)
                for f in ("account", "leaving", "entering"):
                    if f in e2:
                        e2[f] = account_hex(e2[f])
                if "key" in e2:
                    e2["key"] = key_id(e2["key"])
                evs.append(e2)
            out.append({"header": raw.hex(), "signed_by": key_id(h["key"]), "events": evs})
        segs.append(out)
    el = t["election"]
    records = {}
    if "records" in t:
        def real_record(rec):
            return rec if rec is None or rec == "unbound" else dict(rec, keys=[key_id(k) for k in rec["keys"]])
        records = {"records": [[account_hex(a), real_record(rec)] for a, rec in t["records"]], "records_from": t["records_from"]}
    return {"binding": proof["binding"], "params": {"block_time": block_time, "n": p.round_slots},
            "trust": dict(records, **{"id": ids[t["id"]], "height": t["height"], "round": t["round"], "seq": t["seq"],
                      "table": [[account_hex(a), key_id(k)] for a, k in t["table"]],
                      "pending_keys": [[r, account_hex(a), key_id(k)] for r, a, k in t["pending_keys"]],
                      "election": None if el is None else dict(el, leaving=account_hex(el["leaving"]),
                                                               entering=account_hex(el["entering"]), key=key_id(el["key"]))}),
            "target": proof["target"], "target_id": seen(proof["target_id"]), "segments": segs}
