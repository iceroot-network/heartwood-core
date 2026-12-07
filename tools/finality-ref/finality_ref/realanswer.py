"""A node's answer of `/finality/proof` (docs/spec/api.md 4.28) judged by the real-header mode (realproof.py).

The converter reads the proof's bytes in the form of docs/finality.md section 15 (the proof codec; integers little-endian):

    proof  = u8 version (1) || u64 chain_id || [32] genesis_hash || u32 trusted_height || [32] trusted_id
             || u32 target_height || [32] target_id || u16 k || k x (u8 scheme || key bytes) || u8 s || s x (u16 c || c x entry)
    entry  = [249] header || [3,312] witness || u8 e || e x event
    event  = 01 || tx_ref (consensus-key update) | 02 || [32] leaving || [32] entering || [32] entrant key id
             | 03 || tx_ref (account-record change)
    tx_ref = u8 d || d x (u8 side || [32] sibling) || u16 len || len bytes

It takes each header's 249 bytes as they are, an election's three fields, and an update's account and new key from its
transaction (the sender, and the key identifier `TH("heartwood/key-id/v1", u8 scheme || key)` of the key the update carries).
The proof's binding, trusted block and target are the ones its bytes name: a proof for another chain is refused by the rules
(`binding`), a proof from another trusted block or of another target than the answer names is refused here (`trust_mismatch`,
`target_id`). What the bytes cannot say are the Rust side's verdicts, given beside the answer as in realproof.py: the key
identifier under which each header's witness verified (`signed_by`) and, for each update, `auth` (its inclusion in the payload
root, the proof of possession of its key and its authorization). An election carries no transaction and needs no verdict.

A trusted point that carries account records (`trust.records`, as the point of the genesis block does: realproof.py) is judged by
the rules of a trust with records: every entrant of an election is unbound and adds no votes until the header that seats it is
final in the segment, and so is a seat whose key update is in force and not yet final (the silent seat of docs/finality.md
section 15), as the Rust verifier counts them. A proof that shows an account-record change (event 03) is outside this mode
(`event_shape`: the new record is in the transaction's bytes, which it does not read). A trusted point without records is the old
form: every seat counts, an entrant too, so the two finalizing heights differ wherever an entrant's headers decide finality.

One input per line on standard input, one verdict per line on standard output (`python3 -m finality_ref real-answer`):

    {"answer": <the route's answer as served: "proof" (lowercase hex), "target" {"index", "hash"}, "trusted" {"index", "hash"}>,
     "successor": bool (as asked), "binding": {"chain_id", "genesis"},
     "params": {"seats", "threshold", "reach", "round_slots", "election_check_rounds", "block_time"},
     "trust": <realproof's trust: "id", "height", "round", "table", "seq", "pending_keys", "election">,
     "verdicts": {"signed_by": [[key id, one per header] one per segment], "auth": [[[bool, one per update] per header] per segment]}}

The verdict is realproof's (`ok`, `reason`, `finalizing_height`, and `successor` when asked: the trusted point the proof
gives, with accounts in hex as the input writes them, or null).
"""
import json
import sys
from typing import Dict, List, Tuple

from .hashing import th
from .header import LEN_WITH_SET_HASH, WITNESS_LEN
from .params import Params
from .realproof import verify_real

TAG_KEY_ID = b"heartwood/key-id/v1"
SCHEME_MLDSA65 = 0x02
KEY_LEN = {SCHEME_MLDSA65: 1952}
VALIDATOR_UPDATE = (2, 4)


class Shape(ValueError):
    """Bytes the converter cannot read."""


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.at = data, 0

    def take(self, n: int) -> bytes:
        if self.at + n > len(self.data):
            raise Shape("truncated")
        out = self.data[self.at:self.at + n]
        self.at += n
        return out

    def u(self, n: int) -> int:
        return int.from_bytes(self.take(n), "little")


def key_id(scheme: int, key: bytes) -> str:
    return th(TAG_KEY_ID, bytes([scheme]) + key).hex()


def update_of(tx: bytes) -> Tuple[str, str]:
    """The sender and the key identifier of the new key of a VALIDATOR_UPDATE (transactions.md: format, type, nonce, sender,
    fee, memo, then the role, the key and its proof)."""
    r = _Reader(tx)
    r.u(1)
    kind = (r.u(4), r.u(2))
    if kind != VALIDATOR_UPDATE:
        raise Shape("not an update")
    r.u(8)
    sender = r.take(32)
    r.u(16)
    r.take(r.u(1))
    r.u(1)
    scheme = r.u(1)
    if scheme not in KEY_LEN or r.u(2) != KEY_LEN[scheme]:
        raise Shape("key")
    return sender.hex(), key_id(scheme, r.take(KEY_LEN[scheme]))


def read_proof(raw: bytes) -> Dict:
    """The fields of a proof's bytes the real mode reads."""
    r = _Reader(raw)
    if r.u(1) != 1:
        raise Shape("version")
    out = {"chain_id": r.u(8), "genesis": r.take(32).hex(), "trusted_height": r.u(4), "trusted_id": r.take(32).hex(),
           "target_height": r.u(4), "target_id": r.take(32).hex()}
    for _ in range(r.u(2)):
        scheme = r.u(1)
        if scheme not in KEY_LEN:
            raise Shape("scheme")
        r.take(KEY_LEN[scheme])
    segments: List[List[Dict]] = []
    for _ in range(r.u(1)):
        entries = []
        for _ in range(r.u(2)):
            header = r.take(LEN_WITH_SET_HASH)
            r.take(WITNESS_LEN)
            events = []
            for _ in range(r.u(1)):
                tag = r.u(1)
                if tag == 0x02:
                    events.append(("elect", r.take(32).hex(), r.take(32).hex(), r.take(32).hex()))
                elif tag in (0x01, 0x03):
                    r.take(33 * r.u(1))
                    events.append(("update" if tag == 0x01 else "record", r.take(r.u(2))))
                else:
                    raise Shape("event")
            entries.append({"header": header, "events": events})
        segments.append(entries)
    if r.at != len(raw):
        raise Shape("trailing bytes")
    out["segments"] = segments
    return out


def to_real(doc: Dict) -> Dict:
    """realproof's input for one answer."""
    proof = read_proof(bytes.fromhex(doc["answer"]["proof"]))
    signed, auth = doc["verdicts"]["signed_by"], doc["verdicts"]["auth"]
    segs = []
    for si, seg in enumerate(proof["segments"]):
        out = []
        for hi, entry in enumerate(seg):
            events, updates = [], 0
            for ev in entry["events"]:
                if ev[0] == "elect":
                    events.append({"t": "elect", "leaving": ev[1], "entering": ev[2], "key": ev[3], "auth": True})
                    continue
                if ev[0] == "record":
                    raise Shape("an account-record change has no event in the old form")
                account, key = update_of(ev[1])
                events.append({"t": "rotate", "account": account, "key": key, "auth": auth[si][hi][updates] is True})
                updates += 1
            out.append({"header": entry["header"].hex(), "signed_by": signed[si][hi], "events": events})
        segs.append(out)
    q = doc["params"]
    return {"binding": {"chain_id": proof["chain_id"], "genesis": proof["genesis"]},
            "params": {"block_time": q["block_time"], "n": q["round_slots"]},
            "trust": doc["trust"], "target": proof["target_height"], "target_id": proof["target_id"], "segments": segs,
            "trusted": (proof["trusted_height"], proof["trusted_id"])}


def params_of(q: Dict) -> Params:
    p = Params(seats=q["seats"], reach=q["reach"], round_slots=q["round_slots"],
               election_check_rounds=q["election_check_rounds"])
    if p.threshold != q["threshold"]:
        raise Shape("threshold")
    return p


def _hex_point(point):
    if point is None:
        return None
    acct = lambda a: a.to_bytes(32, "big").hex()                        # noqa: E731
    out = dict(point, table=[[acct(a), k] for a, k in point["table"]],
               pending_keys=[[r, acct(a), k] for r, a, k in point["pending_keys"]])
    if "records" in point:
        out["records"] = [[acct(a), rec] for a, rec in point["records"]]
    if point["election"] is not None:
        out["election"] = dict(point["election"], leaving=acct(point["election"]["leaving"]),
                               entering=acct(point["election"]["entering"]))
    return out


def judge(doc: Dict) -> Dict:
    """The verdict of one answer."""
    refused = {"ok": False, "finalizing_height": None}
    try:
        p = params_of(doc["params"])
        real = to_real(doc)
    except (Shape, KeyError, TypeError, ValueError, IndexError):
        return dict(refused, reason="event_shape")
    answer, trust = doc["answer"], doc["trust"]
    if real.pop("trusted") != (trust["height"], trust["id"]):
        return dict(refused, reason="trust_mismatch")
    if (real["target"], real["target_id"]) != (answer["target"]["index"], answer["target"]["hash"]):
        return dict(refused, reason="target_id")
    real["successor"] = doc.get("successor") is True
    v = verify_real(real, p, doc["binding"])
    out = {"ok": v["ok"], "reason": v["reason"], "finalizing_height": v["finalizing_height"]}
    if "cause" in v:
        out["cause"] = v["cause"]
    if v["ok"] and real["successor"]:
        out["successor"] = _hex_point(v.get("successor"))
    return out


def main(stdin=sys.stdin, stdout=sys.stdout) -> int:
    for line in stdin:
        if line.strip():
            stdout.write(json.dumps(judge(json.loads(line)), sort_keys=True) + "\n")
    stdout.flush()
    return 0

