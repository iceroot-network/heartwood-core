"""The contradiction predicate and the evidence object (kind 0x01)."""
import struct
from dataclasses import dataclass
from typing import Optional, Tuple

from .hashing import TAG_EVIDENCE, th, u64
from .header import Header, HeaderError, WITNESS_LEN

KIND_CONTRADICTING_HEADERS = 0x01
DOUBLE_FORGE = "DoubleForge"
OVERLAPPING_VOTES = "OverlappingVotes"
PREVOTED_DECREASED = "PrevotedDecreased"


@dataclass(frozen=True)
class HV:
    """What the predicate reads from a header."""
    height: int
    producer: bytes
    mhpf: int
    mhp: int
    block_id: bytes


def hv_of(h: Header) -> HV:
    return HV(h.height, h.producer, h.mhpf, h.mhp, h.block_id())


def order_key(x: HV):
    return (x.mhpf, x.mhp, x.height, x.block_id)


def contradicting(x: HV, y: HV, conditions=(1, 2, 3)) -> Optional[str]:
    """None when the two headers are not evidence of misbehaviour, else the kind.

    Equal unsigned block ids are never evidence. Headers of different producers never are.
    `conditions` exists for the model checks, which drop one condition to show it is needed.
    """
    if x.block_id == y.block_id or x.producer != y.producer:
        return None
    a, b = sorted((x, y), key=order_key)
    if 1 in conditions and a.mhp == b.mhp and b.height <= a.height:
        return DOUBLE_FORGE
    if 2 in conditions and b.mhpf < a.height:
        return OVERLAPPING_VOTES
    if 3 in conditions and b.mhp < a.mhp:
        return PREVOTED_DECREASED
    return None


class EvidenceError(ValueError):
    pass


@dataclass(frozen=True)
class Evidence:
    a: bytes          # unsigned header bytes
    wa: bytes         # witness
    b: bytes
    wb: bytes

    def headers(self) -> Tuple[Header, Header]:
        return Header.decode(self.a), Header.decode(self.b)


def encode(h1: bytes, w1: bytes, h2: bytes, w2: bytes) -> bytes:
    """Canonical encoding: the pair sorted in predicate order."""
    if len(w1) != WITNESS_LEN or len(w2) != WITNESS_LEN:
        raise EvidenceError("witness length")
    try:
        k1, k2 = order_key(hv_of(Header.decode(h1))), order_key(hv_of(Header.decode(h2)))
    except HeaderError as e:
        raise EvidenceError(str(e))
    if k1 == k2:
        raise EvidenceError("identical headers")
    if k1 > k2:
        h1, w1, h2, w2 = h2, w2, h1, w1
    return (bytes([KIND_CONTRADICTING_HEADERS]) + struct.pack("<H", len(h1)) + h1 + w1
            + struct.pack("<H", len(h2)) + h2 + w2)


def decode(data: bytes, header_len: int = 249) -> Evidence:
    """Strict decoder: exact lengths, canonical order, nothing trailing."""
    pos = 0
    def take(n):
        nonlocal pos
        if pos + n > len(data):
            raise EvidenceError("truncated")
        out = data[pos:pos + n]
        pos += n
        return out
    if take(1)[0] != KIND_CONTRADICTING_HEADERS:
        raise EvidenceError("kind")
    parts = []
    for _ in range(2):
        (n,) = struct.unpack("<H", take(2))
        if n != header_len:
            raise EvidenceError("header length")
        parts.append((take(n), take(WITNESS_LEN)))
    if pos != len(data):
        raise EvidenceError("trailing bytes")
    (a, wa), (b, wb) = parts
    try:
        ka, kb = order_key(hv_of(Header.decode(a))), order_key(hv_of(Header.decode(b)))
    except HeaderError as e:
        raise EvidenceError(str(e))
    if ka >= kb:
        raise EvidenceError("not in canonical order")
    return Evidence(a, wa, b, wb)


def evidence_id(chain_id: int, genesis_hash: bytes, body: bytes) -> bytes:
    return th(TAG_EVIDENCE, u64(chain_id) + genesis_hash + body)


def verify_structure(ev: Evidence, first_evidence_height: int) -> str:
    """Everything about an evidence object except its two signatures.

    Returns the contradiction kind or raises EvidenceError. Signature and key-history checks
    are judged elsewhere (they need the signature scheme and the key history).
    """
    ha, hb = ev.headers()
    if ha.producer != hb.producer:
        raise EvidenceError("different producers")
    if ha.height < first_evidence_height or hb.height < first_evidence_height:
        raise EvidenceError("height below the first evidence height")
    kind = contradicting(hv_of(ha), hv_of(hb))
    if kind is None:
        raise EvidenceError("headers do not contradict")
    return kind
