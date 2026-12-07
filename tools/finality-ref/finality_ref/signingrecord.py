"""The signing record file of one validator, `heartwood-signing-record-by-validator/1`, and the
conversion from the per-key files of the earlier layout (specification section 12).

One file per validator account: `<data>/forger/signing-record-by-validator/<validator hex>.json`,
sorted members, no spaces, one trailing newline. It holds the
newest signed block and the triple that the forger's contradiction check reads. The per-key layout
of format 2 (a marker file and one file per public key, named by the key and bound to a network hash)
is converted at the first start that has a key table: each key is mapped to its validator, and the
triple is rebuilt as `(height, previous forged height = height, prevoted height = 0)`, which is the
most cautious reading of a file that never held the triple.

Only the text format is judged here: the field set, types and lengths of the JSON object. The file
modes, the atomic write and the directory sync belong to the forger. PROVISIONAL (ID format): the
chain binding (`chainId`, `genesisHash`) and the key id come from the block format draft
(docs/spec/genesis.md, primitives.md); the format 2 side follows the forger of the PQ line.
"""
import json
import re
from typing import Dict, List, Optional, Tuple

FORMAT = "heartwood-signing-record-by-validator/1"
DIRECTORY = "signing-record-by-validator"
FORMAT_2_MARKER = "heartwood-signing-record/2"
FORMAT_2_KEY = "heartwood-signing-record-key/2"
MAX_KEY_FILES = 1024
U32_MAX = 0xFFFFFFFF
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX = re.compile(r"^(?:[0-9a-f]{2})*$")

FIELDS = ("format", "chainId", "genesisHash", "validator", "keyId", "height", "slot", "blockId",
          "bytes", "maxHeightPreviouslyForged", "maxHeightPrevoted", "confirmedAt")


class RecordError(ValueError):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _u32(v, name) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= U32_MAX:
        raise RecordError("bad_" + name)
    return v


def check(rec: Dict) -> Dict:
    """Judge a parsed record object; returns it or raises RecordError(reason)."""
    if not isinstance(rec, dict):
        raise RecordError("not_an_object")
    if rec.get("format") != FORMAT:
        raise RecordError("format")
    if set(rec) != set(FIELDS):
        raise RecordError("fields")
    if isinstance(rec["chainId"], bool) or not isinstance(rec["chainId"], int) or not 0 <= rec["chainId"] < 1 << 53:
        raise RecordError("bad_chainId")
    for name in ("genesisHash", "validator", "keyId", "blockId"):
        if not isinstance(rec[name], str) or not HEX64.match(rec[name]):
            raise RecordError("bad_" + name)
    if not isinstance(rec["bytes"], str) or not HEX.match(rec["bytes"]) or not rec["bytes"]:
        raise RecordError("bad_bytes")
    for name in ("height", "maxHeightPreviouslyForged", "maxHeightPrevoted"):
        _u32(rec[name], name)
    if rec["height"] < 1:
        raise RecordError("bad_height")
    _u32(rec["slot"], "slot")                     # a slot is an unsigned 32-bit value, as in a header
    if rec["confirmedAt"] is not None:
        _u32(rec["confirmedAt"], "confirmedAt")
    elif rec["maxHeightPreviouslyForged"] > rec["height"]:
        raise RecordError("triple_above_height")       # only a confirmation sets a bound above the block
    return rec


def encode(rec: Dict) -> bytes:
    """Canonical text: sorted keys, no spaces, one trailing newline."""
    check(rec)
    return (json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n").encode()


def decode(data: bytes) -> Dict:
    try:
        rec = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise RecordError("not_json")
    return check(rec)


def file_name(validator_hex: str) -> str:
    if not HEX64.match(validator_hex):
        raise RecordError("bad_validator")
    return validator_hex + ".json"


def convert_from_format_2(marker: Dict, key_files: List[Dict], key_table: Dict[str, Tuple[str, str]],
                          chain_id: int, genesis_hash: str, nethash: str) -> Dict:
    """Convert the per-key files of format 2.

    `key_table` maps a public key (hex) to `(validator hex, key id hex)` for the seated validators.
    `nethash` is the network hash that the caller pins for the old layout. Returns
    `{"records": [...], "skipped": [public keys with no seat]}` or `{"refused": reason}`: the forger
    stops on a refusal and converts nothing.

    A marker or key file of another network stops the start. Two files that map to one validator (a
    key rotated since) keep the later slot; two different blocks for the same slot stop the start.
    A key without a seat is left alone and listed. Nothing is deleted here.
    """
    if marker.get("format") != FORMAT_2_MARKER:
        return {"refused": "marker_format"}
    if marker.get("nethash") != nethash:
        return {"refused": "marker_network"}
    if len(key_files) > MAX_KEY_FILES:
        return {"refused": "too_many_key_files"}
    best: Dict[str, Dict] = {}
    skipped: List[str] = []
    seen_keys = set()
    for kf in key_files:
        if kf.get("format") != FORMAT_2_KEY:
            return {"refused": "key_file_format"}
        if kf.get("nethash") != nethash:
            return {"refused": "key_file_network"}
        key = kf.get("key")
        if not isinstance(key, str) or key in seen_keys:
            return {"refused": "key_file_key"}
        seen_keys.add(key)
        try:
            height, slot = _u32(kf.get("height"), "height"), kf.get("slot")
        except RecordError:
            return {"refused": "key_file_height"}
        if isinstance(slot, bool) or not isinstance(slot, int) or not 0 <= slot <= U32_MAX or height < 1:
            return {"refused": "key_file_slot"}
        if not all(isinstance(kf.get(f), str) for f in ("id", "bytes")) or not HEX64.match(kf["id"]) \
                or not HEX.match(kf["bytes"]) or not kf["bytes"]:
            return {"refused": "key_file_block"}
        if key not in key_table:
            skipped.append(key)
            continue
        validator, key_id = key_table[key]
        rec = {"format": FORMAT, "chainId": chain_id, "genesisHash": genesis_hash, "validator": validator,
               "keyId": key_id, "height": height, "slot": slot, "blockId": kf["id"], "bytes": kf["bytes"],
               "maxHeightPreviouslyForged": height, "maxHeightPrevoted": 0, "confirmedAt": None}
        old = best.get(validator)
        if old is None or rec["slot"] > old["slot"]:
            best[validator] = rec
        elif rec["slot"] == old["slot"] and rec["blockId"] != old["blockId"]:
            return {"refused": "two_blocks_for_one_slot"}
    return {"records": [check(best[v]) for v in sorted(best)], "skipped": sorted(skipped)}


def confirm(rec: Dict, own_latest: int, tip: int, expected_mhp: int, operator_mhpf: Optional[int] = None,
            operator_mhp: Optional[int] = None, at_height: int = 0) -> Dict:
    """`confirm-record`: the record after the operator's confirmation. Height bound is
    `max(own_latest, tip)` or a higher operator value; the prevoted height is the expected height or a
    higher operator value; `confirmedAt` is the height of the confirmation."""
    check(rec)
    mhpf = max(own_latest, tip, operator_mhpf or 0)
    mhp = max(expected_mhp, operator_mhp or 0)
    # the stored block stays as it was; the triple is a bound, not a signed block
    return check(dict(rec, maxHeightPreviouslyForged=mhpf, maxHeightPrevoted=mhp, confirmedAt=at_height))
