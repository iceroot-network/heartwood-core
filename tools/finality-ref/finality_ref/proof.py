"""Finality proof helpers: the suffix replay on opaque signatures and the size estimator.

The authenticated-history protocol of the complete proof is in `proofchain.py` (specification section
15). What lives here is the part that does not need it: replay a suffix of headers from a given tally context and
say at which height a target becomes final, plus the byte count of the suffix and key table.
"""
from typing import Optional, Sequence, Tuple

from .tally import Tally

PQ_LINE_HEADER = 161      # the block header of the PQ line (no finality fields, no set hash)
HEADER_WITH_SET_HASH = 249
HEADER_WITHOUT = 217      # comparison figure only: the chain's header has the set hash
WITNESS = 3312
KEY_BYTES = 1952       # one ML-DSA-65 public key


def signed_header_bytes(set_hash: bool = True) -> int:
    return (HEADER_WITH_SET_HASH if set_hash else HEADER_WITHOUT) + WITNESS


def suffix_bytes(lag: int, set_hash: bool = True) -> int:
    """Signed headers from the target to the finalizing block, both ends included."""
    return (lag + 1) * signed_header_bytes(set_hash)


def key_table_bytes(seats: int = 53) -> int:
    return seats * KEY_BYTES


def finalizing_height(context: Tally, headers: Sequence[Tuple[int, int]], target: int) -> Optional[int]:
    """Replay (producer, mhpf) headers from `context` (not modified) and return the height of
    the block at which the finalized height first reaches `target`, or None."""
    t = context.clone()
    for prod, mhpf in headers:
        t.apply(t.tip + 1, prod, mhpf)
        if t.finalized >= target:
            return t.tip
    return None


def pq_figures(seats: int = 53):
    """Sizes with the post-quantum signature: header sizes (PQ line 161, without the set hash 217, with
    it 249) plus the 3,312-byte witness, for the lags of the measured distribution (71 best case, 81
    mean, 97 p99, 108 worst seen with 17 offline)."""
    rows = []
    for lag in (71, 81, 97, 108):
        rows.append({"lag": lag, "headers": lag + 1,
                     "pq_line_161": suffix_bytes_for(lag, PQ_LINE_HEADER),
                     "no_set_hash_217": suffix_bytes_for(lag, HEADER_WITHOUT),
                     "set_hash_249": suffix_bytes_for(lag, HEADER_WITH_SET_HASH)})
    return {"signed_header": {"pq_line_161": PQ_LINE_HEADER + WITNESS, "no_set_hash_217": HEADER_WITHOUT + WITNESS,
                              "set_hash_249": HEADER_WITH_SET_HASH + WITNESS},
            "key_table_bytes": key_table_bytes(seats), "suffix": rows}


def suffix_bytes_for(lag: int, header: int) -> int:
    return (lag + 1) * (header + WITNESS)
