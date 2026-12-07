"""How a third party reads an exit from the bytes of a transaction (docs/spec/assets.md, section 4.10).

The reader is a pure function of the transaction bytes. It is what an off-chain tool does with a transaction it fetched
from the node API; it needs no state and reads nothing but the transaction. It does not decide whether the exit
happened: that needs the block that includes it, and the block's finality, which the node API gives.
"""

from .base import ROOT_ASSET
from .codec import decode_transaction
from .params import Params


def read_exit(data, params=None):
    """Decode a transaction strictly and report what it is. For an `ASSET_EXIT` the answer holds the transaction id, the
    sender, the asset, the amount and the memo as text and as hex. The memo is returned as the blob it is: the reader
    never parses it. A `BURN` with a memo is not an exit, and a transaction of any other kind is not one either. An
    exit that names ROOT is read as the bytes say (`asset_is_root` is true) and counts as nothing: `counted_as` is null,
    because no block can hold it."""
    tx = decode_transaction(data, params or Params())
    if tx.kind != "asset_exit":
        return {"exit": False, "kind": tx.kind}
    is_root = tx.body["asset"] == ROOT_ASSET
    return {"exit": True, "transaction_id": tx.txid().hex(), "sender": tx.sender.hex(), "asset": tx.body["asset"].hex(),
            "amount": str(tx.body["amount"]), "memo": {"text": tx.memo.decode("utf-8"), "hex": tx.memo.hex()},
            "memo_empty": not tx.memo,
            "asset_is_root": is_root,      # such a transaction is never valid in a block
            "counted_as": None if is_root else "migrated_out"}


def honour_once(exits, genesis_hash=b""):
    """What a destination that records every exit it honours does with a list of reads: the first read of each
    (genesis hash, transaction id) stands and a repeat is dropped. The transaction id alone does not name the network
    (it hashes no chain byte), so the genesis hash of the network the reads come from is part of the key; the memo and
    the amount play no part."""
    seen, out = set(), []
    for e in exits:
        key = (genesis_hash, e["transaction_id"])
        if key in seen:
            continue
        seen.add(key)
        out.append(e)
    return out
