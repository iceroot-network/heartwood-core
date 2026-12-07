"""Merkle roots and inclusion proofs (docs/spec/blocks.md, "Roots").

leaf(x)     = TH("heartwood/merkle/leaf/v1", x)
node(l, r)  = TH("heartwood/merkle/node/v1", l || r)
root([])    = TH("heartwood/merkle/leaf/v1", "")
root([x])   = leaf(x)
root(items) = node(root(items[0:k]), root(items[k:n])), k = largest power of two below n
"""

from . import tags


def leaf(x):
    return tags.th(tags.MERKLE_LEAF, x)


def node(left, right):
    if len(left) != 32 or len(right) != 32:
        raise ValueError("interior node children are 32 bytes")
    return tags.th(tags.MERKLE_NODE, bytes(left) + bytes(right))


def split_point(n):
    """The largest power of two strictly below n (n >= 2)."""
    if n < 2:
        raise ValueError("no split below 2 items")
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def root(items):
    """Root over a list of byte strings (each item becomes a leaf)."""
    items = list(items)
    n = len(items)
    if n == 0:
        return leaf(b"")
    if n == 1:
        return leaf(items[0])
    k = split_point(n)
    return node(root(items[:k]), root(items[k:]))


def payload_root(txids):
    """Root over transaction ids (32 bytes each), in block order."""
    txids = list(txids)
    for t in txids:
        if len(t) != 32:
            raise ValueError("a transaction id is 32 bytes")
    return root(txids)


def witness_leaf(witness_bytes):
    return tags.th(tags.WITNESS_LEAF, witness_bytes)


def witness_root(witnesses):
    """Root over TH(witness-leaf, W_i); the leaf function applies on top."""
    return root([witness_leaf(w) for w in witnesses])


def inclusion_proof(items, index):
    """Sibling hashes from the leaf upward: a list of (side, hash).

    side is "L" when the sibling is the left child, "R" when it is the right.
    """
    items = list(items)
    n = len(items)
    if not 0 <= index < n:
        raise IndexError("index out of range")
    if n == 1:
        return []
    k = split_point(n)
    if index < k:
        return inclusion_proof(items[:k], index) + [("R", root(items[k:]))]
    return inclusion_proof(items[k:], index - k) + [("L", root(items[:k]))]


def verify_inclusion(item, proof, expected_root):
    """Recompute the root from an item and its proof; compare."""
    h = leaf(item)
    for side, sib in proof:
        if side == "L":
            h = node(sib, h)
        elif side == "R":
            h = node(h, sib)
        else:
            return False
    return h == expected_root
