"""The abstraction checked by this directory: hash-locked escrow, finality and forks.

A tree of blocks. Height 0 is the genesis. Every block carries at most one action on one of a few locks that
are open at the genesis. A finalized path P starts at the genesis and grows by one block at a time; a block is
alive when it is on P or below the tip of P, and a block that is not alive can never be extended or finalized,
so two branches never finalize conflicting blocks. Each block records `fin`, the finalized height computed over
the chain up to and including its parent (never its own header): it never decreases along a chain, it is at most
the height of the parent and at most the length of P when the block is made, and the ancestor of the parent at
that height is on P. A block also records the pause flag of its round.

An action, a tuple of fixed layout (index: field):
  ("claim", lock, submitter, secret_ok, credited, total_after)   the secret hashes to the lock; any account submits
  ("refund", lock, submitter, None, credited, total_after)       only the lock's sender may refund
`credited` is the account the handler credits (a claim credits the lock's recipient, a refund its sender) and
`total_after` the escrow total the handler stores afterwards (one unit per open lock).
Rules (the specification's, section 11 of docs/spec/assets.md):
  claim  valid iff the lock is open on the chain, the secret matches, and fin < expiry; credits the recipient
  refund valid iff the lock is open on the chain, the submitter is the lock's sender, and fin >= expiry;
         credits the sender
  both are admitted during a pause
A lock ends exactly once on a chain; an ended lock is not open.

The tree is kept as nested tuples (final, height, action, fin, paused, children), children sorted, so two trees
that differ only in the order their blocks were made are one state.
"""

from dataclasses import dataclass

ACCOUNTS = ("A", "B", "C")
MUTATIONS = ("refund_by_height", "claim_by_height", "fin_including_self", "claim_refused_in_pause", "lock_not_removed",
             "refund_by_any_account")
# Python-only additions to the plan's six: the credited account and the stored escrow total.
EXTRA_MUTATIONS = ("claim_credits_submitter", "refund_credits_recipient", "total_not_decreased")
ALL_MUTATIONS = MUTATIONS + EXTRA_MUTATIONS

# The kinds of transaction the model admits during a pause, by the names of the finality specification's pause list
# (docs/finality.md, section 13): the claim and the refund of a hash time-locked transfer. The other kinds of that list
# are not represented here.
ACTION_KIND = {"claim": "htlc_claim", "refund": "htlc_refund"}
PAUSE_LIST = tuple(sorted(ACTION_KIND.values()))


@dataclass(frozen=True)
class Cfg:
    # (sender, recipient, expiry height) per lock
    locks: tuple = (("A", "B", 2),)
    max_height: int = 4
    max_blocks: int = 5
    mutation: str = ""
    secrets: bool = True          # also try a claim whose secret does not match
    extremes: bool = True         # for `fin` only the lowest and the highest allowed value are tried


def spec_claim_valid(open_, secret_ok, expiry, fin):
    return open_ and secret_ok and fin < expiry


def spec_refund_valid(open_, submitter, sender, expiry, fin):
    return open_ and submitter == sender and fin >= expiry


def claim_valid(cfg, open_, secret_ok, expiry, fin, paused, height):
    """The rule under test, with at most one mutation applied."""
    m = cfg.mutation
    if m == "claim_by_height":
        return open_ and secret_ok and height < expiry
    if m == "fin_including_self":
        return open_ and secret_ok and fin + 1 < expiry
    if m == "claim_refused_in_pause" and paused:
        return False
    return spec_claim_valid(open_, secret_ok, expiry, fin)


def refund_valid(cfg, open_, submitter, sender, expiry, fin, height):
    m = cfg.mutation
    if m == "refund_by_height":
        return open_ and submitter == sender and height >= expiry
    if m == "fin_including_self":
        return open_ and submitter == sender and fin + 1 >= expiry
    if m == "refund_by_any_account":
        return open_ and fin >= expiry
    return spec_refund_valid(open_, submitter, sender, expiry, fin)


# ---- the tree ---------------------------------------------------------------------------------------------

def leaf(height, action, fin, paused):
    return (False, height, action, fin, paused, ())


ROOT = (True, 0, None, 0, False, ())


def key(node):
    return repr(node)


def with_children(node, children):
    return node[:5] + (tuple(sorted(children, key=key)),)


def walk(node, path=(), ancestors=()):
    """Yield (path, node, ancestors) for every node; ancestors are the nodes from the root to the parent."""
    yield path, node, ancestors
    for i, ch in enumerate(node[5]):
        yield from walk(ch, path + (i,), ancestors + (node,))


def get(node, path):
    for i in path:
        node = node[5][i]
    return node


def replace(node, path, fn):
    if not path:
        return fn(node)
    i = path[0]
    kids = list(node[5])
    kids[i] = replace(kids[i], path[1:], fn)
    return with_children(node, kids)


def final_length(root):
    n, node = 0, root
    while True:
        nxt = [c for c in node[5] if c[0]]
        if not nxt:
            return n, node
        node, n = nxt[0], n + 1


def tip_path(root):
    path, node = (), root
    while True:
        nxt = [(i, c) for i, c in enumerate(node[5]) if c[0]]
        if not nxt:
            return path
        path, node = path + (nxt[0][0],), nxt[0][1]


def alive_nodes(root):
    """(path, node, ancestors) of every block that is on P or below its tip."""
    tp = tip_path(root)
    out = []
    for path, node, anc in walk(root):
        if node[0] or path[:len(tp)] == tp:
            out.append((path, node, anc))
    return out


def lock_open(cfg, chain, lock):
    """Is the lock open after the blocks of `chain` (a list of nodes from the root to a block)?"""
    ended = False
    for node in chain:
        a = node[2]
        if a and a[1] == lock:
            if cfg.mutation == "lock_not_removed" and a[0] == "claim":
                continue
            ended = True
    return not ended


def credit_of(cfg, kind, lock, submitter):
    """The account a handler credits. The specification: a claim credits the lock's recipient whoever submits it;
    a refund credits the lock's sender."""
    sender, recipient, _ = cfg.locks[lock]
    if kind == "claim":
        return submitter if cfg.mutation == "claim_credits_submitter" else recipient
    return recipient if cfg.mutation == "refund_credits_recipient" else sender


def total_before(cfg, chain):
    """The escrow total stored by the last action of the chain (one unit per lock at the genesis)."""
    for node in reversed(chain):
        if node[2]:
            return node[2][5]
    return len(cfg.locks)


def make_action(cfg, chain, kind, lock, submitter, secret_ok):
    """The action tuple with the credit and the stored total that the handler under test computes."""
    before = total_before(cfg, chain)
    total = before if cfg.mutation == "total_not_decreased" else before - 1
    return (kind, lock, submitter, secret_ok if kind == "claim" else None, credit_of(cfg, kind, lock, submitter), total)


def count_open(cfg, chain):
    return sum(1 for i in range(len(cfg.locks)) if lock_open(cfg, chain, i))


def candidates(cfg, root, path, node, chain, flen):
    """Actions that can follow `node` (whose chain is `chain`), with the values of `fin` and the pause flag.
    Yields (action, fin, paused)."""
    height = node[1] + 1
    lo = node[3]                                            # the parent's own fin
    hi = min(flen, node[1])
    fins = sorted({lo, hi}) if cfg.extremes else list(range(lo, hi + 1))
    yield None, hi, False
    for fin in fins:
        for paused in (False, True):
            for i, (sender, recipient, expiry) in enumerate(cfg.locks):
                for sub in ACCOUNTS:
                    yield make_action(cfg, chain, "refund", i, sub, None), fin, paused
                for sub in ACCOUNTS:
                    yield make_action(cfg, chain, "claim", i, sub, True), fin, paused
                if cfg.secrets:
                    yield make_action(cfg, chain, "claim", i, recipient, False), fin, paused


def action_valid(cfg, chain, action, fin, paused, height):
    if action is None:
        return True
    lock = action[1]
    sender, recipient, expiry = cfg.locks[lock]
    open_ = lock_open(cfg, chain, lock)
    if action[0] == "claim":
        return claim_valid(cfg, open_, action[3], expiry, fin, paused, height)
    return refund_valid(cfg, open_, action[2], sender, expiry, fin, height)


def action_spec_valid(cfg, chain, action, fin, paused, height):
    if action is None:
        return True
    lock = action[1]
    sender, recipient, expiry = cfg.locks[lock]
    open_ = not any(n[2] and n[2][1] == lock for n in chain)       # the specification closes every ended lock
    if action[0] == "claim":
        return spec_claim_valid(open_, action[3], expiry, fin)
    return spec_refund_valid(open_, action[2], sender, expiry, fin)


def successors(cfg, root):
    """Yield (event, new_root, violations) for every way to add a block or to finalize one."""
    flen, tip = final_length(root)
    total_blocks = sum(1 for _ in walk(root)) - 1
    for path, node, anc in alive_nodes(root):
        if node[1] >= cfg.max_height or total_blocks >= cfg.max_blocks:
            continue
        chain = list(anc) + [node]
        for action, fin, paused in candidates(cfg, root, path, node, chain, flen):
            height = node[1] + 1
            valid = action_valid(cfg, chain, action, fin, paused, height)
            spec_valid = action_spec_valid(cfg, chain, action, fin, paused, height)
            viol = []
            if action is not None and spec_valid and not valid:
                viol.append("includable_action_refused")      # the stricter direction
            if not valid:
                if viol:
                    yield ("block", path, action, fin, paused), None, viol
                continue
            new = leaf(height, action, fin, paused)
            new_root = replace(root, path, lambda n: with_children(n, list(n[5]) + [new]))
            yield ("block", path, action, fin, paused), new_root, viol
    # finalize a child of the tip
    tp = tip_path(root)
    tipnode = get(root, tp)
    for i, ch in enumerate(tipnode[5]):
        new_root = replace(root, tp, lambda n, i=i: with_children(n, [(True,) + c[1:] if j == i else c for j, c in enumerate(n[5])]))
        yield ("finalize", tp + (i,)), new_root, []


def check_invariants(cfg, root):
    """Return a list of violated invariants of a state (names)."""
    bad = set()
    flen, _ = final_length(root)
    ended_on_p = {}
    for path, node, anc in walk(root):
        chain = list(anc) + [node]
        a = node[2]
        if a is not None:
            lock = a[1]
            sender, recipient, expiry = cfg.locks[lock]
            fin = node[3]
            if a[0] == "refund":
                if fin < expiry:
                    bad.add("I3_refund_before_expiry_final")
                if a[2] != sender:
                    bad.add("I7_refund_submitter_is_not_the_lock_sender")
                if a[4] != sender:
                    bad.add("I7_credited_account_is_not_the_specified_one")
            else:
                if fin >= expiry:
                    bad.add("I4_claim_after_expiry_final")
                if not a[3]:
                    bad.add("I9_claim_with_wrong_secret")
                if a[4] != recipient:
                    bad.add("I7_credited_account_is_not_the_specified_one")
            # the lock ended before on this chain?
            if any(n[2] and n[2][1] == lock for n in anc):
                bad.add("I1_lock_ended_twice_on_a_chain")
        if total_before(cfg, chain) != count_open(cfg, chain):
            bad.add("I6_escrow_total_differs_from_open_entries")
    # I1 on the finalized prefix, and I8 the safe deadline
    pchain = []
    node = root
    while True:
        nxt = [c for c in node[5] if c[0]]
        if not nxt:
            break
        node = nxt[0]
        pchain.append(node)
    for lock, (sender, recipient, expiry) in enumerate(cfg.locks):
        ends = [n for n in pchain if n[2] and n[2][1] == lock]
        if len(ends) > 1:
            bad.add("I1_lock_ended_twice_in_the_finalized_prefix")
        if flen >= expiry:
            for path, node, anc in alive_nodes(root):
                a = node[2]
                if a and a[0] == "claim" and a[1] == lock and node[1] <= expiry and not node[0]:
                    bad.add("I8_claim_at_or_below_the_expiry_is_not_final_once_the_expiry_is_final")
    return sorted(bad)
