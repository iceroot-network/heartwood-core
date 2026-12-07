"""The state of the model: accounts, the asset registry, the escrow, the key index, the supply invariant and
the digest sections the asset layer adds (docs/spec/assets.md, "State" and "Digest").

Plain dictionaries and tuples; nothing here is shared with the node.
"""

import copy
from dataclasses import dataclass, field

from . import base
from .base import ROOT_ASSET, TAGS, Refusal, th, u8, u16, u32, u64, u128

# Authentication record of an account:
#   ("none",)                         it has only ever received
#   ("key", key)                      the account key
#   ("key2", key, second_key)         account key and second key
#   ("multisig", threshold, (keys...))
NONE = ("none",)

# Key index membership codes (docs/spec/state.md)
ROLE_ACCOUNT, ROLE_SECOND, ROLE_CONSENSUS, ROLE_NODE, ROLE_MEMBER, ROLE_PROVEN = 0, 1, 2, 3, 6, 7
VALIDATOR_ROLES = (ROLE_CONSENSUS, ROLE_NODE)

PROTOCOL = ("protocol",)
RENOUNCED = ("renounced",)


def held(holder, pending=None):
    return ("held", holder, pending)


@dataclass
class Account:
    nonce: int = 0
    balances: dict = field(default_factory=lambda: {ROOT_ASSET: 0})
    auth: tuple = NONE


@dataclass
class Asset:
    id: bytes
    name: bytes
    symbol: bytes
    decimals: int
    metadata: object = None            # None or {"uri": bytes, "content_hash": bytes}
    authority_asset: tuple = PROTOCOL
    issued: int = 0
    burned: int = 0
    migrated_out: int = 0
    hosted: int = 0
    block_rewards: int = 0             # ROOT only: the rewards issued to producers
    burned_fees: int = 0               # ROOT only: the burned parts of block fees
    donations: int = 0                 # ROOT only: the model has no donation, so it stays 0


@dataclass
class Escrow:
    id: bytes
    kind: str                           # "time_lock" or "htlc"
    asset: bytes
    amount: int
    sender: bytes
    recipient: bytes
    unlock_slot: int = 0                # time lock
    hash_lock: bytes = b""              # htlc
    expiry_height: int = 0              # htlc


class State:
    def __init__(self):
        self.accounts = {}
        self.assets = {}                # id -> Asset; ROOT is registered
        self.escrow = {}                # id -> Escrow (open entries only)
        self.escrow_totals = {}         # asset -> u128, absent at zero
        self.key_index = {}             # key id -> set of (role, holder)
        # Derived store rows (not consensus): who created what, and how an entry closed.
        self.asset_index = {}           # asset id -> {"creator", "height", "txid"}
        self.escrow_index = {}          # id -> {"created_tx", "created_height", "closed": None | {...}}
        self.exit_index = {}            # asset id -> [{"txid", "height", "sender", "amount", "memo"}] in block order
        self.height = 0
        root = Asset(ROOT_ASSET, b"Root", b"ROOT", 18)
        self.assets[ROOT_ASSET] = root

    def copy(self):
        return copy.deepcopy(self)

    # -- accounts -----------------------------------------------------------------------------------
    def account(self, addr, create=False):
        a = self.accounts.get(addr)
        if a is None and create:
            a = self.accounts[addr] = Account()
        return a

    def balance(self, addr, asset):
        a = self.accounts.get(addr)
        return a.balances.get(asset, 0) if a else 0

    def credit(self, addr, asset, amount):
        a = self.account(addr, create=True)
        a.balances[asset] = a.balances.get(asset, 0) + amount
        # A credit cannot overflow: the balances of an asset sum to at most its `hosted` (assets.md section 1, Arithmetic).
        # A balance past u128 is a stored value that is already wrong: an internal error, not a refusal of the transaction.
        assert a.balances[asset] <= base.U128, "credit past u128"

    def debit(self, addr, asset, amount):
        a = self.accounts[addr]
        v = a.balances.get(asset, 0) - amount
        assert v >= 0, "debit below zero"
        a.balances[asset] = v
        if v == 0 and asset != ROOT_ASSET:      # canonical map: a non-ROOT balance at zero leaves the map
            del a.balances[asset]

    # -- genesis-style setup for tests and vectors --------------------------------------------------
    def fund(self, addr, amount, asset=ROOT_ASSET, auth=None):
        """Credit an account directly and count it as issued (a stand-in for the genesis issuance)."""
        self.credit(addr, asset, amount)
        r = self.assets[asset]
        r.issued += amount
        r.hosted += amount
        if auth is not None:
            self.account(addr).auth = auth
            self._index_auth(addr, auth)

    def _index_auth(self, addr, auth):
        if auth[0] == "key":
            self.key_index.setdefault(base.key_id_of(auth[1]), set()).add((ROLE_ACCOUNT, addr))
        elif auth[0] == "key2":
            self.key_index.setdefault(base.key_id_of(auth[1]), set()).add((ROLE_ACCOUNT, addr))
            self.key_index.setdefault(base.key_id_of(auth[2]), set()).add((ROLE_SECOND, addr))
            self.key_index[base.key_id_of(auth[2])].add((ROLE_PROVEN, addr))
        elif auth[0] == "multisig":
            for k in auth[2]:
                self.key_index.setdefault(base.key_id_of(k), set()).add((ROLE_MEMBER, addr))

    def reserve_validator_key(self, key, role, holder):
        """A key that a validator holds or held in a role: refused as a new account key."""
        self.key_index.setdefault(base.key_id_of(key), set()).add((role, holder))

    # -- escrow -------------------------------------------------------------------------------------
    def open_escrow(self, e):
        total = self.escrow_totals.get(e.asset, 0) + e.amount
        if total > base.U128:
            raise Refusal("amount_overflow")
        self.escrow[e.id] = e
        self.escrow_totals[e.asset] = total

    def close_escrow(self, eid):
        e = self.escrow.pop(eid)
        left = self.escrow_totals[e.asset] - e.amount
        if left:
            self.escrow_totals[e.asset] = left
        else:
            del self.escrow_totals[e.asset]     # a total at zero leaves the totals map
        return e


# ---- the supply invariant ------------------------------------------------------------------------------

def check_supply(st):
    """After every block, for every registered asset X (docs/spec/assets.md, "Supply counters"):
    1. sum of balances + escrow total = hosted;  2. hosted = issued - burned - migrated_out;
    3. escrow total = sum of open entries of X. Sums are checked; a violation raises `conservation_violation`."""
    sums = {a: 0 for a in st.assets}
    for acct in st.accounts.values():
        for asset, v in acct.balances.items():
            if asset not in sums:
                raise Refusal("conservation_violation", "balance of an unregistered asset")
            if asset != ROOT_ASSET and v == 0:
                raise Refusal("conservation_violation", "zero balance kept")
            sums[asset] += v
    esc = {}
    for e in st.escrow.values():
        if e.asset not in sums:
            raise Refusal("conservation_violation", "escrow of an unregistered asset")
        esc[e.asset] = esc.get(e.asset, 0) + e.amount
    if esc != st.escrow_totals:
        raise Refusal("conservation_violation", "escrow total differs from open entries")
    for asset, rec in st.assets.items():
        hosted = rec.issued - rec.burned - rec.migrated_out
        if hosted != rec.hosted:
            raise Refusal("conservation_violation", "hosted counter")
        if sums[asset] + st.escrow_totals.get(asset, 0) != rec.hosted:
            raise Refusal("conservation_violation", "balances plus escrow differ from hosted")
        if max(sums[asset], rec.hosted) > base.U128:
            raise Refusal("conservation_violation", "overflow")


# ---- digest sections -------------------------------------------------------------------------------------

def _slot_bytes(slot):
    if slot[0] == "protocol":
        return u8(0)
    if slot[0] == "held":
        return u8(1) + slot[1] + (u8(1) + slot[2] if slot[2] is not None else u8(0))
    return u8(2)


def _auth_bytes(auth):
    kid = base.key_id_of
    if auth[0] == "none":
        return u8(0)
    if auth[0] == "key":
        return u8(1) + kid(auth[1])
    if auth[0] == "key2":
        return u8(2) + kid(auth[1]) + kid(auth[2])
    return u8(3) + u8(auth[1]) + u8(len(auth[2])) + b"".join(kid(k) for k in auth[2])


def account_exists(a):
    """An account exists when it has a balance above 0, a nonce above 0 or a key (docs/spec/state.md, Records). The model has no
    name, vote or validator flag. An account with none of these is absent from the digest (docs/spec/assets.md, section 1)."""
    return any(a.balances.values()) or a.nonce > 0 or a.auth != NONE


def payload_supply(st):
    """Section `supply` of docs/spec/state.md: every registered asset ascending by asset id, with its four counters;
    ROOT's record also holds block rewards, burned fees and donations (the model has no donation: 0)."""
    out = bytearray(u32(len(st.assets)))
    for aid in sorted(st.assets):
        r = st.assets[aid]
        out += aid + u128(r.issued) + u128(r.burned) + u128(r.migrated_out) + u128(r.hosted)
        if aid == ROOT_ASSET:
            out += u128(r.block_rewards) + u128(r.burned_fees) + u128(r.donations)
    return bytes(out)


def payload_accounts(st):
    """The accounts section of docs/spec/state.md for accounts without names or votes: the accounts that exist,
    ascending by address, each with its non-zero balances in ascending asset id (ROOT, the zero id, first)."""
    live = {addr: a for addr, a in st.accounts.items() if account_exists(a)}
    out = bytearray(u32(len(live)))
    for addr in sorted(live):
        a = live[addr]
        listed = sorted((asset, v) for asset, v in a.balances.items() if v)       # only non-zero balances are listed
        out += addr + u64(a.nonce) + u32(len(listed))
        for asset, v in listed:
            out += asset + u128(v)
        out += _auth_bytes(a.auth) + u8(0) + u8(0) + u8(0)       # no name, no vote, never a validator
    return bytes(out)


def payload_key_index(st):
    out = bytearray(u32(len(st.key_index)))
    for kid in sorted(st.key_index):
        m = sorted(st.key_index[kid])
        out += kid + u32(len(m)) + b"".join(u8(r) + h for r, h in m)
    return bytes(out)


def payload_assets(st):
    """Section `assets`: every asset record except ROOT's, ascending by asset id. The four counters are in `supply`."""
    recs = [st.assets[i] for i in sorted(st.assets) if i != ROOT_ASSET]
    out = bytearray(u32(len(recs)))
    for r in recs:
        # u8(0) is the origin byte: the native value, the only one; state.md keeps `origin` on the record, and the payload keeps the
        # byte (assets.md section 14)
        out += r.id + u8(0) + u8(len(r.name)) + r.name + u8(len(r.symbol)) + r.symbol + u8(r.decimals)
        if r.metadata is None:
            out += u8(0)
        else:
            out += u8(1) + u16(len(r.metadata["uri"])) + r.metadata["uri"] + r.metadata["content_hash"]
        out += _slot_bytes(r.authority_asset)
    return bytes(out)


def payload_escrow(st):
    """Section `escrow`: every open entry ascending by id, then the per-asset totals ascending by asset."""
    out = bytearray(u32(len(st.escrow)))
    for eid in sorted(st.escrow):
        e = st.escrow[eid]
        out += e.id + u8(0 if e.kind == "time_lock" else 1) + e.asset + u128(e.amount) + e.sender + e.recipient
        out += u32(e.unlock_slot) if e.kind == "time_lock" else e.hash_lock + u32(e.expiry_height)
    out += u32(len(st.escrow_totals))
    for asset in sorted(st.escrow_totals):
        out += asset + u128(st.escrow_totals[asset])
    return bytes(out)


SECTIONS = (("supply", payload_supply), ("accounts", payload_accounts), ("key_index", payload_key_index),
            ("assets", payload_assets), ("escrow", payload_escrow))
# a section added by a feature is in the digest from the height that activates the feature, empty or not
FEATURE_SECTIONS = {"assets": "assets", "escrow": "timeLocks"}


def section_hash(name, payload):
    raw = name.encode("ascii")
    return th(TAGS["csd2_section"], u8(len(raw)) + raw + payload)


def digest(st, features=None):
    """The model's digest: the section hashes of the sections the asset layer touches, and one hash over them
    in a fixed order. `assets` is present when `seedbed.assets` is true and `escrow` when `seedbed.timeLocks` is,
    from the activation on, empty or not. `features` defaults to all four on."""
    features = features if features is not None else {"assets": True, "timeLocks": True, "htlc": True, "swaps": True}
    hashes = {}
    for name, fn in SECTIONS:
        if name in FEATURE_SECTIONS and not features.get(FEATURE_SECTIONS[name]):
            continue
        hashes[name] = section_hash(name, fn(st)).hex()
    combined = th(TAGS["csd2_height"], u32(st.height) + b"".join(bytes.fromhex(h) for h in hashes.values()))
    return {"sections": hashes, "combined": combined.hex()}
