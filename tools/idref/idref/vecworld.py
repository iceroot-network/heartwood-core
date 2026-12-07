"""Seeds, signature fixtures and a small signed world for the vector generator.  Standard library only.

The Python side has no ML-DSA.  Every public key and every signature in a vector comes from the
signature fixture that `tools/sign-fixtures` writes from the seeds named here, for the messages that
this module asks for.  Three pieces:

    Seeds      the labels of every seed (the public development seed fixture and the vector seeds)
    Signer     looks signatures up in the fixture, and records the requests for the ones it lacks
    World      builds signed transactions and blocks over a genesis, driven through the rules model

A signature that the fixture lacks is replaced by a stand-in of the right length while the generator
plans its requests (`vectors.py plan`); the final run (`vectors.py generate`) refuses to write a
vector that contains one.  The `verifier` of a Signer accepts a (message, key, signature) triple
only if the fixture holds exactly that signature of that key's seed, so a world run in the final
mode cannot carry a signature that no ML-DSA implementation accepted.

No tampered, altered or truncated signature is made anywhere: the only signatures that exist are
the fixture's, each over the exact message the rules ask for.
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Dict, List, Optional, Set, Tuple

from . import banned as BANNED
from . import derive as D
from . import model as M
from .model import (
    ChainModel, Config, Entry, Refusal, SigContext, State, Tx, ROOT, ZERO32,
    address_of, key_id,
)

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
VEC_DIR = os.path.join(REPO, "vectors", "id")
FIX_DIR = os.path.join(VEC_DIR, "fixtures")
DEVNET_DIR = os.path.join(REPO, "tools", "devnet-fixtures")

# The public development phrase (24 words, a valid BIP-39 checksum).  It is public on purpose: it
# derives the keys of every development network, and no network that holds value may use them.
# The phrase and the paths of the fixture are the generator's; they are not consensus.
DEVNET_PHRASE = (
    "clean nice own erosion game hello beach side marble rescue civil airport song hand embody clay "
    "neutral leisure romance improve income genre work crouch"
)

ONE = 10**18
SEED_PREFIX = b"heartwood vector seed/"


def vector_seed(name: str) -> str:
    """The seed of the vector key `name`: SHA-256 of a fixed prefix and the name (public)."""
    return hashlib.sha256(SEED_PREFIX + name.encode("ascii")).hexdigest()


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def dumps(obj) -> str:
    """The canonical text of a JSON value: sorted keys, no spaces, ASCII."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


# ---- the seeds ------------------------------------------------------------------------------------------


class Seeds:
    """Label -> 32-byte seed in hex.  `dev/...` labels come from the development seed fixture and
    `vec/...` labels from `vector_seed`."""

    def __init__(self, validators: int = 53):
        self.fixture = D.devnet_fixture(DEVNET_PHRASE, validators)
        self.table: Dict[str, str] = {}
        for a in self.fixture["accounts"]:
            self.table["dev/account/%d" % a["index"]] = a["seed"]
        for v in self.fixture["validators"]:
            i = v["index"]
            self.table["dev/val/%d/account" % i] = v["account"]
            self.table["dev/val/%d/consensus" % i] = v["consensus"]
            self.table["dev/val/%d/node" % i] = v["node"]

    def get(self, label: str) -> str:
        if label in self.table:
            return self.table[label]
        if label.startswith("vec/"):
            return vector_seed(label[4:])
        raise KeyError("unknown seed label " + label)


# ---- the signer -----------------------------------------------------------------------------------------


class Signer:
    """Signatures from the fixture, and the requests for the ones it lacks."""

    def __init__(self, seeds: Seeds, fixture: Optional[dict] = None):
        self.seeds = seeds
        self.keys: Dict[str, bytes] = {}
        self.sigs: Dict[Tuple[str, bytes], bytes] = {}
        self.by_signature: Dict[Tuple[bytes, bytes], bytes] = {}
        if fixture:
            for label, key in fixture.get("keys", {}).items():
                self.keys[label] = bytes.fromhex(key)
            for s in fixture.get("signatures", []):
                msg, sig = bytes.fromhex(s["message"]), bytes.fromhex(s["signature"])
                self.sigs[(s["seed"], sha(msg))] = sig
                self.by_signature[(sha(msg), sig)] = self.keys.get(s["seed"], b"")
        self.used_labels: Set[str] = set()
        self.requests: Dict[Tuple[str, bytes], None] = {}
        self.missing_keys: Set[str] = set()
        self.missing_sigs: Set[Tuple[str, bytes]] = set()
        self.used_sigs: Set[Tuple[str, bytes]] = set()

    @property
    def complete(self) -> bool:
        return not self.missing_keys and not self.missing_sigs

    def key(self, label: str) -> bytes:
        self.used_labels.add(label)
        k = self.keys.get(label)
        if k is None:
            self.missing_keys.add(label)
            return M.example_key("pending/" + label)  # a key-shaped stand-in; never written
        return k

    def sign(self, label: str, message: bytes) -> bytes:
        self.used_labels.add(label)
        self.requests[(label, message)] = None
        sig = self.sigs.get((label, sha(message)))
        if sig is None:
            self.missing_sigs.add((label, message))
            return M.standin_signature(message + label.encode("ascii"))
        self.used_sigs.add((label, message))
        return sig

    def verifier(self):
        """accepts (message, key, signature) iff the fixture holds that signature, made over that
        message by the seed of that key."""
        def verify(message: bytes, key: Optional[bytes], sig: bytes) -> bool:
            if key is None:
                return False
            return self.by_signature.get((sha(message), sig)) == key
        return verify

    def request_document(self) -> dict:
        labels = sorted(self.used_labels)
        return {
            "format": "heartwood-sign-requests/1",
            "seeds": {l: self.seeds.get(l) for l in labels},
            "requests": [{"seed": l, "message": m.hex()} for l, m in sorted(self.requests, key=lambda r: (r[0], r[1]))],
        }


def load_signatures() -> Optional[dict]:
    path = os.path.join(FIX_DIR, "signatures.json")
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        return json.load(f)


# ---- a world --------------------------------------------------------------------------------------------


def vname(i: int) -> bytes:
    return D.validator_name(i).encode("ascii")


class World:
    """A signed chain: genesis from fixture keys, then blocks built through the rules model.

    Account labels name the account key's seed (`dev/account/0`, `vec/alice`).  `members` holds for
    each account address the labels that sign for it, in member order."""

    def __init__(self, signer: Signer, name: str, seats: int = 3, nonce: Optional[bytes] = None,
                 chain_id: int = 27668, network_name: str = "iceroot-devnet", epoch: int = 1767225600,
                 cfg: Optional[Config] = None, extra_lines: Optional[Dict[str, int]] = None,
                 allocations: Optional[Tuple[int, ...]] = None, final: bool = False):
        self.signer = signer
        self.name = name
        self.seats = seats
        self.chain_id = chain_id
        self.network_name = network_name
        self.epoch = epoch
        self.nonce = nonce if nonce is not None else sha(("heartwood vector genesis/" + name).encode("ascii"))
        self.cfg = cfg or Config(chain_id=chain_id, active_validators=seats, revoke_delay=2 * seats,
                                  banned_roots=tuple(BANNED.load_list()))
        self.cfg.chain_id, self.cfg.active_validators = chain_id, seats
        self.final = final
        self.model = ChainModel(self.cfg, signer.verifier() if final else M.accept_all)
        self.addr: Dict[str, bytes] = {}  # account label -> address
        self.label_of: Dict[bytes, str] = {}  # address -> account label
        self.members: Dict[bytes, List[str]] = {}
        self.kid_label: Dict[bytes, str] = {}  # key id -> seed label
        self.val_index: Dict[bytes, int] = {}  # validator account address -> index
        self.ceremony = M.ceremony_id(chain_id, network_name, epoch, self.nonce)
        alloc = allocations or (34_000_000 * ONE, 33_000_000 * ONE, 33_000_000 * ONE)
        lines: Dict[bytes, int] = {}
        for i, amount in enumerate(alloc):
            lines[self.account("dev/account/%d" % i)] = amount
        for label, amount in (extra_lines or {}).items():
            a = self.account(label)
            lines[a] = lines.get(a, 0) + amount
        # a validator account holds its fee float so its transactions pay
        sc = SigContext(chain_id, self.ceremony)
        self.txs: List[Tx] = [Tx(0, 0, 0, ZERO32, 0, {"asset": ROOT, "lines": sorted(lines.items())})]
        # the lines must add up to the supply: the rest goes to the first account
        total = sum(lines.values())
        if total != M.SUPPLY:
            first = self.addr["dev/account/0"]
            lines[first] += M.SUPPLY - total
            self.txs[0].body["lines"] = sorted(lines.items())
        for i in range(seats):
            al, cl, nl = ("dev/val/%d/account" % i, "dev/val/%d/consensus" % i, "dev/val/%d/node" % i)
            a = self.account(al)
            self.val_index[a] = i
            ck, nk = signer.key(cl), signer.key(nl)
            self.kid_label[key_id(ck)] = cl
            self.kid_label[key_id(nk)] = nl
            tx = Tx(1, 2, 1, a, 0, {"name": vname(i), "consensus_key": ck, "node_key": nk}, witness=[Entry(0, signer.key(al))])
            self._sign(tx, sc, [(0, al)], pops=[(2, ck, cl), (3, nk, nl)])
            self.txs.append(tx)
        # group 4 lists the registrations by ascending sender address (genesis.md)
        self.txs[1:] = sorted(self.txs[1:], key=lambda t: t.sender)
        self.state, self.genesis = self.model.apply_genesis(self.txs, self.ceremony)
        self.digest = M.ChainDigest()
        self.digest.update(self.state)
        self.blocks: List[M.Block] = [self.genesis]
        self.states: List[State] = [self.state]  # the state after block 1, 2, ...
        self.sc = SigContext(chain_id, self.state.genesis_hash)

    # ---- keys and accounts ----
    def account(self, label: str) -> bytes:
        if label not in self.addr:
            key = self.signer.key(label)
            a = address_of(key)
            self.addr[label] = a
            self.label_of[a] = label
            self.members[a] = [label]
            self.kid_label[key_id(key)] = label
        return self.addr[label]

    def key(self, label: str) -> bytes:
        k = self.signer.key(label)
        self.kid_label[key_id(k)] = label
        return k

    # ---- signing ----
    def _sign(self, tx: Tx, sc: SigContext, signers: List[Tuple[int, str]],
              pops: Optional[List[Tuple[int, bytes, str]]] = None) -> Tx:
        """Fill the proofs, then the witness signatures, of `tx`."""
        pops = pops or []
        k = tx.kind
        b = tx.body
        if k == M.VALIDATOR_REGISTER:
            b["consensus_proof"] = self.signer.sign(pops[0][2], sc.pop_message(pops[0][0], tx.sender, tx.nonce, pops[0][1]))
            b["node_proof"] = self.signer.sign(pops[1][2], sc.pop_message(pops[1][0], tx.sender, tx.nonce, pops[1][1]))
        elif k in (M.SECOND_KEY_REGISTER, M.KEY_ROTATE, M.VALIDATOR_UPDATE):
            role, key, label = pops[0]
            b["proof"] = self.signer.sign(label, sc.pop_message(role, tx.sender, tx.nonce, key))
        elif k == M.NAME_CLAIM:
            msg = sc.name_transfer_message(b["name"], b["holder"], tx.sender, b["holder_nonce"], b["expiry"])
            for e, label in zip(b["authorization"], b["auth_labels"]):
                e.sig = self.signer.sign(label, msg)
        txid = M.txid_of(M.encode_u(tx, sc))
        msg = sc.tx_message(txid)
        tx.witness = []
        tx.labels = [label for _, label in signers]  # the seeds that signed, member by member
        for member, label in signers:
            key = self.signer.key(label) if (tx.nonce == 1 and member == 0) else None
            tx.witness.append(Entry(member, key, self.signer.sign(label, msg)))
        return tx

    def mk(self, sender: str, kind, body: dict, *, nonce: Optional[int] = None, fee: Optional[int] = None,
           memo: bytes = b"", signers: Optional[List[Tuple[int, str]]] = None, state: Optional[State] = None,
           pops=None) -> Tx:
        """A signed transaction of the account `sender` (a label) at the next height."""
        st = state or self.state
        a = self.addr[sender] if sender in self.addr else self.account(sender)
        acc = st.accounts.get(a)
        nonce = nonce if nonce is not None else (acc.nonce if acc else 0) + 1
        if signers is None:
            auth = acc.auth if acc is not None else None
            if auth is not None and auth[0] == "key2":
                signers = [(0, self.members[a][0]), (1, self.members[a][1])]
            elif auth is not None and auth[0] == "key":
                signers = [(0, self.members[a][0])]
            else:
                signers = [(0, sender)]
        tx = Tx(kind[0], kind[1], nonce, a, 0, body, memo, [])
        # the fee floor depends on the length, which the witness (placeholders here) fixes
        tx.witness = [Entry(m, self.signer.key(l) if (nonce == 1 and m == 0) else None, bytes(M.SIG_LEN))
                      for m, l in signers]
        tx.fee = self.model.fee_floor(tx, st.height + 1) if fee is None else fee
        return self._sign(tx, SigContext(self.chain_id, st.genesis_hash), signers, pops)

    # ---- operation builders (each returns a signed Tx) ----
    def transfer(self, sender: str, outputs: List[Tuple[int, str]], **kw) -> Tx:
        lines = [(amt, self.addr[to] if to in self.addr else self.account(to)) for amt, to in outputs]
        return self.mk(sender, M.TRANSFER, {"asset": ROOT, "lines": lines}, **kw)

    def burn(self, sender: str, amount: int, **kw) -> Tx:
        return self.mk(sender, M.BURN, {"asset": ROOT, "amount": amount}, **kw)

    def name_register(self, sender: str, name: str, **kw) -> Tx:
        return self.mk(sender, M.NAME_REGISTER, {"name": name.encode("ascii")}, **kw)

    def vote(self, sender: str, entries: List[Tuple[str, int]], **kw) -> Tx:
        ordered = sorted((n.encode("ascii"), bp) for n, bp in entries)  # ascending names (votes.md)
        return self.mk(sender, M.VOTE, {"entries": ordered}, **kw)

    def share_declare(self, sender: str, share_bp: int, days: int, payout: str, **kw) -> Tx:
        p = self.addr[payout] if payout in self.addr else self.account(payout)
        return self.mk(sender, M.SHARE_DECLARE, {"share_bp": share_bp, "days": days, "payout": p}, **kw)

    def resign(self, sender: str, kind: int, **kw) -> Tx:
        return self.mk(sender, M.VALIDATOR_RESIGN, {"kind": kind}, **kw)

    def second_key(self, sender: str, new_label: str, **kw) -> Tx:
        key = self.key(new_label)
        a = self.account(sender)
        tx = self.mk(sender, M.SECOND_KEY_REGISTER, {"key": key}, pops=[(1, key, new_label)], **kw)
        return tx

    def key_rotate(self, sender: str, target: int, new_label: str, **kw) -> Tx:
        key = self.key(new_label)
        return self.mk(sender, M.KEY_ROTATE, {"target": target, "key": key}, pops=[(target, key, new_label)], **kw)

    def validator_update(self, sender: str, role: int, new_label: str, **kw) -> Tx:
        key = self.key(new_label)
        return self.mk(sender, M.VALIDATOR_UPDATE, {"role": role, "key": key}, pops=[(role, key, new_label)], **kw)

    def multisig(self, sender: str, threshold: int, labels: List[str], **kw) -> Tx:
        return self.mk(sender, M.MULTISIG_REGISTER, {"threshold": threshold, "keys": [self.key(l) for l in labels]}, **kw)

    def name_claim(self, sender: str, name: str, holder: str, holder_nonce: int, expiry: int,
                   auth_labels: Optional[List[str]] = None, auth_members: Optional[List[int]] = None, **kw) -> Tx:
        """The holder's authorization is signed by the holder's key(s) over the name-transfer
        message for `sender` as the recipient."""
        h = self.addr[holder]
        labels = auth_labels or self.members[h][:1]
        members = auth_members if auth_members is not None else list(range(len(labels)))
        entries = [Entry(m, None, None) for m in members]
        body = {"name": name.encode("ascii"), "holder": h, "holder_nonce": holder_nonce, "expiry": expiry,
                "authorization": entries, "auth_labels": labels}
        return self.mk(sender, M.NAME_CLAIM, body, **kw)

    # ---- blocks ----
    def producer_for(self, slot: int, state: Optional[State] = None) -> bytes:
        st = (state or self.state).copy()
        self.model._ensure_round(st, st.height + 1)
        return self.model.scheduled(st, slot)

    def next_slot_of(self, producer: bytes) -> int:
        st = self.state
        work = st.copy()
        self.model._ensure_round(work, st.height + 1)
        s = st.last_timestamp // self.cfg.block_time + 1
        while self.model.scheduled(work, s) != producer:
            s += 1
        return s

    def forge(self, txs: List[Tx], slot: Optional[int] = None, producer: Optional[bytes] = None,
              state: Optional[State] = None) -> M.Block:
        """The block of `slot` (default: the next slot), signed by its producer's consensus key."""
        st = state or self.state
        if slot is None:
            slot = self.next_slot_of(producer) if producer else st.last_timestamp // self.cfg.block_time + 1
        ts = slot * self.cfg.block_time
        blk = self.model.forge_block(st, list(txs), ts, producer)
        work = st.copy()
        self.model._ensure_round(work, st.height + 1)
        prod = blk.header.producer
        kid = work.validators[prod].consensus[0]
        label = self.kid_label[kid]
        bid = blk.header.block_id()
        sc = SigContext(self.chain_id, st.genesis_hash)
        sig = self.signer.sign(label, sc.block_message(bid))
        blk.witness = M.block_witness(sig)
        return blk

    def apply(self, blk: M.Block):
        self.state, res = self.model.apply_block(self.state, blk)
        self.digest.update(self.state)
        self.blocks.append(blk)
        self.states.append(self.state)
        return res

    def block(self, txs=(), slot=None, producer=None):
        blk = self.forge(list(txs), slot, producer)
        res = self.apply(blk)
        return blk, res

    def run_to(self, height: int) -> None:
        while self.state.height < height:
            self.block()

    # ---- the genesis file ----
    def genesis_raw(self) -> bytes:
        sc = SigContext(self.chain_id, self.ceremony)
        return self.genesis.encode(sc)

    def block_raw(self, blk: M.Block) -> bytes:
        return blk.encode(self.sc)

    def config_dict(self) -> dict:
        c = self.cfg
        return {
            "chain_id": c.chain_id, "active_validators": c.active_validators, "block_time": c.block_time,
            "max_transactions": c.max_transactions, "max_payload": c.max_payload, "max_tx_bytes": c.max_tx_bytes,
            "reward_tiers": [str(x) for x in c.reward_tiers], "reward_secondary": str(c.reward_secondary),
            "donations": [[a.hex(), bp] for a, bp in c.donations], "fee_basis_points": c.fee_basis_points,
            "burn_minimum": str(c.burn_minimum), "vote_min_entries": c.vote_min_entries,
            "vote_max_entries": c.vote_max_entries, "vote_max_bp": c.vote_max_bp,
            "vote_max_content": c.vote_max_content, "supply_threshold_bp": c.supply_threshold_bp,
            "multisig_max_keys": c.multisig_max_keys, "min_fee": str(c.min_fee),
            "witness_allowance": c.witness_allowance,
            "addon_bytes": {"%d,%d" % k: v for k, v in sorted(c.addon_bytes.items())},
            "revoke_delay": c.revoke_delay, "reserved_names": sorted(c.reserved_names),
            "banned_roots": list(c.banned_roots),
            "genesis_supply": str(c.genesis_supply),
        }

    def genesis_record(self) -> dict:
        raw = self.genesis_raw()
        return {
            "name": self.name, "chain_id": self.chain_id, "network_name": self.network_name,
            "epoch": self.epoch, "ceremony_nonce": self.nonce.hex(), "ceremony_id": self.ceremony.hex(),
            "genesis_hash": self.state.genesis_hash.hex(), "block_length": len(raw), "block": raw.hex(),
            "config": self.config_dict(),
            "accounts": {l: a.hex() for l, a in sorted(self.addr.items())},
        }
