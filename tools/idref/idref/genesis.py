"""Rebuild of a genesis block from its inputs, written from docs/spec/genesis.md.  Standard library only.

What it does:
  * computes the ceremony id from the chain id, the network name, the epoch and the nonce;
  * takes the signed transactions as bytes (T = U || W), decodes each one with the transaction codec
    and re-encodes it, which must give the input bytes exactly;
  * builds the issuance records from the allocation lines (680 lines at most per record);
  * judges the block through the rules model (group order, admissible types, supply, validator
    count, the rules of every operation at height 1) and builds the header, the roots and the id;
  * returns the block bytes, the state after the block, its CSD-2 digest and a manifest;
  * can read a block back (`parse_block`) and check it against the same rebuild (`verify_block`).

The distribution profile (DRAFT: not approved for a public network) is the second half of the file:
`distribution_issuance` (the pools of the profile's version and the lines charged to them),
`distribution_policy` (the conversions, the donation accounts, the public development seed fixture's keys,
the exclusion list) and `rebuild_distribution` (a bundle of signed inputs in, the same block the Rust
builder writes out).  Version 2 is the version of a new genesis.  Version 1 is historical and rebuilds a
genesis that was built with it; it is refused for mainnet.

What it does not do: it does not verify ML-DSA signatures.  They are taken as given, as the
specification says, and a `Verifier` can be handed in once real signature fixtures exist.

The signature fixture file has no format in docs/spec.  The
layout below is this module's provisional reading, marked in every file it writes.  Until the signer tool writes real signatures, `standin_fixture` builds a fixture whose
signatures are stand-ins of the right length (flagged `"standin": true` in the file): the rebuild is
then structural, and a manifest says so.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import address as A
from . import banned as BANNED
from . import config as C
from . import derive as D
from . import model as M
from .enc import Refusal as ConfigRefusal  # the loaders' and the amount reader's refusal
from .enc import U128_MAX, parse_amount_text
from .model import (
    Block, ChainDigest, ChainModel, Config, Entry, Header, Refusal, Reader, SigContext, State, Tx,
    ROOT, ZERO32, SIG_LEN, KEY_LEN,
)

FIXTURE_FORMAT = "idref-genesis-signatures/1"
FIXTURE_STATUS = "layout is the generator's and is not consensus"
MAX_ISSUE_LINES = (32768 - 101) // 48  # 680


# ---- ceremony and profile constants ----------------------------------------------------------------------

DEV_CHAIN_ID = 27668
DEV_NETWORK_NAME = "iceroot-devnet"
DEV_ALLOCATIONS = (34_000_000 * 10**18, 33_000_000 * 10**18, 33_000_000 * 10**18)  # genesis.md, Profiles


def devnet_config(validators: int = 53) -> Config:
    """The milestone values of a development network at the start (genesis.md, Profiles)."""
    return Config(chain_id=DEV_CHAIN_ID, active_validators=validators, revoke_delay=2 * validators)


# ---- fixtures ----------------------------------------------------------------------------------------------


def _hx(b: bytes) -> str:
    return b.hex()


def standin_fixture(ceremony: bytes, validators: int = 53, allocations: Tuple[int, ...] = DEV_ALLOCATIONS) -> Dict:
    """A fixture shaped like the signer tool's output, with the example keys of primitives.md and
    stand-in signatures.  NOT signatures: nothing verifies them.  It lets the structure, the sizes,
    the roots and the state of the development genesis be rebuilt before real fixtures exist."""
    sc = SigContext(DEV_CHAIN_ID, ceremony)
    accounts = []
    for i, amount in enumerate(allocations):
        key = M.example_key("genesis-account-%d" % i)
        accounts.append({"index": i, "label": D.ALLOCATION_LABELS[i], "publicKey": _hx(key),
                         "address": _hx(M.address_of(key)), "amount": str(amount)})
    vals = []
    for i in range(validators):
        ak = M.example_key("genesis-validator-account-%d" % i)
        ck = M.example_key("genesis-validator-consensus-%d" % i)
        nk = M.example_key("genesis-validator-node-%d" % i)
        sender = M.address_of(ak)
        tx = Tx(1, 2, 1, sender, 0,
                {"name": D.validator_name(i).encode("ascii"), "consensus_key": ck, "node_key": nk},
                witness=[Entry(0, ak)])
        txid = M.txid_of(M.encode_u(tx, None))
        cproof = M.standin_signature(sc.pop_message(M.ROLE_CONSENSUS, sender, 1, ck))
        nproof = M.standin_signature(sc.pop_message(M.ROLE_NODE, sender, 1, nk))
        tsig = M.standin_signature(sc.tx_message(txid) + b"\x00")
        vals.append({
            "index": i, "name": D.validator_name(i),
            "accountKey": _hx(ak), "consensusKey": _hx(ck), "nodeKey": _hx(nk),
            "txSignature": _hx(tsig), "consensusProof": _hx(cproof), "nodeProof": _hx(nproof),
        })
    return {"format": FIXTURE_FORMAT, "status": FIXTURE_STATUS, "standin": True,
            "ceremonyId": _hx(ceremony), "accounts": accounts, "validators": vals}


def validator_tx(v: Dict) -> Tx:
    """The VALIDATOR_REGISTER of a fixture entry: nonce 1, fee 0, the account key carried."""
    ak = bytes.fromhex(v["accountKey"])
    body = {
        "name": v["name"].encode("ascii"),
        "consensus_key": bytes.fromhex(v["consensusKey"]), "consensus_proof": bytes.fromhex(v["consensusProof"]),
        "node_key": bytes.fromhex(v["nodeKey"]), "node_proof": bytes.fromhex(v["nodeProof"]),
    }
    return Tx(1, 2, 1, M.address_of(ak), 0, body, witness=[Entry(0, ak, bytes.fromhex(v["txSignature"]))])


def issuance_records(lines: List[Tuple[bytes, int]]) -> List[Tx]:
    """GENESIS_ISSUE records of at most 680 lines; the lines are strictly ascending by recipient."""
    lines = sorted(lines)
    return [Tx(0, 0, 0, ZERO32, 0, {"asset": ROOT, "lines": lines[i : i + MAX_ISSUE_LINES]})
            for i in range(0, len(lines), MAX_ISSUE_LINES)]


# ---- the ceremony nonce as the commands read it ----------------------------------------------------------------


def parse_nonce_text(text: str) -> bytes:
    """The ceremony nonce given to `genesis ceremony` as its `--ceremony-nonce` flag: 64 hexadecimal digits
    (genesis.md: a flag the command cannot read, or that does not describe what it says, is `bad_input`).
    The specification names no code for the length of a nonce alone; this is the provisional reading.
    Production trims surrounding white space before it reads the digits; the specification is silent on
    spaces, no record carries any, and this reader does not trim."""
    digits = "0123456789abcdefABCDEF"
    if len(text) != 64 or any(c not in digits for c in text):
        raise Refusal("bad_input", "ceremony nonce: 64 hexadecimal digits")
    return bytes.fromhex(text)


# ---- inputs, manifest, result ---------------------------------------------------------------------------------


@dataclass
class GenesisInputs:
    chain_id: int
    network_name: str
    epoch: int
    nonce: bytes
    active_validators: int
    allocations: List[Tuple[bytes, int]]  # (address, amount) lines of the issuance
    signed: List[bytes]  # the signed transactions T of groups 2 to 4, in block order
    files: Dict[str, bytes] = field(default_factory=dict)  # named input files, hashed in the manifest
    standin: bool = False  # the signatures are stand-ins (the rebuild is structural)

    def ceremony(self) -> bytes:
        return M.ceremony_id(self.chain_id, self.network_name, self.epoch, self.nonce)


@dataclass
class GenesisResult:
    ceremony_id: bytes
    block: Block
    raw: bytes
    block_id: bytes
    state: State
    csd_height_digest: bytes
    chain_digest: bytes
    manifest: Dict


def inputs_from_fixture(fix: Dict, nonce: bytes, epoch: int = 1767225600, validators: Optional[int] = None,
                        network_name: str = DEV_NETWORK_NAME, chain_id: int = DEV_CHAIN_ID) -> GenesisInputs:
    """Inputs for the development profile from a signature fixture."""
    vals = fix["validators"] if validators is None else fix["validators"][:validators]
    ceremony = M.ceremony_id(chain_id, network_name, epoch, nonce)
    if fix.get("ceremonyId") and fix["ceremonyId"] != ceremony.hex():
        raise Refusal("fixture_ceremony_mismatch", "the fixture was signed for another ceremony id")
    sc = SigContext(chain_id, ceremony)
    signed = [M.encode_t(validator_tx(v), sc) for v in sorted(vals, key=lambda v: M.address_of(bytes.fromhex(v["accountKey"])))]
    lines = [(bytes.fromhex(a["address"]), int(a["amount"])) for a in fix["accounts"]]
    files = {"signature-fixture": json.dumps(fix, sort_keys=True).encode("utf-8")}
    return GenesisInputs(chain_id, network_name, epoch, nonce, len(vals), lines, signed, files,
                         bool(fix.get("standin")))


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def rebuild(inp: GenesisInputs, cfg: Optional[Config] = None, verifier=M.accept_all) -> GenesisResult:
    """Rebuild and judge the genesis block from its inputs (genesis.md, Reproducibility)."""
    cfg = cfg or devnet_config(inp.active_validators)
    cfg.chain_id, cfg.active_validators = inp.chain_id, inp.active_validators
    model = ChainModel(cfg, verifier)
    ceremony = inp.ceremony()
    sc = SigContext(inp.chain_id, ceremony)
    txs: List[Tx] = []
    # group 1: the issuance records
    txs += issuance_records(inp.allocations)
    # groups 2 to 4: the signed transactions, decoded and checked to be canonical
    for raw in inp.signed:
        tx = M.decode_t(raw, max_tx_bytes=cfg.max_tx_bytes, genesis=True)
        if M.encode_t(tx, None) != raw:
            raise Refusal("not_canonical", "re-encoding differs from the input bytes")
        if tx.kind == M.GENESIS_ISSUE:
            raise Refusal("genesis_type_not_allowed", "issuance records are built from the allocation lines")
        txs.append(tx)
    state, block = model.apply_genesis(txs, ceremony)
    raw_block = block.encode(sc)
    bid = block.header.block_id()
    cd = ChainDigest()
    chain = cd.update(state)
    d = M.csd2(state)
    manifest = build_manifest(inp, cfg, ceremony, block, raw_block, bid, d.height_digest, chain)
    return GenesisResult(ceremony, block, raw_block, bid, state, d.height_digest, chain, manifest)


def build_manifest(inp: GenesisInputs, cfg: Config, ceremony: bytes, block: Block, raw: bytes, bid: bytes,
                   height_digest: bytes, chain: bytes) -> Dict:
    """Every input with its SHA-256 and every output hash (genesis.md, Reproducibility)."""
    inputs = {
        "profile": {"chainId": inp.chain_id, "networkName": inp.network_name, "epoch": inp.epoch,
                    "activeValidators": inp.active_validators},
        "ceremonyNonce": inp.nonce.hex(),
        "allocations": sha256_hex(b"".join(a + M.u128(m) for a, m in inp.allocations)),
        "signedTransactions": [sha256_hex(t) for t in inp.signed],
        "files": {name: sha256_hex(b) for name, b in sorted(inp.files.items())},
    }
    h = block.header
    outputs = {
        "ceremonyId": ceremony.hex(), "genesisHash": bid.hex(), "blockLength": len(raw),
        "headerLength": len(h.encode()), "transactions": h.number_of_transactions,
        "payloadLength": h.payload_length, "payloadRoot": h.payload_root.hex(),
        "witnessRoot": h.witness_root.hex(), "economicsHash": h.economics_hash.hex(),
        "csd2HeightDigest1": height_digest.hex(), "csd2ChainDigest1": chain.hex(),
    }
    return {"format": "idref-genesis-manifest/1", "reference": "idref",
            "signatures": "stand-in (structural rebuild)" if inp.standin else "as given",
            "inputs": inputs, "outputs": outputs}


def manifest_text(manifest: Dict) -> str:
    return json.dumps(manifest, indent=2, sort_keys=True) + "\n"


# ---- reading a block back ---------------------------------------------------------------------------------


def parse_block(raw: bytes, cfg: Config) -> Tuple[Header, bytes, List[bytes]]:
    """Header, block witness bytes and the T bytes of a genesis block.  Height 1 carries the
    three-byte witness `00 00 00`; any other witness is `bad_block_witness`."""
    r = Reader(raw)
    hdr = M.decode_header(r.take(M.HEADER_LEN_249))
    wit = r.take(3)
    if wit != M.BLOCK_WITNESS_GENESIS:
        raise Refusal("bad_block_witness")
    # every length first, then the transactions
    lengths = Reader(r.take(4 * hdr.number_of_transactions))
    ts = []
    for _ in range(hdr.number_of_transactions):
        ts.append(r.take(lengths.int(4)))
    if r.left():
        raise Refusal("trailing_bytes")
    return hdr, wit, ts


def verify_block(raw: bytes, inp: GenesisInputs, cfg: Optional[Config] = None,
                 expected_hash: Optional[bytes] = None) -> GenesisResult:
    """Rebuild from the inputs and compare with a block read from bytes.  The first difference is a
    refusal of genesis.md: bad_genesis_header, bad_previous, bad_economics, reserved_field_nonzero,
    bad_block_witness (and `genesis_mismatch` for a body that differs from the rebuild)."""
    cfg = cfg or devnet_config(inp.active_validators)
    cfg.chain_id, cfg.active_validators = inp.chain_id, inp.active_validators
    hdr, _wit, ts = parse_block(raw, cfg)
    ceremony = inp.ceremony()
    if hdr.validator_set_hash != ZERO32 or hdr.max_height_previously_forged or hdr.max_height_prevoted:
        raise Refusal("reserved_field_nonzero")
    if hdr.previous != ceremony:
        raise Refusal("bad_previous")
    if hdr.economics_hash != M.economics_hash(0, [], ZERO32, 0):
        raise Refusal("bad_economics")
    if (hdr.version, hdr.timestamp, hdr.height, hdr.total_fee, hdr.reward, hdr.producer) != (1, 0, 1, 0, 0, ZERO32):
        raise Refusal("bad_genesis_header")
    res = rebuild(inp, cfg)
    if raw != res.raw:
        raise Refusal("genesis_mismatch", "the block differs from the rebuild")
    if expected_hash is not None and res.block_id != expected_hash:
        raise Refusal("genesis_hash_mismatch")
    return res


# ---- the distribution profile (genesis.md, Profiles) ----------------------------------------------------
#
# DRAFT: not approved for a public network.  The pool figures below are the profile's data, written from
# the specification's table; no address, key or name of a real network is here.  This part is written
# from docs/spec/genesis.md and does not read the Rust builder's code.

DRAFT = "DRAFT: not approved for a public network"
ONE_ROOT = 10**18
# key in a distribution file, label, whole ROOT, held by an account, takes bound lines
POOLS_V2 = (
    ("security", "Security and bug bounties", 30_000_000, True, True),
    ("developer", "Developer ecosystem", 20_000_000, True, True),
    ("participation", "Testnet and launch participation", 20_000_000, True, True),
    ("campaigns", "Ecosystem campaigns", 10_000_000, True, False),
    ("reserve", "Long-term reserve", 10_000_000, True, False),
    ("community", "Community and ambassadors", 10_000_000, True, False),
)
# Historical and fixed: the genesis of the public test network was built with these pools.
POOLS_V1 = (
    ("security", "Security and bug bounty", 30_000_000, True, True),
    ("team", "Team", 20_000_000, True, False),
    ("developer", "Developer ecosystem", 15_000_000, True, True),
    ("participation", "Testnet and launch participation", 10_000_000, False, True),
    ("campaigns", "Ecosystem campaigns", 10_000_000, True, False),
    ("reserve", "Long-term reserve", 10_000_000, True, False),
    ("community", "Community and ambassadors", 5_000_000, True, False),
)
DISTRIBUTION_V1 = "heartwood-genesis-distribution/1"
DISTRIBUTION_V2 = "heartwood-genesis-distribution/2"
# the `format` of a distribution file, which names the version of the profile -> the pools of the version,
# and whether the reserve also takes what the participation pool does not issue
PROFILES = {DISTRIBUTION_V1: (POOLS_V1, True), DISTRIBUTION_V2: (POOLS_V2, False)}
DISTRIBUTION_VALIDATORS = 53
CONVERSION = (2, 3)  # threshold, members
DONATION_ACCOUNTS = 2
DEVNET_KEYS_FILE = "vectors/id/genesis-devnet-signatures.json"


def distribution_pools(fmt: Optional[str]) -> Tuple[Tuple[str, str, int, bool, bool], ...]:
    """The pools of the version of the profile that the `format` of a distribution file names."""
    if not isinstance(fmt, str) or fmt not in PROFILES:
        raise Refusal("bad_input", "format: not a version of the distribution file")
    return PROFILES[fmt][0]


def distribution_issuance(accounts: Dict[str, bytes], lines: List[Tuple[str, bytes, int]],
                          fmt: str) -> List[Tuple[bytes, int]]:
    """The issuance lines of a distribution of the version `fmt`: for each pool held by an account the
    pool less the lines charged to it (in version 1 the reserve also takes what the participation pool
    does not issue), then one credit per recipient across pools.  An account whose whole pool is charged
    gets no line."""
    pools = distribution_pools(fmt)
    held = {key for key, _, _, acct, _ in pools if acct}
    if set(accounts) - held:
        raise Refusal("pool_account_unexpected", ", ".join(sorted(set(accounts) - held)))
    if len(set(accounts.values())) != len(accounts):
        raise Refusal("pool_account_duplicate")
    for key in (k for k, *_ in pools if k in held):
        if key not in accounts:
            raise Refusal("pool_account_missing", key)
    charged = {key: 0 for key, *_ in pools}
    allowed = {key for key, _, _, _, takes in pools if takes}
    for pool, _, amount in lines:
        if pool not in allowed:
            raise Refusal("pool_not_chargeable", pool)
        if amount == 0:
            raise Refusal("amount_zero")
        charged[pool] += amount
        if charged[pool] > U128_MAX:
            raise Refusal("amount_overflow", pool)
    whole = {key: w * ONE_ROOT for key, _, w, _, _ in pools}
    unissued = whole["participation"] - charged["participation"] if PROFILES[fmt][1] else 0
    if unissued < 0:
        raise Refusal("pool_overdrawn", "participation")
    out: List[Tuple[bytes, int]] = []
    for key, _, _, acct, _ in pools:
        if not acct:
            continue
        amount = whole[key] + (unissued if key == "reserve" else 0) - charged[key]
        if amount < 0:
            raise Refusal("pool_overdrawn", key)
        if amount > 0:
            out.append((accounts[key], amount))
    sources = set()
    credits: Dict[bytes, int] = {}
    for pool, addr, amount in lines:
        if addr in accounts.values() or (pool, addr) in sources:
            raise Refusal("not_increasing")
        sources.add((pool, addr))
        credits[addr] = credits.get(addr, 0) + amount
        if credits[addr] > U128_MAX:
            raise Refusal("amount_overflow")
    return out + list(credits.items())


def devnet_key_sets(root: Optional[str] = None) -> Tuple[set, set]:
    """Key ids and addresses of the public development seed fixture, from the committed signature
    fixture (this reference has no ML-DSA key derivation)."""
    import os

    base = root or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..")
    with open(os.path.join(base, DEVNET_KEYS_FILE)) as f:
        fix = json.load(f)
    keys = [bytes.fromhex(a["publicKey"]) for a in fix["accounts"]]
    for v in fix["validators"]:
        keys += [bytes.fromhex(v[k]) for k in ("accountKey", "consensusKey", "nodeKey")]
    return {M.key_id(k) for k in keys}, {M.address_of(k) for k in keys}


def _keys_of(tx: Tx) -> List[bytes]:
    keys = [e.key for e in tx.witness if e.key is not None]
    if tx.kind == M.MULTISIG_REGISTER:
        keys += list(tx.body["keys"])
    if tx.kind == M.VALIDATOR_REGISTER:
        keys += [tx.body["consensus_key"], tx.body["node_key"]]
    return keys


def distribution_policy(donations: List[bytes], accounts: Dict[str, bytes], issuance: List[Tuple[bytes, int]],
                        active_validators: int, conversions: List[Tx], names: List[Tx], validators: List[Tx],
                        fixture_keys: Tuple[set, set], exclusion: Optional[Dict] = None) -> None:
    """What the profile requires of the signed inputs beyond the rules of the block."""
    if active_validators != DISTRIBUTION_VALIDATORS:
        raise Refusal("distribution_validators")
    if len(donations) != DONATION_ACCOUNTS:
        raise Refusal("distribution_donations")
    pool_accounts = set(accounts.values())
    if len(set(donations)) != len(donations) or pool_accounts & set(donations):
        raise Refusal("donation_not_distinct")
    if any(addr in donations for addr, _ in issuance):
        raise Refusal("donation_allocated")
    required = pool_accounts | set(donations)
    seen = set()
    for tx in conversions:
        if tx.kind != M.MULTISIG_REGISTER:
            raise Refusal("genesis_order")
        if tx.sender not in required:
            raise Refusal("conversion_extra")
        if tx.sender in seen:
            raise Refusal("conversion_duplicate")
        seen.add(tx.sender)
        if (tx.body["threshold"], len(tx.body["keys"])) != CONVERSION:
            raise Refusal("conversion_threshold")
    if seen != required:
        raise Refusal("conversion_missing")
    # PROVISIONAL (pool-account-registrations): the pool and donation accounts are protocol accounts;
    # none registers a name or a validator.
    if any(tx.sender in required for tx in list(names) + list(validators)):
        raise Refusal("protocol_account_registration")
    banned_ids, banned_addrs = fixture_keys
    alloc = {addr for addr, _ in issuance} | set(donations)
    everything = list(conversions) + list(names) + list(validators)
    if alloc & banned_addrs or any(tx.sender in banned_addrs for tx in everything):
        raise Refusal("devnet_fixture_key")
    for tx in everything:
        for k in _keys_of(tx):
            if M.key_id(k) in banned_ids or M.address_of(k) in banned_addrs:
                raise Refusal("devnet_fixture_key")
    accountish = alloc | {tx.sender for tx in everything}
    for tx in validators:
        for k in (tx.body["consensus_key"], tx.body["node_key"]):
            if M.address_of(k) in accountish:
                raise Refusal("key_equals_account_key")
    if exclusion:
        ids = {bytes.fromhex(x) for x in exclusion.get("keyIds", [])}
        addrs = {bytes.fromhex(x) for x in exclusion.get("addresses", [])}
        if alloc & addrs or any(tx.sender in addrs for tx in everything):
            raise Refusal("excluded_key")
        for tx in everything:
            for k in _keys_of(tx):
                if M.key_id(k) in ids or M.address_of(k) in addrs:
                    raise Refusal("excluded_key")


# The milestone keys of height 1 that the rules model reads, and the Config field each one sets.
_ENTRY_FIELDS = {
    "activeValidators": "active_validators", "blockTime": "block_time", "block.maxTransactions": "max_transactions",
    "block.maxPayload": "max_payload", "block.maxTransactionBytes": "max_tx_bytes",
    "reward.secondary": "reward_secondary", "feeBasisPoints": "fee_basis_points",
    "burn.minimumAmount": "burn_minimum", "voteWeight.supplyThresholdBasisPoints": "supply_threshold_bp",
    "multisig.maxKeys": "multisig_max_keys", "dynamicFees.minFee": "min_fee",
    "dynamicFees.witnessAllowance": "witness_allowance", "validator.revokeDelay": "revoke_delay",
}
_ADDON_NAMES = {  # the surcharge key of an operation in milestones.json (config.md) -> its (type group, type)
    M.TRANSFER: "transfer", M.SECOND_KEY_REGISTER: "secondKeyRegister", M.KEY_ROTATE: "keyRotate",
    M.MULTISIG_REGISTER: "multiSignature", M.VOTE: "vote", M.VALIDATOR_UPDATE: "validatorUpdate",
    M.VALIDATOR_REGISTER: "validatorRegistration", M.NAME_REGISTER: "nameRegister",
    M.NAME_CLAIM: "nameClaim", M.SHARE_DECLARE: "shareDeclare",
}
_VOTE_FIELDS = {"minEntries": "vote_min_entries", "maxEntries": "vote_max_entries",
                "maxBasisPointsPerValidator": "vote_max_bp", "maxContentBytes": "vote_max_content"}


def config_from_entry(chain_id: int, entry: Dict) -> Config:
    """The rules model's Config for the milestone entry at height 1 (the whole entry, not three of its
    values).  The entry must set every key a genesis needs (`C.REQUIRED_AT_START`); the first one it
    leaves out, in the order of that table, is `missing_key`.  What the model does not carry is refused
    rather than ignored, so a rebuild never differs silently: a names list other than version 1
    (`unknown_version`) and any switch of the asset release (`bad_input`)."""
    for key in C.REQUIRED_AT_START:
        if key not in entry:
            raise Refusal("missing_key", key)
    version = entry["names.listVersion"]
    if version != 1:
        # A version in the key's range that the reference holds no list for is `unknown_version`
        # (PROVISIONAL name-list-version); a value outside the range is not a version at all.
        in_range = isinstance(version, int) and not isinstance(version, bool) and 1 <= version <= 65535
        raise Refusal("unknown_version" if in_range else "bad_input",
                      "names.listVersion: the reference reads version 1")
    if any(entry.get(key) is True for key in C.FEATURE_KEYS):
        raise Refusal("bad_input", "the reference does not model the asset release")
    values: Dict = {"chain_id": chain_id, "banned_roots": tuple(BANNED.load_list())}
    for key, field_name in _ENTRY_FIELDS.items():
        if key in entry:
            values[field_name] = entry[key]
    for key, field_name in (("finality.roundsBySlot", "rounds_by_slot"), ("finality.fieldsFrom", "fields_from"),
                            ("finality.rulesFrom", "rules_from")):
        if entry.get(key) is True:
            values[field_name] = True
    for key, field_name in (("finality.stallAlertRounds", "stall_alert_rounds"),
                            ("finality.stallPauseRounds", "stall_pause_rounds"),
                            ("finality.electionCheckRounds", "election_check_rounds")):
        if key in entry:
            values[field_name] = entry[key]
    if "reward.tiers" in entry:
        values["reward_tiers"] = tuple(entry["reward.tiers"])
    if "donations" in entry:
        values["donations"] = [(bytes.fromhex(a) if isinstance(a, str) else a, bp) for a, bp in entry["donations"]]
    for key, field_name in _VOTE_FIELDS.items():
        if key in entry.get("vote", {}):
            values[field_name] = entry["vote"][key]
    if "dynamicFees.addonBytes" in entry:
        names = {name: kind for kind, name in _ADDON_NAMES.items()}
        addon = dict(M.DEFAULT_ADDON_BYTES)
        addon.update({names[name]: size for name, size in entry["dynamicFees.addonBytes"].items() if name in names})
        values["addon_bytes"] = addon
    return Config(**values)


def rebuild_distribution(bundle: Dict, fixture_keys: Optional[Tuple[set, set]] = None) -> GenesisResult:
    """Rebuild the distribution genesis of a bundle (the inputs the Rust builder reads: the `format` of the
    distribution file, the chain with its address prefix, the nonce, the donations, the pool accounts, the
    lines and the signed transactions as hex).

    Version 1 is refused for mainnet, by its chain id or its address prefix.  `genesis assemble` refuses it
    for every new genesis; this function rebuilds a published one and has no such rule.

    A bundle may carry `"config"`: either {"milestone": the entry at height 1 as `parse_milestones`
    returns it, donations as [address hex, basis points]}, read whole by `config_from_entry`, or the
    short form {"activeValidators", "revokeDelay", "donations": [[address hex, basis points], ...]};
    without it the profile's own values are used (53 validators, a revoke delay of twice that, two
    donation accounts at 500 basis points)."""
    chain_id, name, epoch = int(bundle["chainId"]), bundle["networkName"], int(bundle["epoch"])
    nonce = bytes.fromhex(bundle["nonce"])
    donations = sorted(bytes.fromhex(x) for x in bundle["donations"])
    accounts = {k: bytes.fromhex(v) for k, v in bundle["pools"].items()}
    lines = [(ln["pool"], bytes.fromhex(ln["recipient"]), parse_amount_text(ln["amount"])) for ln in bundle["lines"]]
    issuance = distribution_issuance(accounts, lines, bundle["format"])
    mainnet_id, mainnet_hrp = A.NETWORKS["mainnet"]
    if bundle["format"] == DISTRIBUTION_V1 and (chain_id == mainnet_id or bundle["hrp"] == mainnet_hrp):
        raise Refusal("distribution_profile", "version 1 is no distribution of mainnet")
    given = bundle.get("config")
    if given and "milestone" in given:
        cfg = config_from_entry(chain_id, given["milestone"])
    elif given:
        seats = int(given["activeValidators"])
        cfg = Config(chain_id=chain_id, active_validators=seats,
                     revoke_delay=int(given.get("revokeDelay", 2 * seats)),
                     donations=[(bytes.fromhex(a), int(bp)) for a, bp in given["donations"]])
    else:
        cfg = Config(chain_id=chain_id, active_validators=DISTRIBUTION_VALIDATORS,
                     revoke_delay=2 * DISTRIBUTION_VALIDATORS, donations=[(d, 500) for d in donations])
    groups = {k: [M.decode_t(bytes.fromhex(h), max_tx_bytes=cfg.max_tx_bytes, genesis=True)
                  for h in bundle[k]] for k in ("conversions", "names", "validators")}
    distribution_policy(donations, accounts, issuance, cfg.active_validators, groups["conversions"], groups["names"],
                        groups["validators"], fixture_keys or devnet_key_sets(), bundle.get("exclusion"))
    signed = [M.encode_t(t, None) for k in ("conversions", "names", "validators")
              for t in sorted(groups[k], key=lambda t: t.sender)]
    inp = GenesisInputs(chain_id, name, epoch, nonce, cfg.active_validators, issuance, signed, {}, False)
    return rebuild(inp, cfg)


# ---- the published inputs directory (PROVISIONAL: the layout is the ceremony commands', not consensus) ---
#
# `genesis assemble` and `genesis verify` read network.json, milestones.json, ceremony.json,
# distribution.json, optionally exclusion.json, and the request files under requests/.  This reader takes
# the same files and so lets anyone rebuild from the published inputs alone.

EXCLUSION_FILE_FORMAT = "heartwood-genesis-exclusion/1"
CEREMONY_FILE_FORMAT = "heartwood-genesis-ceremony/1"
REQUEST_FILE_FORMAT = "heartwood-genesis-request/1"
REQUEST_GROUPS = {"conversion": "conversions", "name": "names", "validator": "validators"}


def _unique_names(pairs) -> Dict:
    """One object of a ceremony file: a name given twice is refused, where a JSON parser keeps the last."""
    names = set()
    for name, _ in pairs:
        if name in names:
            raise Refusal("bad_input", "the name %r is given twice in one object" % name)
        names.add(name)
    return dict(pairs)


def _read_json(path: str, fmt: Optional[str] = None) -> Dict:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f, object_pairs_hook=_unique_names)
    if not isinstance(doc, dict) or (fmt is not None and doc.get("format") != fmt):
        raise Refusal("bad_input", "%s: not a %s" % (os.path.basename(path), fmt + " file" if fmt else "JSON object"))
    return doc


def _address_input(text, hrp: str) -> bytes:
    """An address as 64 hexadecimal digits or as the network's address text."""
    if not isinstance(text, str):
        raise Refusal("bad_input", "an address is text")
    if len(text) == 64 and all(c in "0123456789abcdefABCDEF" for c in text):
        return bytes.fromhex(text)
    try:
        return A.parse_address_text(text, hrp)
    except A.AddressError as exc:
        raise Refusal("bad_input", "an address of the network: %s" % exc.args[0]) from None


def bundle_from_dir(path: str) -> Dict:
    """The bundle `rebuild_distribution` reads, from an inputs directory of the ceremony commands."""
    def read_text(name: str) -> str:
        with open(os.path.join(path, name), encoding="utf-8") as f:
            return f.read()

    network = C.parse_network(read_text("network.json"))
    hrp = network["hrp"]
    epoch = C.epoch_seconds(network["epoch"])
    entry = C.parse_milestones(read_text("milestones.json"), hrp)[0]  # the values in force at height 1
    ceremony = _read_json(os.path.join(path, "ceremony.json"), CEREMONY_FILE_FORMAT)
    nonce = bytes.fromhex(ceremony["ceremonyNonce"])
    stated = bytes.fromhex(ceremony["ceremonyId"])
    if (ceremony["chainId"], ceremony["networkName"], ceremony["epoch"]) != (network["chainId"], network["name"], epoch):
        raise Refusal("bad_input", "ceremony.json is not the ceremony of network.json")
    if M.ceremony_id(network["chainId"], network["name"], epoch, nonce) != stated:
        raise Refusal("bad_input", "ceremonyId is not the id of the other members")
    milestone = {k: v for k, v in entry.items() if k != "donations"}
    milestone["donations"] = [[a.hex(), bp] for a, bp in entry.get("donations", [])]
    config = {"milestone": milestone, "donations": milestone["donations"]}
    distribution = _read_json(os.path.join(path, "distribution.json"))
    pools = {pool for pool, *_ in distribution_pools(distribution.get("format"))}
    for key in list(distribution["pools"]) + [ln["pool"] for ln in distribution["lines"]]:
        if key not in pools:
            # A key that names no pool of the file's version: the file does not describe what it says
            # (PROVISIONAL pool-key-unknown).  `participation` is a pool of version 1, and an account for it
            # stays `pool_account_unexpected`.
            raise Refusal("bad_input", "%s: not a pool" % key)
    bundle: Dict = {
        "format": distribution["format"],
        "chainId": network["chainId"], "hrp": hrp, "networkName": network["name"], "epoch": epoch,
        "nonce": nonce.hex(), "donations": [a for a, _ in config["donations"]],
        "pools": {k: _address_input(v, hrp).hex() for k, v in distribution["pools"].items()},
        "lines": [{"pool": ln["pool"], "recipient": _address_input(ln["recipient"], hrp).hex(),
                   "amount": ln["amount"]} for ln in distribution["lines"]],
        "conversions": [], "names": [], "validators": [], "config": config,
    }
    if os.path.exists(os.path.join(path, "exclusion.json")):
        listed = _read_json(os.path.join(path, "exclusion.json"), EXCLUSION_FILE_FORMAT)
        bundle["exclusion"] = {"keyIds": list(listed["keyIds"]),
                               "addresses": [_address_input(a, hrp).hex() for a in listed["addresses"]]}
    requests = os.path.join(path, "requests")
    for name in sorted(os.listdir(requests)):
        if name.startswith("."):
            continue
        request = _read_json(os.path.join(requests, name), REQUEST_FILE_FORMAT)
        if request["kind"] not in REQUEST_GROUPS:
            raise Refusal("bad_input", "%s: kind" % name)
        if bytes.fromhex(request["ceremonyId"]) != stated:
            raise Refusal("wrong_ceremony", name)
        bundle[REQUEST_GROUPS[request["kind"]]].append(request["transaction"])
    return bundle


def _answer(bundle: Dict) -> int:
    try:
        res = rebuild_distribution(bundle)
    except (Refusal, ConfigRefusal) as e:
        print(json.dumps({"refusal": e.code}))
        return 1  # the answer is printed either way; the status says whether the bundle built
    print(json.dumps({"genesisHash": res.block_id.hex(), "ceremonyId": res.ceremony_id.hex(),
                      "block": res.raw.hex(), "transactions": res.block.header.number_of_transactions,
                      "payloadRoot": res.block.header.payload_root.hex(),
                      "witnessRoot": res.block.header.witness_root.hex(), "status": DRAFT}))
    return 0


def main(argv=None) -> int:
    import sys

    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "standin":
        n = int(argv[1]) if len(argv) > 1 else 53
        nonce = bytes(range(32))
        ceremony = M.ceremony_id(DEV_CHAIN_ID, DEV_NETWORK_NAME, 1767225600, nonce)
        fix = standin_fixture(ceremony, n)
        res = rebuild(inputs_from_fixture(fix, nonce, validators=n))
        print(manifest_text(res.manifest), end="")
        return 0
    if argv and argv[0] == "distribution" and len(argv) > 1:
        with open(argv[1]) as f:
            return _answer(json.load(f))
    if argv and argv[0] == "distribution-dir" and len(argv) > 1:
        try:
            bundle = bundle_from_dir(argv[1])
        except (Refusal, ConfigRefusal) as e:
            print(json.dumps({"refusal": e.code}))
            return 1
        return _answer(bundle)
    print("usage: genesis.py standin [validators] | distribution BUNDLE.json | distribution-dir INPUTS_DIR")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
