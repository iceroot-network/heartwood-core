"""Test-oracle check of the wallet derivation.  Standard library only.

Heartwood itself has no derivation and reads 32-byte seeds only.  This module exists so that the
SDK's derivation vectors (W0 to W2 of the post-quantum architecture document, section 12.4) and the
public development seed fixture can be recomputed outside both implementations:

    seed64   = PBKDF2-HMAC-SHA512(NFKD(mnemonic), "mnemonic" || NFKD(passphrase), 2048, 64)
    I        = HMAC-SHA512(key = "ML-DSA-65 seed", data = seed64)           k_m = I[0:32], c_m = I[32:64]
    child i  : I = HMAC-SHA512(key = c_par, data = 0x00 || k_par || ser32(i)), i >= 2^31 only
    xi       = k_leaf  (32 bytes: the seed of an ML-DSA-65 key)

ML-DSA key generation is out of reach of Python here, so the output of this module is the 32-byte
seed xi of each key; the public key, the address and the key id of a seed come from the fixture
files that the signer tool writes.  The addresses printed in the architecture document are the
earlier Keccak-based design's and are not checked.

A BIP-39 mnemonic checksum needs the English word list, which is not part of the standard library;
this module therefore counts words and applies the derivation to the phrase text, and does not
validate the checksum word.  The derivation is defined on the text of the phrase.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import unicodedata
from typing import Dict, List, Tuple

from .model import Refusal

MASTER_KEY = b"ML-DSA-65 seed"
HARDENED = 2**31
COIN_TYPE_TEST = 1  # SLIP-44 "Testnet (all coins)", used until a coin type is registered
MIN_WORDS = 18  # a phrase under 18 words (192 bits) is refused by the SDK

# ---- the vectors W0 to W2 (qdpos-pq-architecture.md, section 12.4) ---------------------------------

W0_MNEMONIC = " ".join(["abandon"] * 23 + ["art"])  # entropy of 32 zero bytes, empty passphrase
W0_SEED = ("408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf70"
           "5489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840")
W0_MASTER_K = "c0986540a85591a12b8ce6de0d311e77073e46e61cba8ac9a48729ad057a29ec"
W0_MASTER_C = "49187058c544aab3ac0aafb5d7d0627a13074c47237bc0684699f618dd556fa3"
W1_PATH = "m/44'/1'/0'/0'/0'"
W1_XI = "56e7e31d79d82ab9109f066c554eebe031b02ff11ed3f5cef42622c2ccd08e29"
W2_PATH = "m/44'/1'/0'/0'/1'"
W2_XI = "4512f6bbb5433afe3a56628ac749effed73bc097fdd8058f1b648054e4a386bb"


def _nfkd(s: str) -> str:
    return unicodedata.normalize("NFKD", s)


def word_count_ok(mnemonic: str) -> bool:
    """18, 21 or 24 words: 12 and 15 words carry too little entropy for ML-DSA-65."""
    n = len(mnemonic.split())
    return n in (18, 21, 24)


def bip39_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """BIP-39 seed: PBKDF2-HMAC-SHA512, 2048 iterations, 64 bytes."""
    if not word_count_ok(mnemonic):
        raise Refusal("mnemonic_too_short", f"{len(mnemonic.split())} words")
    return hashlib.pbkdf2_hmac(
        "sha512", _nfkd(mnemonic).encode("utf-8"), ("mnemonic" + _nfkd(passphrase)).encode("utf-8"), 2048, 64
    )


def master(seed64: bytes, key: bytes = MASTER_KEY) -> Tuple[bytes, bytes]:
    i = hmac.new(key, seed64, hashlib.sha512).digest()
    return i[:32], i[32:]


def child(k: bytes, c: bytes, index: int) -> Tuple[bytes, bytes]:
    """The hardened step.  A non-hardened index is refused."""
    if index < HARDENED:
        raise Refusal("non_hardened_index", str(index))
    i = hmac.new(c, b"\x00" + k + index.to_bytes(4, "big"), hashlib.sha512).digest()
    return i[:32], i[32:]


def parse_path(path: str) -> List[int]:
    """`m/44'/1'/0'/0'/0'` -> hardened indices.  Every step must end with ' (or h)."""
    parts = path.split("/")
    if parts[0] != "m" or len(parts) < 2:
        raise Refusal("bad_path", path)
    out = []
    for p in parts[1:]:
        if not p or p[-1] not in ("'", "h"):
            raise Refusal("non_hardened_index", p)
        n = p[:-1]
        if not n.isdigit() or int(n) >= HARDENED:
            raise Refusal("bad_path", p)
        out.append(int(n) + HARDENED)
    return out


def derive(seed64: bytes, path: str, key: bytes = MASTER_KEY) -> Tuple[bytes, bytes]:
    """(k, c) at the end of the path."""
    k, c = master(seed64, key)
    for i in parse_path(path):
        k, c = child(k, c, i)
    return k, c


def xi_at(seed64: bytes, path: str) -> bytes:
    """The ML-DSA-65 seed at a path: the key part of the leaf."""
    return derive(seed64, path)[0]


def check_w_vectors() -> List[Tuple[str, str, str, bool]]:
    """Recompute W0 to W2.  Returns (name, expected, computed, ok) rows."""
    seed = bip39_seed(W0_MNEMONIC)
    k, c = master(seed)
    rows = [
        ("W0 BIP39 seed", W0_SEED, seed.hex()),
        ("W0 master k", W0_MASTER_K, k.hex()),
        ("W0 master c", W0_MASTER_C, c.hex()),
        ("W1 xi " + W1_PATH, W1_XI, xi_at(seed, W1_PATH).hex()),
        ("W2 xi " + W2_PATH, W2_XI, xi_at(seed, W2_PATH).hex()),
    ]
    return [(n, e, g, e == g) for n, e, g in rows]


# ---- the public development seed fixture -----------------------------------------------------------------
#
# docs/spec does not give the public development phrase, the path of each key or the layout of the
# fixture file.  Provisional layout, flagged as such in every output:
#
#   allocation account i      m/44'/1'/0'/0'/i'            i = 0, 1, 2
#   validator i, account key  m/44'/1'/0'/0'/(3 + i)'
#   validator i, consensus    m/44'/1'/1002'/i'            "(1000 + role)'" with role 2
#   validator i, node         m/44'/1'/1003'/i'            role 3
#
# The two validator branches are the design notes' hardened branch "m/44'/1'/(1000 + role)'/index'" taken
# literally (four levels).  The fixture holds seeds; public keys and signatures come from the signer.

FIXTURE_FORMAT = "idref-devnet-seeds/1"
FIXTURE_STATUS = "layout and paths are those of the generator and are not consensus"
ALLOCATION_LABELS = ("team-placeholder-1", "genesis-1", "genesis-2")


def validator_name(i: int) -> str:
    """validatoraa .. validatorca (genesis.md, Profiles)."""
    return "validator" + chr(97 + i // 26) + chr(97 + i % 26)


def account_path(index: int) -> str:
    return f"m/44'/{COIN_TYPE_TEST}'/0'/0'/{index}'"


def validator_path(role: int, index: int) -> str:
    return f"m/44'/{COIN_TYPE_TEST}'/{1000 + role}'/{index}'"


def devnet_fixture(phrase: str, validators: int = 53, passphrase: str = "") -> Dict:
    """Recompute the seed fixture from a phrase."""
    seed = bip39_seed(phrase, passphrase)
    accounts = [
        {"index": i, "label": ALLOCATION_LABELS[i], "path": account_path(i), "seed": xi_at(seed, account_path(i)).hex()}
        for i in range(len(ALLOCATION_LABELS))
    ]
    vals = []
    for i in range(validators):
        vals.append({
            "index": i,
            "name": validator_name(i),
            "accountPath": account_path(len(ALLOCATION_LABELS) + i),
            "account": xi_at(seed, account_path(len(ALLOCATION_LABELS) + i)).hex(),
            "consensusPath": validator_path(2, i),
            "consensus": xi_at(seed, validator_path(2, i)).hex(),
            "nodePath": validator_path(3, i),
            "node": xi_at(seed, validator_path(3, i)).hex(),
        })
    return {"format": FIXTURE_FORMAT, "status": FIXTURE_STATUS, "coinType": COIN_TYPE_TEST,
            "accounts": accounts, "validators": vals}


def fixture_json(fixture: Dict) -> str:
    """Canonical text of a fixture: sorted keys, two-space indent, one trailing newline."""
    return json.dumps(fixture, indent=2, sort_keys=True) + "\n"


def compare_fixture(computed: Dict, published: Dict) -> List[str]:
    """Differences between a recomputed fixture and a published one (empty: identical)."""
    diffs = []
    if computed.get("coinType") != published.get("coinType"):
        diffs.append("coinType")
    for group in ("accounts", "validators"):
        a, b = computed.get(group, []), published.get(group, [])
        if len(a) != len(b):
            diffs.append(f"{group}: {len(a)} computed, {len(b)} published")
        for x, y in zip(a, b):
            for key in x:
                if key in y and x[key] != y[key]:
                    diffs.append(f"{group}[{x['index']}].{key}")
    return diffs


def all_seeds_distinct(fixture: Dict) -> bool:
    """Every seed of the fixture is different (a validator key never equals an account key)."""
    seeds = [a["seed"] for a in fixture["accounts"]]
    for v in fixture["validators"]:
        seeds += [v["account"], v["consensus"], v["node"]]
    return len(set(seeds)) == len(seeds)


def main(argv=None) -> int:
    import sys

    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] == "vectors":
        bad = 0
        for name, exp, got, ok in check_w_vectors():
            print(("ok   " if ok else "FAIL ") + name)
            bad += not ok
        return 1 if bad else 0
    if argv[0] == "fixture" and len(argv) >= 2:
        print(fixture_json(devnet_fixture(argv[1])), end="")
        return 0
    print("usage: derive.py vectors | fixture '<phrase>'")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
