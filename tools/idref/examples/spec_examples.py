#!/usr/bin/env python3
"""Worked examples of docs/spec/README.md, primitives.md, transactions.md and config.md.

Standard library only (hashlib). Every value is computed here from the rules written in the
specification, with no use of any other implementation, so the examples can be read as a first
calculation and checked by hand.

Commands:

    spec_examples.py print [NAME ...]    print the example blocks (all, or the named ones)
    spec_examples.py check FILE ...      compare the fenced `example NAME` blocks of the given
                                         markdown files with the computed blocks; a block the
                                         tool does not know, or one that differs, fails
                                         It covers README.md, primitives.md, transactions.md and
                                         config.md only: the blocks of the other files are checked
                                         by tests/test_enc.py, tests/test_model.py and
                                         tests/test_docs.py, and `check` on any other file reports
                                         them as unknown
    spec_examples.py anchors             check the pieces against published or external values
                                         (BIP-350 strings) and print shell commands that
                                         recompute the shortest hashes with sha256sum

The example keys are not signing keys. A public key here is 1,952 bytes taken from a SHA-256
stream (see `example_key`); it has the exact shape of an ML-DSA-65 public key and passes every
structural check, but nobody holds a secret key for it. The examples need only hashes of keys,
so no signature is made or shown anywhere in this file.
"""

import hashlib
import json
import re
import sys

# ----------------------------------------------------------------------------------------------
# Primitives of the specification
# ----------------------------------------------------------------------------------------------

KEY_LEN = 1952
SIG_LEN = 3309
SCHEME = 2
U128_MAX = 2**128 - 1


def sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def u8(n: int) -> bytes:
    return n.to_bytes(1, "little")


def u16(n: int) -> bytes:
    return n.to_bytes(2, "little")


def u32(n: int) -> bytes:
    return n.to_bytes(4, "little")


def u64(n: int) -> bytes:
    return n.to_bytes(8, "little")


def u128(n: int) -> bytes:
    return n.to_bytes(16, "little")


def TH(tag: str, data: bytes) -> bytes:
    """Tagged hash: SHA-256( u8(len(tag)) || tag || data ), the tag ASCII and at most 64 bytes."""
    raw = tag.encode("ascii")
    assert 0 < len(raw) <= 64
    return sha(u8(len(raw)) + raw + data)


def SM(tag: str, chain_id: int, context: bytes, digest: bytes) -> bytes:
    """Signing message: u8(len(tag)) || tag || u64 chain_id || [32] context || [32] digest."""
    raw = tag.encode("ascii")
    assert 0 < len(raw) <= 64 and len(context) == 32 and len(digest) == 32
    return u8(len(raw)) + raw + u64(chain_id) + context + digest


HASH_TAGS = [
    "heartwood/address/v1",
    "heartwood/key-id/v1",
    "heartwood/node-id/v1",
    "heartwood/tx-id/v1",
    "heartwood/witness-leaf/v1",
    "heartwood/merkle/leaf/v1",
    "heartwood/merkle/node/v1",
    "heartwood/block-id/v1",
    "heartwood/economics/v1",
    "heartwood/pop-body/v1",
    "heartwood/name-transfer/v1",
    "heartwood/attestation/v1",
    "heartwood/genesis-ceremony/v1",
    "heartwood/csd2/section/v1",
    "heartwood/csd2/height/v1",
    "heartwood/csd2/chain/v1",
    "heartwood/validator-set/v1",
    "heartwood/finality-tally/v1",
    "heartwood/finality-rules/v1",
    "heartwood/evidence/v1",
    "heartwood/recovery/v1",
    "heartwood/milestone-entry",
]
SIGNING_TAGS = [
    "heartwood/sign/tx/v1",
    "heartwood/sign/block/v1",
    "heartwood/sign/pop/v1",
    "heartwood/sign/message/v1",
    "heartwood/sign/attestation/v1",
    "heartwood/sign/name-transfer/v1",
]

# ----------------------------------------------------------------------------------------------
# Example keys, addresses, ids
# ----------------------------------------------------------------------------------------------


def stream(seed: bytes, n: int) -> bytes:
    """The first n bytes of SHA-256(seed || u32(0)) || SHA-256(seed || u32(1)) || ..."""
    out = b""
    counter = 0
    while len(out) < n:
        out += sha(seed + u32(counter))
        counter += 1
    return out[:n]


def example_key(label: str) -> bytes:
    return stream(("spec-example/key/" + label).encode("ascii"), KEY_LEN)


def address(key: bytes, scheme: int = SCHEME) -> bytes:
    return TH("heartwood/address/v1", u8(scheme) + key)


def key_id(key: bytes, scheme: int = SCHEME) -> bytes:
    return TH("heartwood/key-id/v1", u8(scheme) + key)


def node_id(key: bytes, scheme: int = SCHEME) -> bytes:
    return TH("heartwood/node-id/v1", u8(scheme) + key)


# ----------------------------------------------------------------------------------------------
# Bech32m (BIP-350), written from the BIP's definition
# ----------------------------------------------------------------------------------------------

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32M_CONST = 0x2BC830A3
_GEN = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]


def _polymod(values) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _GEN[i]
    return chk


def _hrp_expand(hrp: str):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _checksum(hrp: str, data) -> list:
    mod = _polymod(_hrp_expand(hrp) + list(data) + [0] * 6) ^ BECH32M_CONST
    return [(mod >> (5 * (5 - i))) & 31 for i in range(6)]


def bech32m_encode(hrp: str, data) -> str:
    data = list(data)
    return hrp + "1" + "".join(CHARSET[d] for d in data + _checksum(hrp, data))


def bits_8_to_5(raw: bytes) -> list:
    acc = 0
    nbits = 0
    out = []
    for b in raw:
        acc = (acc << 8) | b
        nbits += 8
        while nbits >= 5:
            nbits -= 5
            out.append((acc >> nbits) & 31)
    if nbits:
        out.append((acc << (5 - nbits)) & 31)
    return out


def address_text(addr: bytes, hrp: str) -> str:
    assert len(addr) == 32
    return bech32m_encode(hrp, bits_8_to_5(addr))


def address_parse(text: str, expect_hrp: str):
    """Returns ('ok', 32 bytes) or ('refused', code), in the order of the specification."""
    has_upper = any("A" <= c <= "Z" for c in text)
    has_lower = any("a" <= c <= "z" for c in text)
    if has_upper and has_lower:
        return ("refused", "mixed_case")
    if any(ord(c) < 33 or ord(c) > 126 for c in text):
        return ("refused", "bad_format")
    text = text.lower()
    sep = text.rfind("1")
    if sep < 1 or len(text) - sep - 1 < 6 or len(text) > 90:
        return ("refused", "bad_format")
    hrp, rest = text[:sep], text[sep + 1 :]
    if any(c not in CHARSET for c in rest):
        return ("refused", "bad_format")
    data = [CHARSET.index(c) for c in rest]
    if _polymod(_hrp_expand(hrp) + data) != BECH32M_CONST:
        return ("refused", "bad_checksum")
    payload = data[:-6]
    if hrp in ("ice", "tice") and hrp != expect_hrp:
        return ("refused", "wrong_network")
    if hrp != expect_hrp:
        return ("refused", "bad_format")
    if len(payload) != 52:
        return ("refused", "bad_length")
    if payload[-1] & 0x0F:
        return ("refused", "bad_padding")
    acc = 0
    nbits = 0
    out = bytearray()
    for v in payload:
        acc = (acc << 5) | v
        nbits += 5
        while nbits >= 8:
            nbits -= 8
            out.append((acc >> nbits) & 255)
    return ("ok", bytes(out))


def bech32m_valid_generic(text: str) -> bool:
    """The generic BIP-350 string check (used for the anchors only)."""
    if any(ord(c) < 33 or ord(c) > 126 for c in text):
        return False
    if text.lower() != text and text.upper() != text:
        return False
    text = text.lower()
    sep = text.rfind("1")
    if sep < 1 or sep + 7 > len(text) or len(text) > 90:
        return False
    hrp, rest = text[:sep], text[sep + 1 :]
    if any(c not in CHARSET for c in rest):
        return False
    return _polymod(_hrp_expand(hrp) + [CHARSET.index(c) for c in rest]) == BECH32M_CONST


# ----------------------------------------------------------------------------------------------
# Amount text, names
# ----------------------------------------------------------------------------------------------


def amount_text(text: str):
    if text == "":
        return "bad_amount_text"
    if not all("0" <= c <= "9" for c in text) or not text.isascii():
        return "bad_amount_text"
    if text[0] == "0" and text != "0":
        return "bad_amount_text"
    limit = str(U128_MAX)
    if len(text) > len(limit) or (len(text) == len(limit) and text > limit):
        return "amount_overflow"
    return "accepted"


def name_check(name: str):
    ok = 1 <= len(name) <= 20 and all("a" <= c <= "z" for c in name) and name.isascii()
    return "accepted" if ok else "bad_name"


# ----------------------------------------------------------------------------------------------
# Network parameters of the examples
# ----------------------------------------------------------------------------------------------

CHAIN_ID = 27668
GENESIS_HASH = sha(b"spec-example/genesis-hash")  # a stand-in for a real genesis hash
ROOT = bytes(32)
FORMAT = 1
GROUP_TRANSFER, TYPE_TRANSFER = 1, 6
GROUP_REGISTER, TYPE_REGISTER = 1, 2
GROUP_NAME, TYPE_NAME_CLAIM = 4, 1

MIN_FEE = 31_250_000_000_000  # base units per fee unit
ALLOWANCE = 3000  # bytes per ML-DSA-65 signature
ADDON = {"transfer": 85, "validator_register": 8_000_000, "name_claim": 4_000_000}
FEE_BP = 9000


def ceremony_id(chain_id: int, network: str, epoch: int, nonce: bytes) -> bytes:
    raw = network.encode("ascii")
    assert len(nonce) == 32 and len(raw) <= 255
    return TH("heartwood/genesis-ceremony/v1", u64(chain_id) + u8(len(raw)) + raw + u32(epoch) + nonce)


def fee_units(length_t: int, signatures: int, addon: int) -> int:
    reduced = max(length_t - ALLOWANCE * signatures, 0)
    return addon + (reduced + 1) // 2


def burned(fee: int) -> int:
    return fee * FEE_BP // 10_000


def witness_len(entries: int, key_carried: bool) -> int:
    return 1 + entries * (1 + 1 + 2 + 2 + SIG_LEN) + (KEY_LEN if key_carried else 0)


def unsigned_transfer(sender: bytes, nonce: int, fee: int, recipients, memo: bytes = b"") -> bytes:
    body = ROOT + u16(len(recipients)) + b"".join(u128(a) + r for a, r in recipients)
    return (
        u8(FORMAT)
        + u32(GROUP_TRANSFER)
        + u16(TYPE_TRANSFER)
        + u64(nonce)
        + sender
        + u128(fee)
        + u8(len(memo))
        + memo
        + body
    )


def pop_body(role: int, account: bytes, nonce: int, key: bytes, scheme: int = SCHEME) -> bytes:
    return u8(role) + account + u64(nonce) + u8(scheme) + key


def name_transfer_digest(name: str, holder: bytes, recipient: bytes, holder_nonce: int, expiry: int) -> bytes:
    raw = name.encode("ascii")
    return TH("heartwood/name-transfer/v1", u8(len(raw)) + raw + holder + recipient + u64(holder_nonce) + u32(expiry))


# ----------------------------------------------------------------------------------------------
# The example blocks
# ----------------------------------------------------------------------------------------------


def hx(b: bytes) -> str:
    return b.hex()


def root_text(units: int) -> str:
    """Base units as a decimal ROOT amount without trailing zeros."""
    whole, frac = divmod(units, 10**18)
    if frac == 0:
        return str(whole)
    return f"{whole}.{str(frac).rjust(18, '0').rstrip('0')}"


def blocks() -> dict:
    B = {}

    # ---- README ----
    B["tagged_hash"] = [
        ("tag", "heartwood/merkle/leaf/v1"),
        ("data", "(empty)"),
        ("result", hx(TH("heartwood/merkle/leaf/v1", b""))),
        ("tag_2", "heartwood/tx-id/v1"),
        ("data_2", "00"),
        ("result_2", hx(TH("heartwood/tx-id/v1", b"\x00"))),
    ]
    B["tag_lengths"] = [(t, str(len(t))) for t in HASH_TAGS + SIGNING_TAGS]
    B["signing_message_lengths"] = [
        (t, f"tag {len(t)} message {1 + len(t) + 8 + 32 + 32}") for t in SIGNING_TAGS
    ]
    nonce = bytes(range(32))
    cid = ceremony_id(CHAIN_ID, "iceroot-devnet", 1767225600, nonce)
    B["ceremony_id"] = [
        ("chain_id", str(CHAIN_ID)),
        ("network_name", "iceroot-devnet"),
        ("epoch", "1767225600"),
        ("nonce", hx(nonce)),
        ("preimage_length", str(8 + 1 + 14 + 4 + 32)),
        ("hash_input_length", str(1 + len("heartwood/genesis-ceremony/v1") + 8 + 1 + 14 + 4 + 32)),
        ("ceremony_id", hx(cid)),
    ]
    B["genesis_context"] = [
        ("genesis_hash_standin", hx(GENESIS_HASH)),
        ("standin_rule", "SHA-256 of the ASCII text spec-example/genesis-hash"),
    ]
    B["chain_ids"] = [
        ("mainnet", "7668 = " + hx(u64(7668))),
        ("public_test", "17668 = " + hx(u64(17668))),
        ("development", "27668 = " + hx(u64(27668))),
    ]

    # ---- primitives ----
    alice = example_key("alice")
    bob = example_key("bob")
    B["example_key"] = [
        ("label", "alice"),
        ("seed_text", "spec-example/key/alice"),
        ("public_key_length", str(len(alice))),
        ("public_key_sha256", hx(sha(alice))),
        ("public_key_first_32", hx(alice[:32])),
        ("t1_all_zero", "False"),
    ]
    B["identities"] = [
        ("key", "example key alice"),
        ("address", hx(address(alice))),
        ("key_id", hx(key_id(alice))),
        ("node_id", hx(node_id(alice))),
        ("address_text_mainnet", address_text(address(alice), "ice")),
        ("address_text_other", address_text(address(alice), "tice")),
    ]
    zero = bytes(32)
    asc = bytes(range(32))
    B["address_text"] = [
        ("zero_address_mainnet", address_text(zero, "ice")),
        ("zero_address_other", address_text(zero, "tice")),
        ("ascending_address_mainnet", address_text(asc, "ice")),
        ("ascending_address_other", address_text(asc, "tice")),
        ("mainnet_length", str(len(address_text(asc, "ice")))),
        ("other_length", str(len(address_text(asc, "tice")))),
    ]
    good = address_text(asc, "tice")
    flipped = good[:-1] + ("q" if good[-1] != "q" else "p")
    upper = good.upper()
    mixed = good[:10].upper() + good[10:]
    # padding bit set: data symbols of the ascending address with the last symbol's low bit set
    syms = bits_8_to_5(asc)
    syms_pad = syms[:-1] + [syms[-1] | 1]
    padded = bech32m_encode("tice", syms_pad)
    syms31 = bits_8_to_5(asc[:31])
    short = bech32m_encode("tice", syms31)
    mainnet_on_other = address_text(asc, "ice")
    unknown_prefix = bech32m_encode("xyz", bits_8_to_5(asc))
    no_sep = good.replace("1", "", 1) if good.count("1") == 1 else None
    cases = [
        ("good_text", good, "tice"),
        ("valid_lowercase", good, "tice"),
        ("valid_uppercase", upper, "tice"),
        ("checksum_flipped", flipped, "tice"),
        ("mixed_case", mixed, "tice"),
        ("padding_set", padded, "tice"),
        ("31_bytes", short, "tice"),
        ("mainnet_prefix_on_other_network", mainnet_on_other, "tice"),
        ("unknown_prefix", unknown_prefix, "tice"),
        ("no_separator", good.replace("1", ""), "tice"),
        ("empty", "", "tice"),
    ]
    rows = [("good_text", good)]
    for name, text, hrp in cases[1:]:
        status, detail = address_parse(text, hrp)
        rows.append((name, "accepted" if status == "ok" else detail))
    B["address_text_refusals"] = rows
    B["amounts"] = [
        (repr(t), amount_text(t))
        for t in [
            "0",
            "1",
            "1000000000000000000",
            "340282366920938463463374607431768211455",
            "340282366920938463463374607431768211456",
            "01",
            "-1",
            "1e3",
            "+1",
            "",
            " 1",
            "1.0",
        ]
    ] + [
        ("'9' repeated 5000 times", amount_text("9" * 5000)),
        ("'0' then '9' repeated 4999 times", amount_text("0" + "9" * 4999)),
    ]
    B["names"] = [
        (repr(n), name_check(n))
        for n in ["alice", "a", "abcdefghijklmnopqrst", "abcdefghijklmnopqrstu", "", "Alice", "alice1", "al-ice", "al ice"]
    ]
    B["witness_framing"] = [
        ("count", "01"),
        ("entry_scheme", "02"),
        ("entry_member", "00"),
        ("entry_key_len_without_key", hx(u16(0))),
        ("entry_key_len_with_key", hx(u16(KEY_LEN))),
        ("entry_sig_len", hx(u16(SIG_LEN))),
        ("entry_without_key", str(1 + 1 + 2 + 2 + SIG_LEN)),
        ("witness_one_entry", str(witness_len(1, False))),
        ("witness_one_entry_with_key", str(witness_len(1, True))),
        ("witness_two_entries", str(witness_len(2, False))),
        ("witness_three_entries", str(witness_len(3, False))),
        ("witness_five_entries", str(witness_len(5, False))),
        ("block_witness_length", str(1 + 2 + SIG_LEN)),
        ("block_witness_prefix", "02" + hx(u16(SIG_LEN))),
        ("block_witness_genesis", "000000"),
    ]

    # ---- transactions ----
    carol = example_key("carol")
    dora = example_key("dora")
    a_addr, b_addr, d_addr = address(alice), address(bob), address(dora)
    amount1 = 10**18
    amount2 = 25 * 10**17

    def transfer_block(key_name, sender_addr, nonce, amount, signatures, key_carried, entries, note):
        fee_probe = 0
        u0 = unsigned_transfer(sender_addr, nonce, fee_probe, [(amount, b_addr)])
        lt = len(u0) + witness_len(entries, key_carried)
        fu = fee_units(lt, signatures, ADDON["transfer"])
        fee = fu * MIN_FEE
        u_bytes = unsigned_transfer(sender_addr, nonce, fee, [(amount, b_addr)])
        assert len(u_bytes) == len(u0)
        txid = TH("heartwood/tx-id/v1", u_bytes)
        msg = SM("heartwood/sign/tx/v1", CHAIN_ID, GENESIS_HASH, txid)
        return [
            ("sender", key_name),
            ("recipient", "bob"),
            ("note", note),
            ("amount_base_units", str(amount)),
            ("nonce", str(nonce)),
            ("unsigned_hex", hx(u_bytes)),
            ("unsigned_length", str(len(u_bytes))),
            ("witness_length", str(witness_len(entries, key_carried))),
            ("transaction_length", str(lt)),
            ("signatures_counted", str(signatures)),
            ("fee_units", str(fu)),
            ("fee_base_units", str(fee)),
            ("fee_root", root_text(fee)),
            ("burned_base_units", str(burned(fee))),
            ("txid", hx(txid)),
            ("signing_message_hex", hx(msg)),
            ("signing_message_length", str(len(msg))),
        ]

    B["transfer_first"] = [("chain_id", str(CHAIN_ID)), ("context_genesis_hash", hx(GENESIS_HASH))] + transfer_block(
        "alice", a_addr, 1, amount1, 1, True, 1, "the account's first transaction; the key is carried"
    )
    B["transfer_later"] = transfer_block("alice", a_addr, 2, amount2, 1, False, 1, "the second transaction; nothing is carried")
    B["transfer_second_key"] = transfer_block(
        "alice", a_addr, 2, amount1, 2, False, 2, "account key and second key sign"
    )
    B["transfer_multisig"] = transfer_block(
        "dora", d_addr, 7, amount1, 3, False, 3, "members 0, 2 and 4 of a 3-of-5 account sign"
    )

    recips = [(1, bytes([i % 256]) * 32) for i in range(256)]
    u_big = unsigned_transfer(a_addr, 9, 0, recips, memo=b"x" * 255)
    lt_big = len(u_big) + witness_len(5, False)
    B["transfer_largest"] = [
        ("recipients", "256"),
        ("memo_bytes", "255"),
        ("witnesses", "5"),
        ("unsigned_length", str(len(u_big))),
        ("transaction_length", str(lt_big)),
        ("fee_units", str(fee_units(lt_big, 5, ADDON["transfer"]))),
        ("within_32768", str(lt_big <= 32768)),
    ]
    B["transaction_limit"] = [
        ("max_transaction_bytes", "32768"),
        ("largest_transfer_leaves", str(32768 - lt_big)),
    ]

    # signing message with the two contexts
    txid_first = TH("heartwood/tx-id/v1", unsigned_transfer(a_addr, 1, 0, [(amount1, b_addr)]))
    m_chain = SM("heartwood/sign/tx/v1", CHAIN_ID, GENESIS_HASH, txid_first)
    m_cer = SM("heartwood/sign/tx/v1", CHAIN_ID, cid, txid_first)
    B["signing_contexts"] = [
        ("digest_is_txid_of", "a transfer of 0 fee, nonce 1, alice to bob, 10^18"),
        ("txid", hx(txid_first)),
        ("message_above_height_1", hx(m_chain)),
        ("message_in_genesis_block", hx(m_cer)),
        ("messages_equal", str(m_chain == m_cer)),
    ]

    # longest tag
    holder = a_addr
    recipient = b_addr
    nt_digest = name_transfer_digest("alice", holder, recipient, 12, 5000)
    nt_msg = SM("heartwood/sign/name-transfer/v1", CHAIN_ID, GENESIS_HASH, nt_digest)
    B["signing_message_longest_tag"] = [
        ("tag", "heartwood/sign/name-transfer/v1"),
        ("tag_length", str(len("heartwood/sign/name-transfer/v1"))),
        ("digest", hx(nt_digest)),
        ("message_hex", hx(nt_msg)),
        ("message_length", str(len(nt_msg))),
        ("first_two_bytes", hx(nt_msg[:2])),
    ]
    B["name_transfer"] = [
        ("name", "alice"),
        ("holder", "address of alice"),
        ("recipient", "address of bob"),
        ("holder_nonce", "12"),
        ("expiry", "5000"),
        ("digest_preimage_length", str(1 + 5 + 32 + 32 + 8 + 4)),
        ("digest", hx(nt_digest)),
        ("message_hex", hx(nt_msg)),
        ("message_length", str(len(nt_msg))),
    ]

    # proofs of possession
    cons = example_key("validator-consensus")
    node = example_key("validator-node")
    body_c = pop_body(2, a_addr, 1, cons)
    body_n = pop_body(3, a_addr, 1, node)
    dig_c = TH("heartwood/pop-body/v1", body_c)
    dig_n = TH("heartwood/pop-body/v1", body_n)
    msg_c = SM("heartwood/sign/pop/v1", CHAIN_ID, GENESIS_HASH, dig_c)
    msg_n = SM("heartwood/sign/pop/v1", CHAIN_ID, GENESIS_HASH, dig_n)
    B["proof_of_possession"] = [
        ("role", "2"),
        ("key", "example key validator-consensus"),
        ("account", hx(a_addr)),
        ("nonce", "1"),
        ("key_scheme", "2"),
        ("body_length", str(len(body_c))),
        ("body_prefix_hex", hx(body_c[:42])),
        ("body_sha256", hx(sha(body_c))),
        ("digest", hx(dig_c)),
        ("message_hex", hx(msg_c)),
        ("message_length", str(len(msg_c))),
    ]
    B["proof_roles_differ"] = [
        ("same_account_and_nonce", "alice, nonce 1"),
        ("consensus_key_role_2_digest", hx(dig_c)),
        ("node_key_role_3_digest", hx(dig_n)),
        ("node_key_role_2_digest", hx(TH("heartwood/pop-body/v1", pop_body(2, a_addr, 1, node)))),
        ("consensus_key_role_3_digest", hx(TH("heartwood/pop-body/v1", pop_body(3, a_addr, 1, cons)))),
    ]
    # the fingerprint of a milestone entry (config.md)
    ms_entry = {
        "height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1], "transaction.formats": [1],
        "feeBasisPoints": 9000, "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "dynamicFees.minFee": "31250000000000",
        "donations": [{"address": bytes(range(0x60, 0x80)).hex(), "basisPoints": 500}],
    }
    ms_json = json.dumps(ms_entry, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    B["milestone_fingerprint"] = [
        ("network", "iceroot-devnet (hrp tice)"),
        ("entry", "height 1, one seat, devnet limits and one donation of 500 basis points to the address of the bytes 60 61 ... 7f"),
        ("canonical_json_length", str(len(ms_json))),
        ("canonical_json", ms_json),
        ("fingerprint", hx(TH("heartwood/milestone-entry", ms_json.encode("ascii")))),
    ]
    B["proof_in_genesis"] = [
        ("role_2_message_in_genesis_block", hx(SM("heartwood/sign/pop/v1", CHAIN_ID, cid, dig_c))),
    ]

    # registration: sizes only (a registration holds two proofs, which are signatures)
    name = "exampleval"
    slot = 1 + (1 + 2 + KEY_LEN) + 2 + SIG_LEN
    body_len = 1 + len(name) + 2 * slot
    u_len = 64 + body_len
    w_first = witness_len(1, True)
    t_len = u_len + w_first
    sigs = 3
    fu = fee_units(t_len, sigs, ADDON["validator_register"])
    B["validator_registration"] = [
        ("name", name),
        ("slot_length", str(slot)),
        ("body_length", str(body_len)),
        ("unsigned_length", str(u_len)),
        ("witness_length", str(w_first)),
        ("transaction_length", str(t_len)),
        ("signatures_counted", str(sigs)),
        ("fee_units", str(fu)),
        ("fee_root", root_text(fu * MIN_FEE)),
        ("surcharge_addon_bytes", str(ADDON["validator_register"])),
        ("surcharge_exact_root", root_text(ADDON["validator_register"] * MIN_FEE)),
    ]

    # name claim: sizes (the body holds an authorization witness, which is signatures)
    claim_name = "alice"
    auth_w = witness_len(1, False)
    claim_body = 1 + len(claim_name) + 32 + 8 + 4 + auth_w
    claim_u = 64 + claim_body
    claim_t = claim_u + witness_len(1, True)
    csig = 2
    cfu = fee_units(claim_t, csig, ADDON["name_claim"])
    B["name_claim_sizes"] = [
        ("name", claim_name),
        ("authorization_witness_length", str(auth_w)),
        ("body_length", str(claim_body)),
        ("unsigned_length", str(claim_u)),
        ("witness_length", str(witness_len(1, True))),
        ("transaction_length", str(claim_t)),
        ("signatures_counted", str(csig)),
        ("fee_units", str(cfu)),
        ("fee_root", root_text(cfu * MIN_FEE)),
    ]

    # fee floor edge cases
    B["fee_floor_edges"] = [
        ("length_below_allowance", f"length 2999, 1 signature: floor units = {fee_units(2999, 1, 85)}"),
        ("length_equal_allowance", f"length 3000, 1 signature: floor units = {fee_units(3000, 1, 85)}"),
        ("odd_length_rounds_up", f"length 3001, 1 signature: floor units = {fee_units(3001, 1, 85)}"),
        ("even_length", f"length 3002, 1 signature: floor units = {fee_units(3002, 1, 85)}"),
        ("two_signatures_allowance", f"length 6000, 2 signatures: floor units = {fee_units(6000, 2, 85)}"),
    ]
    return B


def render(name: str, rows) -> str:
    return "\n".join(f"{k} = {v}" for k, v in rows)


# ----------------------------------------------------------------------------------------------
# Commands
# ----------------------------------------------------------------------------------------------

FENCE = re.compile(r"^```example (\S+)\n(.*?)^```$", re.S | re.M)


def cmd_print(names):
    B = blocks()
    for name in names or B:
        if name not in B:
            sys.exit(f"unknown example {name}")
        print(f"```example {name}\n{render(name, B[name])}\n```\n")


def cmd_check(files):
    B = blocks()
    bad = 0
    seen = 0
    for path in files:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        for m in FENCE.finditer(text):
            name, body = m.group(1), m.group(2).rstrip("\n")
            seen += 1
            if name not in B:
                print(f"{path}: example {name}: not known to this tool")
                bad += 1
                continue
            want = render(name, B[name])
            if body != want:
                bad += 1
                print(f"{path}: example {name}: differs")
                have = body.splitlines()
                for i, line in enumerate(want.splitlines()):
                    if i >= len(have) or have[i] != line:
                        print(f"  line {i + 1}: file {have[i] if i < len(have) else '(missing)'}")
                        print(f"  line {i + 1}: calc {line}")
                        break
    if seen == 0:
        print("no example blocks found in the given files")
        bad += 1
    print(f"{seen} example blocks checked, {bad} failures")
    return 1 if bad else 0


BIP350_VALID = [
    "A1LQFN3A",
    "a1lqfn3a",
    "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
    "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
    "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
    "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
    "?1v759aa",
]
BIP350_INVALID = [
    "\x201xj0phk",
    "\x7f1g6xzxy",
    "\x801vctc34",
    "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4",
    "qyrz8wqd2c9m",
    "1qyrz8wqd2c9m",
    "y1b0jsk6g",
    "lt1igcx5c0",
    "in1muywd",
    "mm1crxm3i",
    "au1s5cgom",
    "M1VUXWEZ",
    "16plkw9",
    "1p2gdwpf",
]


def cmd_anchors():
    ok = True
    for s in BIP350_VALID:
        if not bech32m_valid_generic(s):
            print("BIP-350 valid string refused:", repr(s))
            ok = False
    for s in BIP350_INVALID:
        if bech32m_valid_generic(s):
            print("BIP-350 invalid string accepted:", repr(s))
            ok = False
    print("BIP-350:", len(BIP350_VALID), "valid and", len(BIP350_INVALID), "invalid strings", "ok" if ok else "FAILED")
    # round trip of address text
    for raw in (bytes(32), bytes(range(32)), bytes([255]) * 32):
        for hrp in ("ice", "tice"):
            t = address_text(raw, hrp)
            assert address_parse(t, hrp) == ("ok", raw), t
    print("address text round trip ok")
    print()
    print("Shell commands that recompute the shortest hashes (compare with the printed examples):")
    leaf = "heartwood/merkle/leaf/v1"
    print(f"  printf '\\x{len(leaf):02x}{leaf}' | sha256sum    # tagged_hash result (empty data)")
    txt = "heartwood/tx-id/v1"
    print(f"  printf '\\x{len(txt):02x}{txt}\\x00' | sha256sum    # tagged_hash result_2")
    print("  printf 'spec-example/genesis-hash' | sha256sum    # genesis_context stand-in")
    return 0 if ok else 1


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd = argv[1]
    if cmd == "print":
        cmd_print(argv[2:])
        return 0
    if cmd == "check":
        return cmd_check(argv[2:])
    if cmd == "anchors":
        return cmd_anchors()
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
